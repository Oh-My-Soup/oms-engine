//! `oms` — Command-line interface for OMS v2 signed module store, profiles,
//! and durable session execution (RFC-0001 v5 §5 & §7 Phase 1E).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Phase 1 store policy (`R20`): remote mutable stores (`http://`, `https://`, remote git)
//!   fail closed via `StoreConfig::from_source` + `StoreManager::install_from_store_config`.
//! - Context-bound local Host Grant Store (`R21`, `B5`): grants are stored in
//!   `<data-dir>/grants.sqlite` strictly outside project repositories and never transfer
//!   across contexts.
//! - Confined native module execution (`R18`, `R22`): loaded modules run under fail-closed
//!   Linux Landlock + seccomp-BPF confinement mediated exclusively through `ConfinedFsCapBroker`.
//! - Credential isolation (`R19`, `B5`): provider API keys live solely inside
//!   `ScopedHttpCredentialBroker` bound to the endpoint's canonical origin with
//!   `RedirectPolicy::DenyAll`, and are scrubbed via `StreamingLiteralRedactor`.

#![forbid(unsafe_code)]
#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "command line output"
)]

mod terminal_text;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    pin::pin,
    process::{ExitCode, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use oms_contracts::{
    AuthorizationDomain, BranchId, EngineEvent, EngineId, ExecutionContextScope, InjectionReceipt,
    LeaseEpoch, ModuleManifest, ModuleTransport, ProviderAccountAffinity, PublisherId,
    RedirectPolicy, ResourceHandleId, SecretHandleId, SessionId, StoreTrustRootId, TrustClass,
};
use oms_daemon::{DaemonClient, DaemonServer, DaemonServices};
use oms_frontend_tui::{
    ComposerShapeId, InteractiveRuntimeUpdate, InteractiveTuiSession, OmsTheme, ThinkingEffort,
    TrustedTuiApprovalChannel, UiChromeConfig,
};
use oms_memory_local::LocalMemorySystem;
use oms_move_kernel::{MoveTxId, NodeId};
use oms_profile_builder::{
    AssembleOptions, ProfileSpec, TCB_OPT_IN_SCHEMA_VERSION, TcbOptInManifest,
    assemble_profile_bundle, audit_crate_tcb,
};
use oms_provider_openai::{
    AnyOpenAiProvider, ChatCompletionsCompat, ContributionResolver,
    DEFAULT_OPENAI_RESPONSES_ENDPOINT, EpochProvider, EpochSnapshot, LoadedLiveModelProfile,
    OpenAiApiKind, OpenAiChatCompletionsConfig, OpenAiChatCompletionsProvider,
    OpenAiResponsesConfig, OpenAiResponsesProvider, ThinkingCallback, default_oms_agent_dir,
    load_default_oms_live_model, load_live_model_from_agent_dir, resolve_chat_completions_endpoint,
    resolve_responses_endpoint,
};
use oms_runtime::{
    AutoApproveTrustedChannel, DEFAULT_EVENT_CHANNEL_CAPACITY, DenyAllApprovalChannel,
    SessionCoordinator, SessionCoordinatorConfig, ToolHost, ToolRegistry,
    readonly_workspace_authority_layers,
};
use oms_sdk::{
    CancelSignal, HttpCredentialBroker, Provider, SdkError, SessionStore, TrustedApprovalChannel,
};
use oms_security_runtime::{
    BrokerSecretEntry, BrokeredRoot, ConfinedFsCapBroker, DEFAULT_MAX_PATTERN_BYTES,
    LiveEpochFence, LiveEpochs, MIN_REDACTED_KEY_BYTES, ProtectedSecret,
    ScopedHttpCredentialBroker, StreamingLiteralRedactor, canonical_origin,
};
use oms_storage_sqlite::{
    MoveRecoveryOutcome, SqliteSessionStore, TwoPhaseMoveCoordinator,
    execute_two_phase_session_move, recover_two_phase_session_move,
};
use oms_store::{
    HostGrantStore, LegacyPluginFormat, OciArtifactRef, OciAttestationEnvelope, OciAuthAnchor,
    OciStoreClient, OciTrustRoot, STORE_INDEX_FILENAME, STORE_INDEX_SIG_FILENAME,
    SignedTargetEntry, SignedTufRole, StoreConfig, StoreIndex, StoreKeypair, StoreManager,
    TrustedStoreRoot, TufBootstrapRoot, TufRemoteClient, TufRemoteStoreConfig,
    TufRepositoryPublisher, TufSigningKey, TufTargetsRole, current_target_triple,
    execution_context_key, import_legacy_marketplace_plugin,
    import_legacy_marketplace_plugin_with_options, package_module_tar_gz,
    package_quarantined_plugin_to_store, project_context_scope, sign_local_store,
    write_packaged_artifact_to_store,
};
use serde::Serialize;
use url::Url;

use crate::terminal_text::{TerminalTextFilter, clean_terminal_text, escape_json_controls};

type CliResult<T> = Result<T, String>;

#[derive(Debug, Parser)]
#[command(
    name = "oms",
    version,
    about = "OMS v2 CLI — interactive oh-my-soup TUI, signed module store, profiles, and confined durable runtime"
)]
struct Cli {
    /// Emit machine-readable JSON output on stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Launch the interactive 1:1 `oh-my-soup` graphical TUI (also the default when running bare `oms`).
    Tui(TuiArgs),
    /// Manage independently bootstrapped local signed module stores and host grants.
    Store {
        #[command(subcommand)]
        command: StoreCommands,
    },
    /// Inspect active modules, trust roots, digests, and context-bound grants.
    Profile {
        #[command(subcommand)]
        command: ProfileCommands,
    },
    /// Import legacy JSONL v3 sessions or export/import versioned OMS v2 JSONL v4 sessions.
    Session {
        #[command(subcommand)]
        command: SessionCommands,
    },
    /// Run or ping the per-user OMS coordination daemon over a `0o600` Unix domain socket.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommands,
    },
    /// Assemble (and optionally compile) a deterministic custom static profile single-binary crate with TCB attestation.
    Build(BuildProfileArgs),
    /// Run or resume a durable OMS v2 session turn against an OpenAI Responses or Chat Completions endpoint.
    #[expect(clippy::doc_markdown, reason = "clap prints this comment as help text")]
    Run(RunArgs),
}

#[derive(Debug, Subcommand)]
enum StoreCommands {
    /// Initialize a local dev store with a fresh Ed25519 keypair and signed empty index.
    InitDev(InitDevArgs),
    /// Package a compiled module binary + manifest into a local dev store and re-sign the index.
    PublishDev(PublishDevArgs),
    /// Create/update and sign a Phase 2 TUF repository directory (`1.root.json`, `targets`, `snapshot`, `timestamp`).
    PublishTuf(PublishTufArgs),
    /// Authenticate a store target and record an explicit context-bound capability grant locally.
    Grant(GrantArgs),
    /// Verify, extract, confined-handshake, and install a module from a configured local store.
    Install(InstallArgs),
    /// Verify, extract, confined-handshake, and install a module from an HTTP(S) or offline TUF remote repository.
    InstallTuf(InstallTufArgs),
    /// Verify, extract, confined-handshake, and install a digest-pinned & attested OCI Distribution v2 module.
    InstallOci(InstallOciArgs),
    /// Quarantine and package a legacy `oh-my-soup` or Claude Code marketplace plugin into a signed local store.
    ImportMarketplace(ImportMarketplaceArgs),
    /// Re-hash every file in an installed module generation and verify grant + lockfile integrity.
    Verify(VerifyArgs),
}

#[derive(Debug, Subcommand)]
enum SessionCommands {
    /// Atomically import a legacy `oh-my-soup` JSONL v3 session into SQLite WAL.
    ImportV3(SessionImportV3Args),
    /// Export an OMS v2 session from SQLite WAL into lossless versioned JSONL v4 format.
    ExportV4(SessionExportV4Args),
    /// Atomically validate and import an OMS v2 JSONL v4 session into SQLite WAL.
    ImportV4(SessionImportV4Args),
    /// Atomically transfer a live durable session from `--source-db` to `--dest-db` via Verus-verified 2PC.
    Move(SessionMoveArgs),
    /// Reconcile an interrupted 2PC session move transaction (`Commit` roll-forward or conservative `Abort`).
    RecoverMove(SessionRecoverMoveArgs),
}

#[derive(Debug, Subcommand)]
enum DaemonCommands {
    /// Bind and serve the per-user OMS coordination daemon over a `0o600` Unix domain socket.
    Serve(DaemonServeArgs),
    /// Ping a running OMS coordination daemon over its Unix domain socket.
    Ping(DaemonPingArgs),
}

#[derive(Debug, Subcommand)]
enum ProfileCommands {
    /// Show active installed modules, digests, trust roots, and host grants for a context.
    Show(ProfileShowArgs),
}

#[derive(Debug, Args)]
struct InitDevArgs {
    /// Local store directory to initialize.
    #[arg(long)]
    store_dir: PathBuf,
    /// Output path for the Ed25519 secret signing key (written mode 0600).
    #[arg(long)]
    key_out: PathBuf,
    /// Output path for the 64-char hex Ed25519 public key.
    #[arg(long)]
    pubkey_out: PathBuf,
    /// Trust root identifier embedded in `store-index.json`.
    #[arg(long)]
    trust_root: String,
}

#[derive(Debug, Args)]
struct PublishDevArgs {
    /// Local signed store directory.
    #[arg(long)]
    store_dir: PathBuf,
    /// Path to the Ed25519 secret signing key hex file.
    #[arg(long)]
    key_file: PathBuf,
    /// Trust root identifier embedded in `store-index.json`.
    #[arg(long)]
    trust_root: String,
    /// Path to the module's `oms-module.toml` manifest.
    #[arg(long)]
    manifest: PathBuf,
    /// Path to the compiled module entrypoint binary.
    #[arg(long)]
    binary: PathBuf,
}

#[derive(Debug, Args)]
struct PublishTufArgs {
    /// Directory where the TUF repository metadata and `artifacts/` tree will be written.
    #[arg(long)]
    repo_dir: PathBuf,
    /// Trust root identifier embedded in all signed TUF role documents.
    #[arg(long)]
    trust_root: String,
    /// Output path for the Ed25519 secret signing key hex (written mode 0600).
    #[arg(long)]
    key_out: PathBuf,
    /// Output path for the 64-char hex Ed25519 public key.
    #[arg(long)]
    pubkey_out: PathBuf,
    /// Output path for the independently bootstrapped `1.root.json` copy.
    #[arg(long)]
    bootstrap_out: PathBuf,
    /// Path to the module's `oms-module.toml` manifest.
    #[arg(long)]
    manifest: PathBuf,
    /// Path to the compiled module entrypoint binary.
    #[arg(long)]
    binary: PathBuf,
    /// Optional existing Ed25519 secret key hex file to reuse when updating an existing TUF repo.
    #[arg(long)]
    key_in: Option<PathBuf>,
    /// Signature quorum threshold embedded in `1.root.json` (defaults to 1).
    #[arg(long, default_value_t = 1)]
    threshold: u64,
    /// Metadata validity horizon in seconds from current UTC time (defaults to 365 days).
    #[arg(long, default_value_t = 365 * 86_400)]
    expires_in_secs: u64,
    /// Optional explicit version number for `(targets, snapshot, timestamp)`.
    #[arg(long)]
    metadata_version: Option<u64>,
}

#[derive(Debug, Args)]
struct GrantArgs {
    /// Local OMS host data directory (must be outside project repositories).
    #[arg(long)]
    data_dir: PathBuf,
    /// Local signed store directory path (for local signed stores; pair with `--pubkey`).
    #[arg(long)]
    store_root: Option<String>,
    /// Independently bootstrapped 64-char hex Ed25519 public key (for local signed stores).
    #[arg(long)]
    pubkey: Option<String>,
    /// HTTP(S) TUF repository base URL (for Phase 2 TUF stores; pair with `--bootstrap-root`).
    #[arg(long)]
    repo_url: Option<String>,
    /// Independently bootstrapped `1.root.json` path (for Phase 2 TUF stores; pair with `--repo-url`).
    #[arg(long)]
    bootstrap_root: Option<PathBuf>,
    /// Resolve TUF metadata strictly from cached offline state in `tuf_state.sqlite`.
    #[arg(long)]
    offline: bool,
    /// Expected trust root identifier of the store.
    #[arg(long)]
    trust_root: String,
    /// Module ID to grant (e.g. `oms/tool-files`).
    #[arg(long)]
    module: String,
    /// Optional explicit semantic version to grant (defaults to highest version for host target).
    #[arg(long)]
    version: Option<String>,
    /// Execution context scope (`user` or `project:/abs/or/rel/path`).
    #[arg(long)]
    context: String,
}

#[derive(Debug, Args)]
struct InstallArgs {
    /// Module ID to install (e.g. `oms/tool-files`).
    module_id: String,
    /// Local OMS host data directory.
    #[arg(long)]
    data_dir: PathBuf,
    /// Local store directory path or URI (remote URLs fail closed in Phase 1).
    #[arg(long)]
    store_root: String,
    /// Independently bootstrapped 64-char hex Ed25519 public key for the store.
    #[arg(long)]
    pubkey: String,
    /// Expected trust root identifier of the store.
    #[arg(long)]
    trust_root: String,
    /// Optional semantic version pin.
    #[arg(long)]
    version: Option<String>,
    /// Execution context scope (`user` or `project:/path`). Defaults to `user`.
    #[arg(long, default_value = "user")]
    context: String,
    /// Stage & publish immutable generation without activating if no host grant exists.
    #[arg(long)]
    allow_ungranted: bool,
}

#[derive(Debug, Args)]
struct InstallTufArgs {
    /// Module ID to install (e.g. `oms/tool-files`).
    module_id: String,
    /// Local OMS host data directory.
    #[arg(long)]
    data_dir: PathBuf,
    /// HTTP(S) TUF remote repository base URL.
    #[arg(long)]
    repo_url: String,
    /// Path to the independently bootstrapped `1.root.json` file.
    #[arg(long)]
    bootstrap_root: PathBuf,
    /// Expected trust root identifier of the TUF repository.
    #[arg(long)]
    trust_root: String,
    /// Verify & install strictly from offline cached metadata/artifacts in `tuf_state.sqlite`.
    #[arg(long)]
    offline: bool,
    /// Optional semantic version pin.
    #[arg(long)]
    version: Option<String>,
    /// Execution context scope (`user` or `project:/path`). Defaults to `user`.
    #[arg(long, default_value = "user")]
    context: String,
    /// Stage & publish immutable generation without activating if no host grant exists.
    #[arg(long)]
    allow_ungranted: bool,
}

#[derive(Debug, Args)]
struct SessionImportV3Args {
    /// Local OMS host data directory containing `sessions.sqlite`.
    #[arg(long)]
    data_dir: PathBuf,
    /// Path to the legacy `oh-my-soup` JSONL v3 session file.
    #[arg(long)]
    jsonl: PathBuf,
    /// Non-zero numeric OMS v2 session ID to assign to the imported session.
    #[arg(long)]
    session_id: u64,
}

#[derive(Debug, Args)]
struct SessionExportV4Args {
    /// Local OMS host data directory containing `sessions.sqlite`.
    #[arg(long)]
    data_dir: PathBuf,
    /// Non-zero numeric OMS v2 session ID to export.
    #[arg(long)]
    session_id: u64,
    /// Optional destination file path (writes mode 0600; prints to stdout when omitted).
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct SessionImportV4Args {
    /// Local OMS host data directory containing `sessions.sqlite`.
    #[arg(long)]
    data_dir: PathBuf,
    /// Path to the OMS v2 JSONL v4 interchange file.
    #[arg(long)]
    jsonl: PathBuf,
}

#[derive(Debug, Args)]
struct DaemonServeArgs {
    /// Path to the per-user Unix domain socket (`0o600`).
    #[arg(long)]
    socket: PathBuf,
}

#[derive(Debug, Args)]
struct DaemonPingArgs {
    /// Path to the running daemon's Unix domain socket.
    #[arg(long)]
    socket: PathBuf,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Installed module ID to verify (e.g. `oms/tool-files`).
    module_id: String,
    /// Local OMS host data directory.
    #[arg(long)]
    data_dir: PathBuf,
    /// Execution context scope (`user` or `project:/path`). Defaults to `user`.
    #[arg(long, default_value = "user")]
    context: String,
}

#[derive(Debug, Args)]
struct ProfileShowArgs {
    /// Local OMS host data directory.
    #[arg(long)]
    data_dir: PathBuf,
    /// Execution context scope (`user` or `project:/path`). Defaults to `user`.
    #[arg(long, default_value = "user")]
    context: String,
}

#[derive(Debug, Clone, Args, Default)]
struct TuiArgs {
    /// Workspace root directory exposed via `ConfinedFsCapBroker` under handle `"workspace"` (defaults to current working directory).
    #[arg(long)]
    workspace: Option<PathBuf>,
    /// Local OMS host data directory (defaults to `$XDG_DATA_HOME/oms-v2` or `~/.local/share/oms-v2`).
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Numeric non-zero session ID (defaults to `1` or next unused ID; recovers if session already exists).
    #[arg(long)]
    session_id: Option<u64>,
    /// Built-in `oh-my-soup` theme preset (`dark` [default], `light`, `alabaster`, `amethyst`).
    #[arg(long)]
    theme: Option<String>,
    /// Built-in composer frame shape (`band` [default], `box`, `claude`, `pi`, `borderless`, `rule`, `field`, `rail`).
    #[arg(long)]
    shape: Option<String>,
    /// Optional model selector override (`provider/model:effort`, role name, or model ID).
    #[arg(long)]
    model: Option<String>,
    /// Optional OpenAI-compatible base URL or full endpoint override.
    #[arg(long)]
    endpoint: Option<String>,
    /// Optional OpenAI wire dialect override (`responses` or `chat-completions`).
    #[expect(clippy::doc_markdown, reason = "clap prints this comment as help text")]
    #[arg(long)]
    api: Option<String>,
    /// Optional legacy `~/.oms/agent` catalog directory override (defaults to `$OMS_AGENT_DIR` or `~/.oms/agent`).
    #[arg(long)]
    oms_agent_dir: Option<PathBuf>,
    /// Installed verified confined module ID(s) to load (repeatable; authorized active modules in `data_dir` are also auto-loaded).
    #[arg(long = "module")]
    modules: Vec<String>,
    /// Automatically approve interactive tool approval prompts instead of using the R16 dock approval dialog.
    #[arg(long)]
    auto_approve: bool,
    /// Run the graphical TUI without requiring API credentials (local session / slash commands / demo preview).
    #[arg(long)]
    offline: bool,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Local OMS host data directory holding `sessions.sqlite`, `memory.sqlite`, `grants.sqlite`.
    #[arg(long)]
    data_dir: PathBuf,
    /// Workspace root directory exposed via `ConfinedFsCapBroker` under handle `"workspace"`. Must not be or contain the home directory.
    #[arg(long)]
    workspace: PathBuf,
    /// User prompt text to send for this turn.
    #[arg(long)]
    prompt: String,
    /// Numeric non-zero session ID (defaults to next unused ID for new sessions; required on `--resume`).
    #[arg(long)]
    session_id: Option<u64>,
    /// Recover and resume an existing session from SQLite WAL instead of creating a new one.
    #[arg(long)]
    resume: bool,
    /// Installed verified confined module ID(s) to load for this session (e.g. `oms/tool-files`).
    #[arg(long = "module")]
    modules: Vec<String>,
    /// OpenAI API endpoint URL (defaults to OpenAI Responses endpoint unless `--oms-catalog` discovers one).
    #[expect(clippy::doc_markdown, reason = "clap prints this comment as help text")]
    #[arg(long)]
    endpoint: Option<String>,
    /// Model identifier or catalog selector (`provider/model:effort` when `--oms-catalog` is set; defaults to `gpt-5-codex` otherwise).
    #[arg(long)]
    model: Option<String>,
    /// OpenAI API wire dialect (`auto` [default], `responses`, or `chat-completions`).
    #[expect(clippy::doc_markdown, reason = "clap prints this comment as help text")]
    #[arg(long, default_value = "auto")]
    api: String,
    /// Load model, endpoint, dialect compat flags, and brokered secret handle from `~/.oms/agent/{config.yml,models.yml}`.
    #[arg(long)]
    oms_catalog: bool,
    /// Optional path to legacy `~/.oms/agent` directory (used with `--oms-catalog`).
    #[arg(long)]
    oms_agent_dir: Option<PathBuf>,
    /// Environment variable holding the provider API key injected at the HTTP broker boundary.
    #[arg(long, default_value = "OPENAI_API_KEY")]
    api_key_env: String,
    /// Optional memory note(s) `KEY=VALUE` seeded into `LocalMemorySystem` for the context scope.
    #[arg(long = "memory-note")]
    memory_notes: Vec<String>,
    /// Execution context scope (`user` or `project:/path`). Defaults to `project:<workspace>`.
    #[arg(long)]
    context: Option<String>,
    /// Automatically approve interactive approval prompts via `AutoApproveTrustedChannel`.
    #[arg(long)]
    auto_approve: bool,
}

#[derive(Debug, Subcommand)]
enum BuildSubcommands {
    /// Audit a Rust crate source directory and compute its canonical RFC 6962 Merkle SHA-256 TCB digest.
    ComputeTcbDigest(ComputeTcbDigestArgs),
}

#[derive(Debug, Args)]
struct ComputeTcbDigestArgs {
    /// Rust crate source directory containing `Cargo.toml` and `src/`.
    #[arg(long)]
    crate_dir: PathBuf,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
struct BuildProfileArgs {
    #[command(subcommand)]
    subcommand: Option<BuildSubcommands>,

    /// Audit a Rust crate source directory and compute its canonical RFC 6962 Merkle SHA-256 TCB digest.
    #[arg(long)]
    compute_tcb_digest: Option<PathBuf>,

    /// Path to declarative static profile specification (`oms-profile.toml`).
    #[arg(long)]
    profile: Option<PathBuf>,

    /// Path to mandatory explicit operator TCB approval manifest (`tcb-opt-in.toml`).
    #[arg(long)]
    tcb_opt_in: Option<PathBuf>,

    /// Destination directory for generated Cargo crate and `TCB_BUILD_ATTESTATION.json`.
    #[arg(long)]
    output_dir: Option<PathBuf>,

    /// Invoke `cargo build` on the generated profile crate and verify runtime `--print-attestation` & `--list-modules`.
    #[arg(long)]
    compile: bool,

    /// Compile with `--release` when `--compile` is enabled.
    #[arg(long)]
    release: bool,

    /// Optional explicit `CARGO_TARGET_DIR` used when `--compile` is enabled.
    #[arg(long)]
    cargo_target_dir: Option<PathBuf>,

    /// Optional path to a 32-byte hex Ed25519 secret signing key file to sign `TCB_BUILD_ATTESTATION.json`.
    #[arg(long)]
    signing_key_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct SessionMoveArgs {
    /// Source node SQLite WAL session database path (`source.sqlite`).
    #[arg(long)]
    source_db: PathBuf,
    /// Destination node SQLite WAL session database path (`dest.sqlite`).
    #[arg(long)]
    dest_db: PathBuf,
    /// Durable 2PC coordinator SQLite WAL database path (`coordinator.sqlite`).
    #[arg(long)]
    coordinator_db: PathBuf,
    /// Non-zero numeric OMS v2 session ID to move.
    #[arg(long)]
    session_id: u64,
    /// Optional explicit non-zero 2PC move transaction ID (auto-assigned monotonically when omitted).
    #[arg(long)]
    tx_id: Option<u64>,
    /// Non-zero numeric source storage node ID (must differ from `--dest-node-id`).
    #[arg(long, default_value_t = 1)]
    source_node_id: u64,
    /// Non-zero numeric destination storage node ID (must differ from `--source-node-id`).
    #[arg(long, default_value_t = 2)]
    dest_node_id: u64,
    /// Optional non-zero numeric writer/engine ID assigned the active lease on destination.
    #[arg(long)]
    new_writer_id: Option<u64>,
}

#[derive(Debug, Args)]
struct SessionRecoverMoveArgs {
    /// Source node SQLite WAL session database path (`source.sqlite`).
    #[arg(long)]
    source_db: PathBuf,
    /// Destination node SQLite WAL session database path (`dest.sqlite`).
    #[arg(long)]
    dest_db: PathBuf,
    /// Durable 2PC coordinator SQLite WAL database path (`coordinator.sqlite`).
    #[arg(long)]
    coordinator_db: PathBuf,
    /// Non-zero 2PC move transaction ID to recover.
    #[arg(long)]
    tx_id: u64,
    /// Optional non-zero writer/engine ID restored on `--source-db` if conservative abort is required.
    #[arg(long)]
    fallback_writer_id: Option<u64>,
}

#[derive(Debug, Args)]
struct InstallOciArgs {
    /// Digest-pinned OCI module URI (`oci://<host[:port]>/<namespace>/<repo>@sha256:<64-hex>`).
    #[arg(long)]
    oci_ref: String,
    /// Path to the Ed25519-signed OCI attestation envelope JSON (`OciAttestationEnvelope`).
    #[arg(long)]
    attestation_file: PathBuf,
    /// Independently bootstrapped trust root identifier expected on the attestation.
    #[arg(long, visible_alias = "trust-root")]
    trust_root_id: String,
    /// Independently bootstrapped 64-char hex Ed25519 verifying public key.
    #[arg(long, visible_alias = "pubkey")]
    public_key_hex: String,
    /// Local OMS host data directory (must reside outside project repositories).
    #[arg(long)]
    data_dir: PathBuf,
    /// Optional project directory binding installation to `project:<DIR>` context scope.
    #[arg(long)]
    project_dir: Option<PathBuf>,
    /// Optional explicit execution context scope (`user` or `project:/path`) when `--project-dir` is omitted.
    #[arg(long)]
    context: Option<String>,
    /// Stage & publish immutable generation without activating if no host grant exists.
    #[arg(long)]
    allow_ungranted: bool,
}

#[derive(Debug, Args)]
struct ImportMarketplaceArgs {
    /// Path to the untrusted legacy `oh-my-soup` or Claude Code plugin directory.
    #[arg(long)]
    plugin_dir: PathBuf,
    /// Destination local OMS v2 signed store directory.
    #[arg(long)]
    store_dir: PathBuf,
    /// Path to the Ed25519 secret signing key hex file used to sign `store-index.json`.
    #[arg(long)]
    secret_key_file: PathBuf,
    /// Optional publisher identifier override for the quarantined package.
    #[arg(long)]
    publisher_id: Option<String>,
    /// Optional store trust root ID (reuses existing `store-index.json` trust root or defaults to `oms-quarantine-store`).
    #[arg(long, visible_alias = "trust-root")]
    trust_root_id: Option<String>,
    /// Optional plugin name selector when `--plugin-dir` contains a multi-plugin `registry.json` / `marketplace.json`.
    #[arg(long)]
    plugin_name: Option<String>,
}

struct LiveFenceEpochAdapter {
    fence: LiveEpochFence,
}

impl EpochProvider for LiveFenceEpochAdapter {
    fn current_epochs(&self) -> EpochSnapshot {
        let cur = self.fence.current();
        EpochSnapshot {
            lease_epoch: cur.lease_epoch,
            policy_epoch: cur.policy_epoch,
            capability_epoch: cur.capability_epoch,
        }
    }
}

struct SqliteReceiptContributionResolver {
    store: SqliteSessionStore,
    session_id: SessionId,
    redactor: Option<StreamingLiteralRedactor>,
}

impl ContributionResolver for SqliteReceiptContributionResolver {
    fn resolve_contribution(&self, receipt: &InjectionReceipt) -> Option<String> {
        let bytes = self
            .store
            .load_receipt_content(&receipt.injection_id, self.session_id)
            .ok()?;
        // Older versions stored contributions without redacting them.
        let safe = match &self.redactor {
            Some(redactor) => redactor.redact_bytes(&bytes),
            None => bytes,
        };
        String::from_utf8(safe).ok()
    }
}

#[derive(Debug, Serialize)]
struct InitDevOutput {
    trust_root_id: String,
    store_dir: PathBuf,
    secret_key_path: PathBuf,
    public_key_path: PathBuf,
    public_key_hex: String,
    index_path: PathBuf,
    signature_path: PathBuf,
    signature_hex: String,
}

#[derive(Debug, Serialize)]
struct PublishDevOutput {
    trust_root_id: String,
    module_id: String,
    publisher_id: String,
    version: String,
    target_triple: String,
    artifact_digest: String,
    manifest_sha256: String,
    archive_rel_path: String,
    entrypoint_rel_path: String,
    total_targets_in_index: usize,
    signature_hex: String,
}

#[derive(Debug, Serialize)]
struct PublishTufOutput {
    trust_root_id: String,
    repo_dir: PathBuf,
    secret_key_path: PathBuf,
    public_key_path: PathBuf,
    bootstrap_root_path: PathBuf,
    key_id: u64,
    public_key_hex: String,
    threshold: u64,
    root_version: u64,
    targets_version: u64,
    snapshot_version: u64,
    timestamp_version: u64,
    expires_at_unix_secs: u64,
    module_id: String,
    publisher_id: String,
    version: String,
    target_triple: String,
    artifact_digest: String,
    manifest_sha256: String,
    archive_rel_path: String,
    entrypoint_rel_path: String,
    targets_sha256: String,
    snapshot_sha256: String,
    total_targets: usize,
}

#[derive(Debug, Serialize)]
struct SessionExportV4Output {
    session_id: u64,
    out_path: Option<PathBuf>,
    bytes_written: usize,
    line_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    jsonl_v4: Option<String>,
}

#[derive(Debug, Serialize)]
struct SessionImportV4Output {
    session_id: u64,
    active_branch_id: u64,
    revision: u64,
    lease_holder: u64,
    lease_epoch: u64,
    context_key: String,
    schema_version: String,
}

#[derive(Debug, Serialize)]
struct DaemonServeReadyOutput {
    status: &'static str,
    socket: PathBuf,
    daemon_pid: u32,
}

#[derive(Debug, Serialize)]
struct DaemonPingOutput {
    status: &'static str,
    socket: PathBuf,
    daemon_pid: u32,
}

#[derive(Debug, Serialize)]
struct GrantOutput {
    grant_id: String,
    module_id: String,
    version: String,
    target_triple: String,
    artifact_digest: String,
    trust_root_id: String,
    context_key: String,
    policy_epoch: u64,
    capability_epoch: u64,
    granted_capabilities_count: usize,
}

#[derive(Debug, Serialize)]
struct InstallOutput {
    module_id: String,
    version: String,
    target_triple: String,
    trust_root_id: String,
    artifact_digest: String,
    activated: bool,
    generation_dir: PathBuf,
    entrypoint_path: PathBuf,
    discovered_tools: Vec<String>,
    grant_authorized: bool,
}

#[derive(Debug, Serialize)]
struct RunSummaryOutput {
    session_id: u64,
    branch_id: u64,
    run_id: u64,
    turn_id: u64,
    resumed: bool,
    context_key: String,
    steps_executed: usize,
    final_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    thinking_summary: Option<String>,
    finish_reason: String,
    tool_results_count: usize,
    frozen_receipts_count: usize,
    replayed_receipt_ids: Vec<String>,
    recovered_effects_count: usize,
    loaded_modules: Vec<String>,
}

#[derive(Debug, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "serialized JSON report; each flag is a distinct audit fact"
)]
struct ComputeTcbDigestOutput {
    crate_name: String,
    crate_version: String,
    source_dir: PathBuf,
    tree_sha256: String,
    audited_files: Vec<String>,
    has_build_rs: bool,
    build_script_rel_path: Option<String>,
    build_script_sha256: Option<String>,
    is_proc_macro: bool,
    forbids_unsafe: bool,
    allows_unsafe_attr: bool,
    has_unsafe_token: bool,
    is_strictly_safe_rust: bool,
}

#[derive(Debug, Serialize)]
struct BuildProfileOutput {
    profile_name: String,
    binary_name: String,
    output_dir: PathBuf,
    cargo_toml_path: PathBuf,
    main_rs_path: PathBuf,
    attestation_path: PathBuf,
    attestation_sha256: String,
    verus_kernel_tree_sha256: String,
    signed: bool,
    signer_public_key_hex: Option<String>,
    signature_hex: Option<String>,
    static_tcb_crates_count: usize,
    bundled_confined_artifacts_count: usize,
    bundled_artifact_paths: Vec<PathBuf>,
    compiled_binary_path: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct SessionMoveOutput {
    tx_id: u64,
    session_id: u64,
    source_node_id: u64,
    dest_node_id: u64,
    committed_revision: u64,
    snapshot_digest_hex: String,
    source_final_epoch: u64,
    staged_dest_prepare_epoch: u64,
    dest_active_epoch: u64,
    dest_lease_holder: u64,
    coordinator_decision: String,
    source_move_state: String,
    dest_move_state: String,
}

#[derive(Debug, Serialize)]
struct SessionRecoverMoveOutput {
    tx_id: u64,
    outcome: &'static str,
    session_id: u64,
    revision: u64,
    active_lease_holder: u64,
    active_lease_epoch: u64,
    snapshot_digest_hex: Option<String>,
    source_move_state: String,
    dest_move_state: Option<String>,
}

#[derive(Debug, Serialize)]
struct InstallOciOutput {
    oci_ref: String,
    module_id: String,
    version: String,
    target_triple: String,
    trust_root_id: String,
    artifact_digest: String,
    activated: bool,
    generation_dir: PathBuf,
    entrypoint_path: PathBuf,
    discovered_tools: Vec<String>,
    grant_authorized: bool,
}

#[derive(Debug, Serialize)]
struct ImportMarketplaceOutput {
    trust_root_id: String,
    public_key_hex: String,
    store_dir: PathBuf,
    index_path: PathBuf,
    signature_path: PathBuf,
    source_format: LegacyPluginFormat,
    legacy_plugin_name: String,
    marketplace_name: Option<String>,
    module_id: String,
    publisher_id: String,
    version: String,
    target_triple: String,
    trust_class: TrustClass,
    transport: ModuleTransport,
    artifact_digest: String,
    manifest_sha256: String,
    archive_rel_path: String,
    entrypoint_rel_path: String,
    skills_count: usize,
    commands_count: usize,
    rules_count: usize,
    prompts_count: usize,
    mcp_servers_count: usize,
    required_capabilities_count: usize,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let json_output = cli.json;
    let res = rt.block_on(dispatch(cli));
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            if json_output {
                let payload = serde_json::json!({ "error": msg });
                eprintln!("{payload}");
            } else {
                eprintln!("error: {msg}");
            }
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(cli: Cli) -> CliResult<()> {
    let json_output = cli.json;
    match cli.command {
        None => cmd_tui(TuiArgs::default()).await,
        Some(Commands::Tui(args)) => cmd_tui(args).await,
        Some(Commands::Store { command }) => match command {
            StoreCommands::InitDev(args) => cmd_store_init_dev(args, json_output),
            StoreCommands::PublishDev(args) => cmd_store_publish_dev(&args, json_output),
            StoreCommands::PublishTuf(args) => cmd_store_publish_tuf(args, json_output),
            StoreCommands::Grant(args) => cmd_store_grant(args, json_output).await,
            StoreCommands::Install(args) => cmd_store_install(args, json_output).await,
            StoreCommands::InstallTuf(args) => cmd_store_install_tuf(args, json_output).await,
            StoreCommands::InstallOci(args) => cmd_store_install_oci(args, json_output).await,
            StoreCommands::ImportMarketplace(args) => {
                cmd_store_import_marketplace(args, json_output)
            }
            StoreCommands::Verify(args) => cmd_store_verify(args, json_output),
        },
        Some(Commands::Profile { command }) => match command {
            ProfileCommands::Show(args) => cmd_profile_show(args, json_output),
        },
        Some(Commands::Session { command }) => match command {
            SessionCommands::ImportV3(args) => cmd_session_import_v3(&args, json_output),
            SessionCommands::ExportV4(args) => cmd_session_export_v4(&args, json_output),
            SessionCommands::ImportV4(args) => cmd_session_import_v4(&args, json_output),
            SessionCommands::Move(args) => cmd_session_move(&args, json_output),
            SessionCommands::RecoverMove(args) => cmd_session_recover_move(&args, json_output),
        },
        Some(Commands::Daemon { command }) => match command {
            DaemonCommands::Serve(args) => cmd_daemon_serve(args, json_output).await,
            DaemonCommands::Ping(args) => cmd_daemon_ping(args, json_output).await,
        },
        Some(Commands::Build(args)) => cmd_build(args, json_output),
        Some(Commands::Run(args)) => cmd_run(args, json_output).await,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn parse_context_scope(raw: &str) -> CliResult<(ExecutionContextScope, Option<PathBuf>)> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("user") || trimmed.eq_ignore_ascii_case("user_global") {
        return Ok((ExecutionContextScope::UserGlobal, None));
    }
    if let Some(path_str) = trimmed.strip_prefix("project:") {
        if path_str.trim().is_empty() {
            return Err("invalid --context `project:` (path must not be empty)".to_owned());
        }
        let path = PathBuf::from(path_str);
        let scope = project_context_scope(&path);
        return Ok((scope, Some(path)));
    }
    if let Some(profile_id) = trimmed.strip_prefix("profile:") {
        if profile_id.trim().is_empty() {
            return Err("invalid --context `profile:` (profile_id must not be empty)".to_owned());
        }
        return Ok((
            ExecutionContextScope::Profile {
                profile_id: profile_id.trim().to_owned(),
            },
            None,
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("session:") {
        let Some((sid_str, bid_str)) = rest.split_once(':') else {
            return Err(
                "invalid --context `session:...` (expected `session:<session_id>:<branch_id>`)"
                    .to_owned(),
            );
        };
        let sid: u64 = sid_str
            .parse()
            .map_err(|error| format!("invalid session_id `{sid_str}`: {error}"))?;
        let bid: u64 = bid_str
            .parse()
            .map_err(|error| format!("invalid branch_id `{bid_str}`: {error}"))?;
        if sid == 0 || bid == 0 {
            return Err("session_id and branch_id must be >= 1".to_owned());
        }
        return Ok((
            ExecutionContextScope::Session {
                session_id: SessionId::new(sid),
                branch_id: BranchId::new(bid),
            },
            None,
        ));
    }
    Err(format!(
        "unsupported --context `{raw}` (expected `user`, `project:/path`, `profile:<id>`, or `session:<sid>:<bid>`)"
    ))
}

fn write_file_with_mode(path: &Path, content: &[u8], mode: u32) -> CliResult<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink `{}`",
                path.display()
            ));
        }
    }

    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write inside symlinked directory `{}`",
                parent.display()
            ));
        }
    } else {
        fs::create_dir_all(parent).map_err(|error| {
            format!("failed to create directory `{}`: {error}", parent.display())
        })?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target filename `{}`", path.display()))?;

    let mut attempts = 0u32;
    let (mut tmp_file, tmp_path) = loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let candidate = parent.join(format!(
            ".{file_name}.oms-tmp-{}-{nanos}-{seq}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&candidate)
        {
            Ok(file) => break (file, candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 16 => {
                attempts += 1;
            }
            Err(error) => {
                return Err(format!(
                    "failed to create atomic temp file `{}`: {error}",
                    candidate.display()
                ));
            }
        }
    };

    let write_res = (|| -> CliResult<()> {
        tmp_file
            .write_all(content)
            .map_err(|error| format!("failed to write `{}`: {error}", tmp_path.display()))?;
        tmp_file
            .sync_all()
            .map_err(|error| format!("failed to fsync `{}`: {error}", tmp_path.display()))?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)).map_err(|error| {
            format!(
                "failed to set mode {:o} on `{}`: {error}",
                mode,
                tmp_path.display()
            )
        })?;
        drop(tmp_file);

        // Re-check target is not a symlink right before atomic rename.
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to overwrite symlink `{}`",
                    path.display()
                ));
            }
        }

        fs::rename(&tmp_path, path).map_err(|error| {
            format!(
                "failed to atomically rename `{}` to `{}`: {error}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temp file cleanup; the write error is returned"
        )]
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn build_cli_api_key_redactor(api_key: &str) -> CliResult<StreamingLiteralRedactor> {
    let max_pattern_bytes = api_key.len().max(DEFAULT_MAX_PATTERN_BYTES);
    let redaction_rules = if api_key.len() < MIN_REDACTED_KEY_BYTES {
        Vec::new()
    } else {
        vec![ProtectedSecret::new(
            "provider_api_key",
            api_key.as_bytes().to_vec(),
            b"[REDACTED]".to_vec(),
        )]
    };
    StreamingLiteralRedactor::new(redaction_rules, max_pattern_bytes)
        .map_err(|error| format!("failed to build streaming secret redactor: {error}"))
}

fn print_json<T: Serialize>(value: &T) -> CliResult<()> {
    let serialized = serde_json::to_string_pretty(value)
        .map_err(|error| format!("failed to serialize JSON output: {error}"))?;
    println!("{}", escape_json_controls(&serialized));
    Ok(())
}

// ============================================================================
// Subcommand 1: `oms store init-dev`
// ============================================================================

fn cmd_store_init_dev(args: InitDevArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|error| format!("invalid --trust-root: {error}"))?;

    let keypair = StoreKeypair::generate();
    let secret_hex = keypair.secret_key_hex();
    let pubkey_hex = keypair.public_key_hex();

    // Sanity-check hex encoding round-trip (uses `hex` crate explicitly).
    let decoded_pub = hex::decode(&pubkey_hex)
        .map_err(|error| format!("internal error decoding generated public key hex: {error}"))?;
    if decoded_pub.len() != 32 {
        return Err("internal error: generated Ed25519 public key was not 32 bytes".to_owned());
    }

    write_file_with_mode(&args.key_out, format!("{secret_hex}\n").as_bytes(), 0o600)?;
    write_file_with_mode(
        &args.pubkey_out,
        format!("{pubkey_hex}\n").as_bytes(),
        0o644,
    )?;

    let (trusted_root, _index, sig_hex) = sign_local_store(
        &args.store_dir,
        trust_root_id.clone(),
        &keypair,
        Vec::new(),
        now_unix_secs(),
    )
    .map_err(|error| format!("failed to initialize signed local store: {error}"))?;

    let out = InitDevOutput {
        trust_root_id: trust_root_id.as_str().to_owned(),
        store_dir: args.store_dir,
        secret_key_path: args.key_out,
        public_key_path: args.pubkey_out,
        public_key_hex: pubkey_hex,
        index_path: trusted_root.index_path(),
        signature_path: trusted_root.signature_path(),
        signature_hex: sig_hex,
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Initialized signed dev store:");
        println!("  trust_root : {}", out.trust_root_id);
        println!("  store_dir  : {}", out.store_dir.display());
        println!(
            "  secret_key : {} (mode 0600)",
            out.secret_key_path.display()
        );
        println!("  public_key : {}", out.public_key_path.display());
        println!("  pubkey_hex : {}", out.public_key_hex);
        println!("  index_path : {}", out.index_path.display());
        println!("  sig_path   : {}", out.signature_path.display());
    }
    Ok(())
}

// ============================================================================
// Subcommand 2: `oms store publish-dev`
// ============================================================================

fn cmd_store_publish_dev(args: &PublishDevArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|error| format!("invalid --trust-root: {error}"))?;

    let secret_hex = fs::read_to_string(&args.key_file).map_err(|error| {
        format!(
            "failed to read --key-file `{}`: {error}",
            args.key_file.display()
        )
    })?;
    let keypair = StoreKeypair::from_secret_hex(&secret_hex).map_err(|error| {
        format!(
            "invalid Ed25519 secret key in `{}`: {error}",
            args.key_file.display()
        )
    })?;

    let manifest_toml = fs::read_to_string(&args.manifest).map_err(|error| {
        format!(
            "failed to read --manifest `{}`: {error}",
            args.manifest.display()
        )
    })?;
    let manifest = ModuleManifest::from_toml_str(&manifest_toml).map_err(|error| {
        format!(
            "invalid module manifest `{}`: {error}",
            args.manifest.display()
        )
    })?;

    let binary_bytes = fs::read(&args.binary).map_err(|error| {
        format!(
            "failed to read --binary `{}`: {error}",
            args.binary.display()
        )
    })?;

    // Keep the verified targets of an existing index. When only one of the two files is left,
    // verification fails here, so the index is not replaced by an empty one.
    let mut targets = if args.store_dir.join(STORE_INDEX_FILENAME).exists()
        || args.store_dir.join(STORE_INDEX_SIG_FILENAME).exists()
    {
        let existing_root = TrustedStoreRoot::new(
            trust_root_id.clone(),
            keypair.public_key_hex(),
            args.store_dir.clone(),
        )
        .map_err(|error| format!("failed to construct trust root for existing store: {error}"))?;
        let verified = existing_root.load_verified_index().map_err(|error| {
            format!("existing store index failed verification before publish: {error}")
        })?;
        verified.index.targets
    } else {
        Vec::new()
    };

    let packaged = package_module_tar_gz(&manifest, &binary_bytes, &[])
        .map_err(|error| format!("failed to package module archive: {error}"))?;
    let target = write_packaged_artifact_to_store(&args.store_dir, &trust_root_id, &packaged)
        .map_err(|error| format!("failed to write packaged artifact into store: {error}"))?;

    // Replace existing target with matching (module_id, version, target_triple), if any.
    targets.retain(|existing| {
        !(existing.module_id == target.module_id
            && existing.version == target.version
            && existing.target_triple == target.target_triple)
    });
    targets.push(target.clone());

    let (_trusted_root, signed_index, sig_hex) = sign_local_store(
        &args.store_dir,
        trust_root_id.clone(),
        &keypair,
        targets,
        now_unix_secs(),
    )
    .map_err(|error| format!("failed to sign updated store index: {error}"))?;

    let out = PublishDevOutput {
        trust_root_id: trust_root_id.as_str().to_owned(),
        module_id: target.module_id.as_str().to_owned(),
        publisher_id: target.publisher_id.as_str().to_owned(),
        version: target.version.to_string(),
        target_triple: target.target_triple.as_str().to_owned(),
        artifact_digest: target.artifact_digest.as_hex().to_owned(),
        manifest_sha256: target.manifest_sha256.as_hex().to_owned(),
        archive_rel_path: target.archive_rel_path.as_str().to_owned(),
        entrypoint_rel_path: target.entrypoint_rel_path.as_str().to_owned(),
        total_targets_in_index: signed_index.targets.len(),
        signature_hex: sig_hex,
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Published signed module artifact:");
        println!("  module_id       : {}@{}", out.module_id, out.version);
        println!("  publisher_id    : {}", out.publisher_id);
        println!("  trust_root      : {}", out.trust_root_id);
        println!("  target_triple   : {}", out.target_triple);
        println!("  artifact_sha256 : {}", out.artifact_digest);
        println!("  manifest_sha256 : {}", out.manifest_sha256);
        println!("  archive_path    : {}", out.archive_rel_path);
        println!("  targets_signed  : {}", out.total_targets_in_index);
    }
    Ok(())
}

// ============================================================================
// Subcommand 2b: `oms store publish-tuf` (Phase 2)
// ============================================================================

/// Read the targets of an existing `targets.json`, and the version that follows it.
///
/// The caller signs these entries again, so the file must carry a valid signature by `signer`.
/// Expired metadata is accepted, because publishing again is how it is renewed.
fn load_targets_signed_by(
    signer: &TufSigningKey,
    path: &Path,
    trust_root_id: &StoreTrustRootId,
) -> CliResult<(Vec<SignedTargetEntry>, u64)> {
    let raw = fs::read(path)
        .map_err(|error| format!("failed to read existing `{}`: {error}", path.display()))?;
    let parsed: SignedTufRole<TufTargetsRole> = serde_json::from_slice(&raw)
        .map_err(|error| format!("failed to parse existing `{}`: {error}", path.display()))?;
    let valid_signatures = parsed
        .count_valid_signatures(&BTreeMap::from([signer.public_key_entry()]))
        .map_err(|error| {
            format!(
                "failed to check signatures of existing `{}`: {error}",
                path.display()
            )
        })?;
    if valid_signatures == 0 {
        return Err(format!(
            "existing `{}` is not signed by the --key-in key; refusing to sign its entries",
            path.display()
        ));
    }
    parsed
        .signed
        .validate(trust_root_id)
        .map_err(|error| format!("existing `{}` is invalid: {error}", path.display()))?;
    Ok((
        parsed.signed.targets,
        parsed.signed.version.saturating_add(1),
    ))
}

/// Check that the operator can vouch for the `1.root.json` of an existing repository before it is
/// handed out as the trust anchor for clients.
///
/// The root must be signed by `signer`, or be identical to the copy that `bootstrap_out` already
/// holds outside the repository. A chain of rotated roots is no proof: whoever replaces
/// `1.root.json` can also add their own signature to `2.root.json`.
fn check_existing_root(
    signer: &TufSigningKey,
    root: &TufBootstrapRoot,
    root_bytes: &[u8],
    repo_dir: &Path,
    bootstrap_out: &Path,
) -> CliResult<()> {
    let valid_signatures = root
        .signed_root
        .count_valid_signatures(&BTreeMap::from([signer.public_key_entry()]))
        .map_err(|error| format!("failed to check signatures of existing 1.root.json: {error}"))?;
    if valid_signatures > 0 {
        return Ok(());
    }
    if let (Ok(repo_path), Ok(copy_path)) =
        (fs::canonicalize(repo_dir), fs::canonicalize(bootstrap_out))
    {
        if !copy_path.starts_with(&repo_path)
            && fs::read(&copy_path).is_ok_and(|copy| copy == root_bytes)
        {
            return Ok(());
        }
    }
    Err(format!(
        "existing `{}` is not signed by the --key-in key and does not match a trusted copy at --bootstrap-out `{}`; if the root key was rotated, put your own copy of the original 1.root.json there first",
        repo_dir.join("1.root.json").display(),
        bootstrap_out.display()
    ))
}

fn cmd_store_publish_tuf(args: PublishTufArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|error| format!("invalid --trust-root: {error}"))?;
    if args.threshold == 0 {
        return Err("--threshold must be >= 1".to_owned());
    }
    if args.threshold > 1 {
        return Err(
            "single-key CLI publish-tuf requires --threshold 1 (use TufRepositoryPublisher API for multi-key quorums)"
                .to_owned(),
        );
    }

    let signer = match &args.key_in {
        Some(key_in_path) => {
            let secret_hex = fs::read_to_string(key_in_path).map_err(|error| {
                format!(
                    "failed to read --key-in `{}`: {error}",
                    key_in_path.display()
                )
            })?;
            TufSigningKey::from_secret_hex(1, &secret_hex).map_err(|error| {
                format!(
                    "invalid Ed25519 secret key in `{}`: {error}",
                    key_in_path.display()
                )
            })?
        }
        None => TufSigningKey::generate(1),
    };

    let secret_hex = signer.keypair.secret_key_hex();
    let pubkey_hex = signer.public_key_hex();
    write_file_with_mode(&args.key_out, format!("{secret_hex}\n").as_bytes(), 0o600)?;
    write_file_with_mode(
        &args.pubkey_out,
        format!("{pubkey_hex}\n").as_bytes(),
        0o644,
    )?;

    let manifest_toml = fs::read_to_string(&args.manifest).map_err(|error| {
        format!(
            "failed to read --manifest `{}`: {error}",
            args.manifest.display()
        )
    })?;
    let manifest = ModuleManifest::from_toml_str(&manifest_toml).map_err(|error| {
        format!(
            "invalid module manifest `{}`: {error}",
            args.manifest.display()
        )
    })?;
    let binary_bytes = fs::read(&args.binary).map_err(|error| {
        format!(
            "failed to read --binary `{}`: {error}",
            args.binary.display()
        )
    })?;

    let now = now_unix_secs();
    let expires_at = now.saturating_add(args.expires_in_secs.max(60));

    let publisher = TufRepositoryPublisher::new(&args.repo_dir, trust_root_id.clone())
        .map_err(|error| format!("failed to initialize TUF repository publisher: {error}"))?;

    // Preserve existing targets and bump metadata version if updating an existing TUF repo with `--key-in`.
    // This runs before anything is written to the repository.
    let existing_targets_path = args.repo_dir.join("targets.json");
    let (mut targets, auto_version) = if args.key_in.is_some() && existing_targets_path.exists() {
        load_targets_signed_by(&signer, &existing_targets_path, &trust_root_id)?
    } else {
        (Vec::new(), 1u64)
    };

    // Preserve existing `1.root.json` if updating with `--key-in`, otherwise publish initial root v1.
    let existing_root_path = args.repo_dir.join("1.root.json");
    let (root_version, bootstrap_bytes) = if args.key_in.is_some() && existing_root_path.exists() {
        let bytes = fs::read(&existing_root_path).map_err(|error| {
            format!(
                "failed to read existing `{}`: {error}",
                existing_root_path.display()
            )
        })?;
        let parsed = TufBootstrapRoot::from_json_bytes(trust_root_id.clone(), &bytes, now)
            .map_err(|error| format!("existing 1.root.json failed validation: {error}"))?;
        check_existing_root(
            &signer,
            &parsed,
            &bytes,
            &args.repo_dir,
            &args.bootstrap_out,
        )?;
        (parsed.signed_root.signed.version, bytes)
    } else {
        let keys = BTreeMap::from([signer.public_key_entry()]);
        let signed_root = publisher
            .publish_initial_root(args.threshold, keys, &[&signer], expires_at)
            .map_err(|error| format!("failed to publish initial TUF 1.root.json: {error}"))?;
        let bytes = signed_root
            .to_pretty_json_bytes()
            .map_err(|error| format!("failed to serialize 1.root.json: {error}"))?;
        (signed_root.signed.version, bytes)
    };
    write_file_with_mode(&args.bootstrap_out, &bootstrap_bytes, 0o644)?;

    let meta_version = args.metadata_version.unwrap_or(auto_version);
    if meta_version == 0 {
        return Err("--metadata-version must be >= 1".to_owned());
    }

    let packaged = package_module_tar_gz(&manifest, &binary_bytes, &[])
        .map_err(|error| format!("failed to package module archive: {error}"))?;
    let target = publisher
        .add_packaged_artifact(&packaged)
        .map_err(|error| format!("failed to write packaged artifact to TUF repo: {error}"))?;

    targets.retain(|existing| {
        !(existing.module_id == target.module_id
            && existing.version == target.version
            && existing.target_triple == target.target_triple)
    });
    targets.push(target.clone());

    let release = publisher
        .publish_metadata(
            meta_version,
            meta_version,
            meta_version,
            targets,
            &[&signer],
            expires_at,
        )
        .map_err(|error| format!("failed to publish signed TUF metadata: {error}"))?;

    let out = PublishTufOutput {
        trust_root_id: trust_root_id.as_str().to_owned(),
        repo_dir: args.repo_dir,
        secret_key_path: args.key_out,
        public_key_path: args.pubkey_out,
        bootstrap_root_path: args.bootstrap_out,
        key_id: signer.key_id,
        public_key_hex: pubkey_hex,
        threshold: args.threshold,
        root_version,
        targets_version: release.targets.signed.version,
        snapshot_version: release.snapshot.signed.version,
        timestamp_version: release.timestamp.signed.version,
        expires_at_unix_secs: expires_at,
        module_id: target.module_id.as_str().to_owned(),
        publisher_id: target.publisher_id.as_str().to_owned(),
        version: target.version.to_string(),
        target_triple: target.target_triple.as_str().to_owned(),
        artifact_digest: target.artifact_digest.as_hex().to_owned(),
        manifest_sha256: target.manifest_sha256.as_hex().to_owned(),
        archive_rel_path: target.archive_rel_path.as_str().to_owned(),
        entrypoint_rel_path: target.entrypoint_rel_path.as_str().to_owned(),
        targets_sha256: release.targets_sha256.as_hex().to_owned(),
        snapshot_sha256: release.snapshot_sha256.as_hex().to_owned(),
        total_targets: release.targets.signed.targets.len(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Published signed TUF repository:");
        println!("  trust_root      : {}", out.trust_root_id);
        println!("  repo_dir        : {}", out.repo_dir.display());
        println!("  bootstrap_root  : {}", out.bootstrap_root_path.display());
        println!("  module_id       : {}@{}", out.module_id, out.version);
        println!("  artifact_sha256 : {}", out.artifact_digest);
        println!(
            "  role_versions   : root={}, targets={}, snapshot={}, timestamp={}",
            out.root_version, out.targets_version, out.snapshot_version, out.timestamp_version
        );
    }
    Ok(())
}

// ============================================================================
// Subcommand 3: `oms store grant`
// ============================================================================

async fn cmd_store_grant(args: GrantArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|error| format!("invalid --trust-root: {error}"))?;
    let (context, project_path) = parse_context_scope(&args.context)?;

    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open HostGrantStore: {error}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|error| format!("unsafe grant store location: {error}"))?;
    }

    let host_target = current_target_triple();
    let target = match (
        &args.store_root,
        &args.pubkey,
        &args.repo_url,
        &args.bootstrap_root,
    ) {
        (Some(store_root), Some(pubkey), None, None) => {
            let store_cfg = StoreConfig::from_source(
                trust_root_id,
                pubkey.trim().to_owned(),
                store_root.trim(),
            );
            let trusted_root = store_cfg
                .admit_phase1()
                .map_err(|error| format!("store rejected by Phase 1 policy: {error}"))?;
            let verified_index = trusted_root
                .load_verified_index()
                .map_err(|error| format!("failed to verify store index: {error}"))?;
            verified_index
                .index
                .resolve_target(&args.module, args.version.as_deref(), &host_target)
                .map_err(|error| {
                    format!(
                        "failed to resolve module `{}` in store: {error}",
                        args.module
                    )
                })?
                .clone()
        }
        (None, None, Some(repo_url), Some(bootstrap_path)) => {
            let now = now_unix_secs();
            let bootstrap = TufBootstrapRoot::from_path(trust_root_id.clone(), bootstrap_path, now)
                .map_err(|error| format!("failed to load TUF --bootstrap-root: {error}"))?;
            let tuf_cfg = TufRemoteStoreConfig::new(trust_root_id, repo_url.trim(), bootstrap)
                .map_err(|error| format!("invalid TUF remote configuration: {error}"))?
                .with_offline(args.offline);
            let store_mgr = StoreManager::new(args.data_dir.clone(), grant_store.clone());
            let tuf_state = store_mgr
                .open_tuf_state_store()
                .map_err(|error| format!("failed to open TufStateStore: {error}"))?;
            if let Some(ref proj) = project_path {
                tuf_state
                    .assert_outside_project(proj)
                    .map_err(|error| format!("unsafe TUF state store location: {error}"))?;
            }
            let client = TufRemoteClient::new(tuf_cfg, tuf_state)
                .map_err(|error| format!("failed to initialize TUF client: {error}"))?;
            let catalog = client
                .sync_verified_targets_at(now)
                .await
                .map_err(|error| format!("failed to verify TUF remote metadata: {error}"))?;
            catalog
                .targets
                .signed
                .resolve_target(&args.module, args.version.as_deref(), &host_target)
                .map_err(|error| {
                    format!(
                        "failed to resolve module `{}` in TUF targets: {error}",
                        args.module
                    )
                })?
                .clone()
        }
        _ => {
            return Err(
                "specify either (--store-root <DIR> --pubkey <HEX>) for a local signed store or (--repo-url <URL> --bootstrap-root <ROOT_JSON>) for a TUF remote repository"
                    .to_owned(),
            );
        }
    };

    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|error| format!("failed to read current policy_epoch: {error}"))?;
    let identity = target.module_identity();
    let record = grant_store
        .grant(
            &identity,
            &context,
            target.requested_capabilities.clone(),
            policy_epoch,
            None,
        )
        .map_err(|error| format!("failed to persist local host grant: {error}"))?;

    let out = GrantOutput {
        grant_id: record.grant_id,
        module_id: identity.module_id.as_str().to_owned(),
        version: identity.version.to_string(),
        target_triple: identity.target_triple.as_str().to_owned(),
        artifact_digest: identity.artifact_digest.as_hex().to_owned(),
        trust_root_id: identity.store_trust_root_id.as_str().to_owned(),
        context_key: execution_context_key(&context),
        policy_epoch: record.policy_epoch.as_u64(),
        capability_epoch: record.capability_epoch.as_u64(),
        granted_capabilities_count: record.capabilities.len(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Recorded context-bound host grant:");
        println!("  grant_id         : {}", out.grant_id);
        println!("  module           : {}@{}", out.module_id, out.version);
        println!("  artifact_sha256  : {}", out.artifact_digest);
        println!("  context_key      : {}", out.context_key);
        println!("  policy_epoch     : {}", out.policy_epoch);
        println!("  capability_epoch : {}", out.capability_epoch);
        println!("  capabilities     : {}", out.granted_capabilities_count);
    }
    Ok(())
}

// ============================================================================
// Subcommand 4: `oms store install`
// ============================================================================

async fn cmd_store_install(args: InstallArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|error| format!("invalid --trust-root: {error}"))?;
    let (context, project_path) = parse_context_scope(&args.context)?;

    let store_cfg = StoreConfig::from_source(
        trust_root_id,
        args.pubkey.trim().to_owned(),
        args.store_root.trim(),
    );

    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open HostGrantStore: {error}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|error| format!("unsafe grant store location: {error}"))?;
    }
    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|error| format!("failed to read current policy_epoch: {error}"))?;

    let store_mgr = StoreManager::new(args.data_dir, grant_store);
    let installed = store_mgr
        .install_from_store_config(
            &store_cfg,
            &args.module_id,
            args.version.as_deref(),
            &context,
            policy_epoch,
            args.allow_ungranted,
        )
        .await
        .map_err(|error| format!("module install failed: {error}"))?;

    let discovered_tools: Vec<String> = installed
        .discovered_tools
        .iter()
        .map(|tool| tool.tool_id.clone())
        .collect();

    let out = InstallOutput {
        module_id: installed.identity.module_id.as_str().to_owned(),
        version: installed.identity.version.to_string(),
        target_triple: installed.identity.target_triple.as_str().to_owned(),
        trust_root_id: installed.identity.store_trust_root_id.as_str().to_owned(),
        artifact_digest: installed.identity.artifact_digest.as_hex().to_owned(),
        activated: installed.activated,
        generation_dir: installed.generation_dir,
        entrypoint_path: installed.entrypoint_path,
        discovered_tools,
        grant_authorized: installed.grant_check.is_authorized(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Installed confined module:");
        println!("  module           : {}@{}", out.module_id, out.version);
        println!("  trust_root       : {}", out.trust_root_id);
        println!("  artifact_sha256  : {}", out.artifact_digest);
        println!("  activated        : {}", out.activated);
        println!("  generation_dir   : {}", out.generation_dir.display());
        println!("  entrypoint       : {}", out.entrypoint_path.display());
        println!("  discovered_tools : [{}]", out.discovered_tools.join(", "));
    }
    Ok(())
}

// ============================================================================
// Subcommand 4b: `oms store install-tuf` (Phase 2)
// ============================================================================

async fn cmd_store_install_tuf(args: InstallTufArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|error| format!("invalid --trust-root: {error}"))?;
    let (context, project_path) = parse_context_scope(&args.context)?;

    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open HostGrantStore: {error}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|error| format!("unsafe grant store location: {error}"))?;
    }
    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|error| format!("failed to read current policy_epoch: {error}"))?;

    let store_mgr = StoreManager::new(args.data_dir, grant_store);
    let tuf_state = store_mgr
        .open_tuf_state_store()
        .map_err(|error| format!("failed to open TufStateStore: {error}"))?;
    if let Some(ref proj) = project_path {
        tuf_state
            .assert_outside_project(proj)
            .map_err(|error| format!("unsafe TUF state store location: {error}"))?;
    }

    let now = now_unix_secs();
    let bootstrap = TufBootstrapRoot::from_path(trust_root_id.clone(), &args.bootstrap_root, now)
        .map_err(|error| format!("failed to load TUF --bootstrap-root: {error}"))?;
    let tuf_cfg = TufRemoteStoreConfig::new(trust_root_id, args.repo_url.trim(), bootstrap)
        .map_err(|error| format!("invalid TUF remote configuration: {error}"))?
        .with_offline(args.offline);

    let installed = store_mgr
        .install_from_tuf_remote_at(
            &tuf_cfg,
            &tuf_state,
            &args.module_id,
            args.version.as_deref(),
            &context,
            policy_epoch,
            args.allow_ungranted,
            now,
        )
        .await
        .map_err(|error| format!("TUF module install failed: {error}"))?;

    let discovered_tools: Vec<String> = installed
        .discovered_tools
        .iter()
        .map(|tool| tool.tool_id.clone())
        .collect();

    let out = InstallOutput {
        module_id: installed.identity.module_id.as_str().to_owned(),
        version: installed.identity.version.to_string(),
        target_triple: installed.identity.target_triple.as_str().to_owned(),
        trust_root_id: installed.identity.store_trust_root_id.as_str().to_owned(),
        artifact_digest: installed.identity.artifact_digest.as_hex().to_owned(),
        activated: installed.activated,
        generation_dir: installed.generation_dir,
        entrypoint_path: installed.entrypoint_path,
        discovered_tools,
        grant_authorized: installed.grant_check.is_authorized(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Installed TUF-verified confined module:");
        println!("  module           : {}@{}", out.module_id, out.version);
        println!("  trust_root       : {}", out.trust_root_id);
        println!("  artifact_sha256  : {}", out.artifact_digest);
        println!("  activated        : {}", out.activated);
        println!("  generation_dir   : {}", out.generation_dir.display());
        println!("  entrypoint       : {}", out.entrypoint_path.display());
        println!("  discovered_tools : [{}]", out.discovered_tools.join(", "));
    }
    Ok(())
}

// ============================================================================
// Subcommand 5: `oms store verify`
// ============================================================================

fn cmd_store_verify(args: VerifyArgs, json_output: bool) -> CliResult<()> {
    let (context, _project_path) = parse_context_scope(&args.context)?;
    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open HostGrantStore: {error}"))?;
    let store_mgr = StoreManager::new(args.data_dir, grant_store);

    let report = store_mgr
        .verify_installed(&args.module_id, &context)
        .map_err(|error| format!("verification failed for `{}`: {error}", args.module_id))?;

    if !report.grant_check.is_authorized() {
        if json_output {
            print_json(&report)?;
        }
        return Err(format!(
            "module `{}` integrity passed but is NOT authorized in context `{}`: {:?}",
            args.module_id,
            execution_context_key(&context),
            report.grant_check
        ));
    }

    if json_output {
        print_json(&report)?;
    } else {
        let tools: Vec<&str> = report
            .discovered_tools
            .iter()
            .map(|tool| tool.tool_id.as_str())
            .collect();
        println!("Verified installed module:");
        println!(
            "  module           : {}@{}",
            report.identity.module_id, report.identity.version
        );
        println!(
            "  trust_root       : {}",
            report.identity.store_trust_root_id
        );
        println!(
            "  artifact_sha256  : {}",
            report.identity.artifact_digest.as_hex()
        );
        println!("  verified_files   : {}", report.verified_file_count);
        println!("  lockfile_ok      : {}", report.lockfile_verified);
        println!("  grant_authorized : true");
        println!("  discovered_tools : [{}]", tools.join(", "));
    }
    Ok(())
}

// ============================================================================
// Subcommand 6: `oms profile show`
// ============================================================================

fn cmd_profile_show(args: ProfileShowArgs, json_output: bool) -> CliResult<()> {
    let (context, _project_path) = parse_context_scope(&args.context)?;
    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open HostGrantStore: {error}"))?;
    let store_mgr = StoreManager::new(args.data_dir, grant_store);

    let summary = store_mgr
        .show_profile(&context)
        .map_err(|error| format!("failed to inspect profile: {error}"))?;

    if json_output {
        print_json(&summary)?;
    } else {
        println!("OMS Profile Summary:");
        println!("  context_key      : {}", summary.context_key);
        println!("  data_root        : {}", summary.data_root.display());
        println!("  lockfile         : {}", summary.lockfile_path.display());
        println!("  policy_epoch     : {}", summary.policy_epoch.as_u64());
        println!("  capability_epoch : {}", summary.capability_epoch.as_u64());
        println!("  active_modules   : {}", summary.active_modules.len());
        for module in &summary.active_modules {
            let tools: Vec<&str> = module
                .discovered_tools
                .iter()
                .map(|tool| tool.tool_id.as_str())
                .collect();
            #[expect(
                clippy::string_slice,
                reason = "an ArtifactDigest is 64 ASCII hex characters"
            )]
            let digest_prefix = &module.identity.artifact_digest.as_hex()[..16];
            println!(
                "    - {}@{} (trust_root={}, digest={}..., authorized={}, tools=[{}])",
                module.identity.module_id,
                module.identity.version,
                module.identity.store_trust_root_id,
                digest_prefix,
                module.grant_check.is_authorized(),
                tools.join(", ")
            );
        }
        println!("  context_grants   : {}", summary.context_grants.len());
    }
    Ok(())
}

// ============================================================================
// Subcommand 6b: `oms session {import-v3, export-v4, import-v4}` (Phase 2)
// ============================================================================

fn cmd_session_import_v3(args: &SessionImportV3Args, json_output: bool) -> CliResult<()> {
    if args.session_id == 0 {
        return Err("--session-id must be >= 1".to_owned());
    }
    fs::create_dir_all(&args.data_dir).map_err(|error| {
        format!(
            "failed to create --data-dir `{}`: {error}",
            args.data_dir.display()
        )
    })?;

    let jsonl_text = fs::read_to_string(&args.jsonl)
        .map_err(|error| format!("failed to read --jsonl `{}`: {error}", args.jsonl.display()))?;
    let store = SqliteSessionStore::open(args.data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;

    let writer_id = EngineId::new(u64::from(std::process::id()).max(1));
    let report = store
        .import_jsonl_v3(
            &jsonl_text,
            SessionId::new(args.session_id),
            writer_id,
            LeaseEpoch::initial(),
        )
        .map_err(|error| format!("JSONL v3 import failed: {error}"))?;

    if json_output {
        print_json(&report)?;
    } else {
        println!("Imported legacy JSONL v3 session:");
        println!(
            "  session_id         : {}",
            report.header.session_id.as_u64()
        );
        println!("  legacy_session_id  : {}", report.legacy_session_id);
        println!("  legacy_cwd         : {}", report.legacy_cwd);
        if let Some(ref title) = report.title {
            println!("  title              : {title}");
        }
        println!("  total_v3_entries   : {}", report.total_v3_entries);
        println!("  active_branch_len  : {}", report.active_branch_v3_entries);
        println!("  imported_messages  : {}", report.imported_message_count);
        println!("  paired_tool_calls  : {}", report.paired_tool_call_count);
    }
    Ok(())
}

fn cmd_session_export_v4(args: &SessionExportV4Args, json_output: bool) -> CliResult<()> {
    if args.session_id == 0 {
        return Err("--session-id must be >= 1".to_owned());
    }
    let store = SqliteSessionStore::open(args.data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let exported = store
        .export_jsonl_v4(SessionId::new(args.session_id))
        .map_err(|error| format!("JSONL v4 export failed: {error}"))?;
    let line_count = exported.lines().count();

    if let Some(ref out_path) = args.out {
        write_file_with_mode(out_path, exported.as_bytes(), 0o600)?;
        let out = SessionExportV4Output {
            session_id: args.session_id,
            out_path: Some(out_path.clone()),
            bytes_written: exported.len(),
            line_count,
            jsonl_v4: None,
        };
        if json_output {
            print_json(&out)?;
        } else {
            println!("Exported OMS v2 JSONL v4 session:");
            println!("  session_id    : {}", out.session_id);
            println!("  out_path      : {}", out_path.display());
            println!("  bytes_written : {}", out.bytes_written);
            println!("  line_count    : {}", out.line_count);
        }
    } else if json_output {
        let out = SessionExportV4Output {
            session_id: args.session_id,
            out_path: None,
            bytes_written: exported.len(),
            line_count,
            jsonl_v4: Some(exported),
        };
        print_json(&out)?;
    } else {
        print!("{exported}");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "print! already panics on a failed write; the final flush is best-effort"
        )]
        let _ = std::io::stdout().flush();
    }
    Ok(())
}

fn cmd_session_import_v4(args: &SessionImportV4Args, json_output: bool) -> CliResult<()> {
    fs::create_dir_all(&args.data_dir).map_err(|error| {
        format!(
            "failed to create --data-dir `{}`: {error}",
            args.data_dir.display()
        )
    })?;
    let jsonl_v4 = fs::read_to_string(&args.jsonl)
        .map_err(|error| format!("failed to read --jsonl `{}`: {error}", args.jsonl.display()))?;
    let store = SqliteSessionStore::open(args.data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;

    let writer_id = EngineId::new(u64::from(std::process::id()).max(1));
    let header = store
        .import_jsonl_v4(&jsonl_v4, writer_id, LeaseEpoch::initial())
        .map_err(|error| format!("JSONL v4 import failed: {error}"))?;

    let out = SessionImportV4Output {
        session_id: header.session_id.as_u64(),
        active_branch_id: header.active_branch_id.as_u64(),
        revision: header.revision,
        lease_holder: header.lease_holder.as_u64(),
        lease_epoch: header.lease_epoch.as_u64(),
        context_key: execution_context_key(&header.context_scope),
        schema_version: header.schema_version.to_string(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Imported OMS v2 JSONL v4 session:");
        println!("  session_id       : {}", out.session_id);
        println!("  active_branch_id : {}", out.active_branch_id);
        println!("  revision         : {}", out.revision);
        println!("  context_key      : {}", out.context_key);
        println!("  schema_version   : {}", out.schema_version);
    }
    Ok(())
}

// ============================================================================
// Subcommand 6c: `oms daemon {serve, ping}` (Phase 2)
// ============================================================================

async fn cmd_daemon_serve(args: DaemonServeArgs, json_output: bool) -> CliResult<()> {
    let server = DaemonServer::bind(&args.socket, DaemonServices::new()).map_err(|error| {
        format!(
            "failed to bind daemon socket `{}`: {error}",
            args.socket.display()
        )
    })?;
    let handle = server.spawn();

    let ready = DaemonServeReadyOutput {
        status: "listening",
        socket: handle.socket_path().to_path_buf(),
        daemon_pid: std::process::id(),
    };
    if json_output {
        print_json(&ready)?;
    } else {
        println!(
            "OMS coordination daemon listening on {} (pid={}, mode=0600)",
            ready.socket.display(),
            ready.daemon_pid
        );
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort flush of the readiness line; the daemon serves either way"
    )]
    let _ = std::io::stdout().flush();

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|error| format!("failed to install SIGTERM handler: {error}"))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|error| format!("failed to install SIGINT handler: {error}"))?;

    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }

    handle.shutdown().await;
    Ok(())
}

async fn cmd_daemon_ping(args: DaemonPingArgs, json_output: bool) -> CliResult<()> {
    let mut client = DaemonClient::connect(&args.socket).await.map_err(|error| {
        format!(
            "failed to connect to daemon socket `{}`: {error}",
            args.socket.display()
        )
    })?;
    let daemon_pid = client
        .ping()
        .await
        .map_err(|error| format!("daemon ping failed: {error}"))?;

    let out = DaemonPingOutput {
        status: "pong",
        socket: args.socket,
        daemon_pid,
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!(
            "pong (daemon_pid={}, socket={})",
            out.daemon_pid,
            out.socket.display()
        );
    }
    Ok(())
}

// ============================================================================
// Subcommand 7: `oms run`
// ============================================================================

/// Refuse a workspace that would let tools read the home directory, which holds provider keys.
fn reject_workspace_with_home(workspace: &Path, home: Option<&Path>) -> CliResult<()> {
    let Some(home) = home else {
        return Ok(());
    };
    let workspace_canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let home_canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if home_canon.starts_with(&workspace_canon) {
        return Err(format!(
            "--workspace `{}` is or contains the home directory `{}`, so tools could read OMS credentials; choose a project directory",
            workspace.display(),
            home.display()
        ));
    }
    Ok(())
}

async fn cmd_run(args: RunArgs, json_output: bool) -> CliResult<()> {
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    reject_workspace_with_home(&args.workspace, home_dir.as_deref())?;

    fs::create_dir_all(&args.data_dir).map_err(|error| {
        format!(
            "failed to create --data-dir `{}`: {error}",
            args.data_dir.display()
        )
    })?;

    let (context_scope, project_path) = match &args.context {
        Some(raw) => parse_context_scope(raw)?,
        None => (
            project_context_scope(&args.workspace),
            Some(args.workspace.clone()),
        ),
    };

    // 1. Open host stores (`sessions.sqlite`, `memory.sqlite`, `grants.sqlite`).
    let session_store = SqliteSessionStore::open(args.data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let memory = Arc::new(
        LocalMemorySystem::open(args.data_dir.join("memory.sqlite"))
            .map_err(|error| format!("failed to open memory.sqlite: {error}"))?,
    );
    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open grants.sqlite: {error}"))?;

    grant_store
        .assert_outside_project(&args.workspace)
        .map_err(|error| format!("unsafe data-dir inside workspace: {error}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|error| format!("unsafe data-dir inside project context: {error}"))?;
    }

    // 2. Seed optional `--memory-note KEY=VAL` entries for `context_scope`.
    for raw_note in &args.memory_notes {
        let Some((key, val)) = raw_note.split_once('=') else {
            return Err(format!(
                "invalid --memory-note `{raw_note}` (expected `KEY=VALUE`)"
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(format!("invalid --memory-note `{raw_note}` (empty key)"));
        }
        match memory.add_note(&context_scope, key, val) {
            Ok(_) => {}
            Err(SdkError::FenceConflict(_)) => {
                memory
                    .update_note(&context_scope, key, val)
                    .map_err(|error| format!("failed to update memory note `{key}`: {error}"))?;
            }
            Err(err) => return Err(format!("failed to add memory note `{key}`: {err}")),
        }
    }

    // 3. Determine target `SessionId` and `BranchId`.
    let branch_id = BranchId::initial();
    let session_id = match (args.session_id, args.resume) {
        (Some(0), _) => return Err("--session-id must be >= 1".to_owned()),
        (Some(id), _) => SessionId::new(id),
        (None, true) => {
            return Err("--session-id is required when using --resume".to_owned());
        }
        (None, false) => {
            let mut candidate = 1u64;
            loop {
                let sid = SessionId::new(candidate);
                let exists = session_store
                    .load_header(sid)
                    .await
                    .map_err(|error| format!("failed checking session {candidate}: {error}"))?
                    .is_some();
                if !exists {
                    break sid;
                }
                candidate = candidate
                    .checked_add(1)
                    .ok_or_else(|| "exhausted session IDs".to_owned())?;
            }
        }
    };

    // 4. Construct shared `LiveEpochFence` synchronized with `HostGrantStore`.
    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|error| format!("failed to read policy_epoch: {error}"))?;
    let capability_epoch = grant_store
        .current_capability_epoch()
        .map_err(|error| format!("failed to read capability_epoch: {error}"))?;
    let epochs = LiveEpochFence::new(LiveEpochs::new(
        LeaseEpoch::initial(),
        policy_epoch,
        capability_epoch,
    ));

    // 5. Configure `ConfinedFsCapBroker` with a single `BrokeredRoot` ("workspace").
    let ws_handle = ResourceHandleId::new("workspace")
        .map_err(|error| format!("invalid workspace handle: {error}"))?;
    let fs_broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    let workspace_root =
        BrokeredRoot::open_default(ws_handle.clone(), &args.workspace).map_err(|error| {
            format!(
                "failed to open confined workspace root `{}`: {error}",
                args.workspace.display()
            )
        })?;
    fs_broker.register_root(workspace_root);

    // 6. Configure `ScopedHttpCredentialBroker` + `StreamingLiteralRedactor` + `AnyOpenAiProvider`.
    let api_flag_override = parse_cli_api_flag(&args.api)?;
    // Holds unredacted text: a secret can be split across deltas, so only the joined text can be
    // redacted. Do not print it before that.
    let thinking_buf: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let thinking_acc = Arc::clone(&thinking_buf);
    let thinking_cb: ThinkingCallback = Arc::new(move |delta: &str| {
        if let Ok(mut guard) = thinking_acc.lock() {
            guard.push_str(delta);
        }
    });

    let (provider, effective_model, redactor): (
        Arc<dyn Provider>,
        String,
        Option<StreamingLiteralRedactor>,
    ) = if args.oms_catalog {
        let mut loaded = match &args.oms_agent_dir {
            Some(dir) => {
                load_live_model_from_agent_dir(dir, args.model.as_deref(), Some(epochs.clone()))
            }
            None => {
                if let Some(dir) = default_oms_agent_dir() {
                    load_live_model_from_agent_dir(
                        &dir,
                        args.model.as_deref(),
                        Some(epochs.clone()),
                    )
                } else {
                    load_default_oms_live_model(Some(epochs.clone()))
                }
            }
        }
        .map_err(|error| {
            format!("failed to load brokered live model from `~/.oms/agent`: {error}")
        })?;

        apply_catalog_overrides(&mut loaded, args.endpoint.as_deref(), api_flag_override)?;

        let ws_instructions = format!(
            "You are OMS v2, a formally verified modular Rust coding assistant. Authorized workspace filesystem root_handle is \"{}\"; pass root_handle: \"{}\" when invoking filesystem tools such as read_file or list_dir.",
            ws_handle.as_str(),
            ws_handle.as_str()
        );
        let prov = build_any_openai_provider_from_loaded(
            &loaded,
            epochs.clone(),
            session_store.clone(),
            session_id,
            Some(thinking_cb),
            Some(ws_instructions),
        )?;
        let model_id = loaded.profile.model_id.clone();
        (prov, model_id, Some(loaded.redactor))
    } else {
        let raw_endpoint = args
            .endpoint
            .as_deref()
            .unwrap_or(DEFAULT_OPENAI_RESPONSES_ENDPOINT)
            .trim();
        let model_name = args
            .model
            .as_deref()
            .unwrap_or("gpt-5-codex")
            .trim()
            .to_owned();

        let api_kind = match api_flag_override {
            Some(explicit) => explicit,
            None => {
                if raw_endpoint
                    .trim_end_matches('/')
                    .ends_with("/chat/completions")
                {
                    OpenAiApiKind::ChatCompletions
                } else {
                    OpenAiApiKind::Responses
                }
            }
        };

        let resolved_endpoint = match api_kind {
            OpenAiApiKind::Responses => raw_endpoint.to_owned(),
            OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(raw_endpoint),
        };

        let parsed_endpoint = Url::parse(&resolved_endpoint)
            .map_err(|error| format!("invalid --endpoint URL `{resolved_endpoint}`: {error}"))?;
        let endpoint_origin = canonical_origin(&parsed_endpoint)
            .map_err(|error| format!("invalid --endpoint origin: {error}"))?;
        let allowed_paths = if parsed_endpoint.path().starts_with('/') {
            vec![parsed_endpoint.path().to_owned()]
        } else {
            Vec::new()
        };

        let api_key = std::env::var(&args.api_key_env).map_err(|_| {
            format!(
                "API key environment variable `{}` is not set",
                args.api_key_env
            )
        })?;
        if api_key.trim().is_empty() {
            return Err(format!(
                "API key environment variable `{}` must not be empty",
                args.api_key_env
            ));
        }

        let secret_handle = SecretHandleId::new("openai-api-key")
            .map_err(|error| format!("invalid secret handle: {error}"))?;

        let redactor = Some(build_cli_api_key_redactor(&api_key)?);

        let mut http_broker = ScopedHttpCredentialBroker::new(epochs.clone())
            .map_err(|error| format!("failed to construct HTTP credential broker: {error}"))?;
        if let Some(ref api_redactor) = redactor {
            http_broker = http_broker.with_redactor(api_redactor.clone());
        }
        http_broker
            .register_secret(
                BrokerSecretEntry::new(
                    secret_handle.clone(),
                    api_key,
                    vec![endpoint_origin],
                    allowed_paths,
                )
                .map_err(|error| {
                    format!("failed to register provider secret on HTTP broker: {error}")
                })?,
            )
            .map_err(|error| format!("failed to register secret entry: {error}"))?;
        let http_broker = Arc::new(http_broker);

        let epoch_adapter: Arc<dyn EpochProvider> = Arc::new(LiveFenceEpochAdapter {
            fence: epochs.clone(),
        });
        let contrib_resolver: Arc<dyn ContributionResolver> =
            Arc::new(SqliteReceiptContributionResolver {
                store: session_store.clone(),
                session_id,
                redactor: redactor.clone(),
            });
        let affinity = ProviderAccountAffinity::new("oms-cli-local")
            .map_err(|error| format!("invalid account affinity: {error}"))?;

        let any_provider = match api_kind {
            OpenAiApiKind::Responses => {
                let provider_cfg = OpenAiResponsesConfig::new(
                    resolved_endpoint,
                    model_name.clone(),
                    affinity,
                    secret_handle,
                )
                .with_redirect_policy(RedirectPolicy::DenyAll);
                let responses_provider =
                    OpenAiResponsesProvider::new(provider_cfg, Arc::clone(&http_broker) as _)
                        .map_err(|error| {
                            format!("failed to construct OpenAiResponsesProvider: {error}")
                        })?
                        .with_epoch_provider(epoch_adapter)
                        .with_contribution_resolver(contrib_resolver);
                AnyOpenAiProvider::Responses(responses_provider)
            }
            OpenAiApiKind::ChatCompletions => {
                let provider_cfg = OpenAiChatCompletionsConfig::new(
                    resolved_endpoint,
                    model_name.clone(),
                    affinity,
                    secret_handle,
                )
                .with_compat(ChatCompletionsCompat::default())
                .with_redirect_policy(RedirectPolicy::DenyAll);
                let chat_provider =
                    OpenAiChatCompletionsProvider::new(provider_cfg, Arc::clone(&http_broker) as _)
                        .map_err(|error| {
                            format!("failed to construct OpenAiChatCompletionsProvider: {error}")
                        })?
                        .with_epoch_provider(epoch_adapter)
                        .with_contribution_resolver(contrib_resolver)
                        .with_thinking_callback(thinking_cb);
                AnyOpenAiProvider::ChatCompletions(chat_provider)
            }
        };
        (any_provider.into_arc_provider(), model_name, redactor)
    };

    // 7. Load any requested verified confined modules under real OS confinement (`ToolHost`).
    let auth_domain = AuthorizationDomain::new(format!(
        "cli:session:{}:branch:{}",
        session_id.as_u64(),
        branch_id.as_u64()
    ))
    .map_err(|error| format!("invalid authorization domain: {error}"))?;

    let store_mgr = StoreManager::new(args.data_dir.clone(), grant_store);
    let mut tool_host = ToolHost::new();
    let mut tool_registry = ToolRegistry::new();
    let mut loaded_modules = Vec::new();

    for module_id in &args.modules {
        match tool_host
            .load_active_from_store(
                &store_mgr,
                module_id,
                &context_scope,
                policy_epoch,
                &auth_domain,
                Arc::clone(&fs_broker),
                &mut tool_registry,
            )
            .await
        {
            Ok(_handle) => loaded_modules.push(module_id.clone()),
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort teardown; the original error is returned"
                )]
                let _ = tool_host.shutdown_all().await;
                return Err(format!(
                    "failed to load verified confined module `{module_id}`: {err}"
                ));
            }
        }
    }

    // 8. Build or recover `SessionCoordinator`.
    let engine_id = EngineId::new(u64::from(std::process::id()).max(1));
    let mut coord_cfg =
        SessionCoordinatorConfig::new(engine_id, session_id, branch_id, &effective_model);
    coord_cfg.context_scope = context_scope.clone();
    coord_cfg.authorization_domain = auth_domain;
    coord_cfg.system_instructions = format!(
        "You are OMS v2, a formally verified modular Rust coding assistant. Authorized workspace filesystem root_handle is \"{}\"; pass root_handle: \"{}\" when invoking filesystem tools such as read_file or list_dir.",
        ws_handle.as_str(),
        ws_handle.as_str()
    );

    let output_redactor = redactor.clone();
    let mut builder = SessionCoordinator::builder(coord_cfg, session_store, provider)
        .with_epochs(epochs)
        .with_local_memory(memory)
        .with_authority_layers(readonly_workspace_authority_layers(&ws_handle))
        .with_tools(tool_registry)
        .with_host_caps(fs_broker);

    if let Some(active_redactor) = redactor {
        builder = builder.with_redactor(active_redactor);
    }
    if args.auto_approve {
        builder = builder.with_approval_channel(Arc::new(AutoApproveTrustedChannel));
    } else {
        builder = builder.with_approval_channel(Arc::new(DenyAllApprovalChannel::default()));
    }

    let (mut coordinator, recovered_effects_count) = if args.resume {
        match builder.recover_session(true).await {
            Ok((coord, report)) => (coord, report.recovered_effects.len()),
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort teardown; the original error is returned"
                )]
                let _ = tool_host.shutdown_all().await;
                return Err(format!(
                    "failed to recover session {}: {err}",
                    session_id.as_u64()
                ));
            }
        }
    } else {
        match builder.create_session().await {
            Ok(coord) => (coord, 0usize),
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort teardown; the original error is returned"
                )]
                let _ = tool_host.shutdown_all().await;
                return Err(format!(
                    "failed to create session {}: {err}",
                    session_id.as_u64()
                ));
            }
        }
    };

    // 9. Subscribe to `EngineEvent` stream and print streaming updates cleanly.
    let mut event_rx = coordinator.subscribe_events();
    let stream_human_stdout = !json_output;
    let event_task = tokio::spawn(async move {
        let mut saw_text_delta = false;
        let mut text_filter = TerminalTextFilter::default();
        let mut reasoning_filter = TerminalTextFilter::default();
        loop {
            match event_rx.recv().await {
                Ok(EngineEvent::AssistantTextDelta { delta, .. }) => {
                    if stream_human_stdout && !delta.is_empty() {
                        print!("{}", text_filter.push(&delta));
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort flush of streamed progress output"
                        )]
                        let _ = std::io::stdout().flush();
                        saw_text_delta = true;
                    }
                }
                Ok(EngineEvent::AssistantReasoningDelta { delta, .. }) => {
                    if stream_human_stdout && !delta.is_empty() {
                        eprint!("{}", reasoning_filter.push(&delta));
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort flush of streamed progress output"
                        )]
                        let _ = std::io::stderr().flush();
                    }
                }
                Ok(EngineEvent::ToolCallStatus {
                    logical_call_id,
                    tool_name,
                    state,
                    ..
                }) => {
                    // The message before a tool call is complete.
                    print!("{}", text_filter.finish());
                    eprint!("{}", reasoning_filter.finish());
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{}: {} -> {:?}]",
                            logical_call_id.as_u64(),
                            clean_terminal_text(&tool_name),
                            state
                        );
                    }
                }
                Ok(EngineEvent::ToolProgress(upd)) => {
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{} progress] {}",
                            upd.logical_call_id.as_u64(),
                            clean_terminal_text(&upd.message)
                        );
                    }
                }
                Ok(EngineEvent::ToolCallFinished { result, .. }) => {
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{} ({}) finished]",
                            result.logical_call_id.as_u64(),
                            clean_terminal_text(&result.tool_name)
                        );
                    }
                }
                Ok(EngineEvent::TurnFailed { code, message, .. }) => {
                    print!("{}", text_filter.finish());
                    eprint!("{}", reasoning_filter.finish());
                    eprintln!(
                        "[turn_failed:{}] {}",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    );
                }
                Ok(EngineEvent::Warning { code, message }) => {
                    eprintln!(
                        "[warning:{}] {}",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    );
                }
                Ok(EngineEvent::Error { code, message }) => {
                    eprintln!(
                        "[error:{}] {}",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    );
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
        print!("{}", text_filter.finish());
        eprint!("{}", reasoning_filter.finish());
        if stream_human_stdout && saw_text_delta {
            println!();
        }
    });

    // 10. Execute turn & ALWAYS shut down confined tool processes cleanly.
    let turn_res = coordinator.run_turn(&args.prompt).await;
    let shutdown_tools_res = coordinator.tools().shutdown_confined_tools().await;
    let shutdown_host_res = tool_host.shutdown_all().await;
    drop(coordinator);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a printer task panic is already reported; the turn result takes priority"
    )]
    let _ = event_task.await;

    let summary = turn_res.map_err(|error| {
        let raw_msg = format!("turn execution failed: {error}");
        clean_terminal_text(&scrub_text_with_optional_redactor(
            output_redactor.as_ref(),
            &raw_msg,
        ))
    })?;
    if let Err(err) = shutdown_tools_res {
        return Err(format!("failed shutting down confined tools: {err}"));
    }
    if let Err(err) = shutdown_host_res {
        return Err(format!("failed shutting down tool host: {err}"));
    }

    let thinking_summary = thinking_buf
        .lock()
        .ok()
        .map(|text| {
            scrub_text_with_optional_redactor(output_redactor.as_ref(), &text)
                .trim()
                .to_owned()
        })
        .filter(|text| !text.is_empty());

    let out = RunSummaryOutput {
        session_id: session_id.as_u64(),
        branch_id: branch_id.as_u64(),
        run_id: summary.run_id.as_u64(),
        turn_id: summary.turn_id.as_u64(),
        resumed: args.resume,
        context_key: execution_context_key(&context_scope),
        steps_executed: summary.steps_executed,
        final_text: summary.final_text,
        thinking_summary,
        finish_reason: format!("{:?}", summary.finish_reason),
        tool_results_count: summary.tool_results.len(),
        frozen_receipts_count: summary.frozen_receipts.len(),
        replayed_receipt_ids: summary.replayed_receipt_ids,
        recovered_effects_count,
        loaded_modules,
    };

    if json_output {
        print_json(&out)?;
    } else {
        if let Some(ref thought) = out.thinking_summary {
            eprintln!("[thinking] {}", clean_terminal_text(thought));
        }
        let summary_json = serde_json::to_string(&out)
            .map_err(|error| format!("failed to serialize summary JSON: {error}"))?;
        eprintln!("{}", escape_json_controls(&summary_json));
    }

    Ok(())
}

// ============================================================================
// Phase 3 Subcommand 8: `oms build` & `oms build compute-tcb-digest`
// ============================================================================

fn run_compute_tcb_digest(crate_dir: &Path, json_output: bool) -> CliResult<()> {
    let audit = audit_crate_tcb(crate_dir).map_err(|error| {
        format!(
            "TCB source-tree audit failed for `{}`: {error}",
            crate_dir.display()
        )
    })?;
    let strictly_safe = audit.is_strictly_safe_rust();
    let out = ComputeTcbDigestOutput {
        crate_name: audit.crate_name,
        crate_version: audit.crate_version,
        source_dir: audit.source_dir,
        tree_sha256: audit.tree_sha256,
        audited_files: audit.audited_files,
        has_build_rs: audit.has_build_rs,
        build_script_rel_path: audit.build_script_rel_path,
        build_script_sha256: audit.build_script_sha256,
        is_proc_macro: audit.is_proc_macro,
        forbids_unsafe: audit.forbids_unsafe,
        allows_unsafe_attr: audit.allows_unsafe_attr,
        has_unsafe_token: audit.has_unsafe_token,
        is_strictly_safe_rust: strictly_safe,
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Crate TCB Merkle SHA-256 Audit:");
        println!(
            "  crate            : {}@{}",
            out.crate_name, out.crate_version
        );
        println!("  source_dir       : {}", out.source_dir.display());
        println!("  tree_sha256      : {}", out.tree_sha256);
        println!("  audited_files    : {}", out.audited_files.len());
        println!("  forbids_unsafe   : {}", out.forbids_unsafe);
        println!("  strictly_safe    : {}", out.is_strictly_safe_rust);
        println!("  has_build_rs     : {}", out.has_build_rs);
        if let Some(ref bs_sha) = out.build_script_sha256 {
            println!("  build_rs_sha256  : {bs_sha}");
        }
        println!("  is_proc_macro    : {}", out.is_proc_macro);
    }
    Ok(())
}

fn load_ed25519_signing_key_file(path: &Path) -> CliResult<SigningKey> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "failed to stat --signing-key-file `{}`: {error}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "--signing-key-file `{}` must not be a symlink",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "--signing-key-file `{}` must be a regular file",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path).map_err(|error| {
        format!(
            "failed to read --signing-key-file `{}`: {error}",
            path.display()
        )
    })?;
    let trimmed = raw.trim();
    let decoded = hex::decode(trimmed).map_err(|error| {
        format!(
            "invalid hex in --signing-key-file `{}` (expected 64-char hex Ed25519 secret key): {error}",
            path.display()
        )
    })?;
    let secret_bytes: [u8; 32] = decoded.try_into().map_err(|_| {
        format!(
            "invalid Ed25519 secret key length in `{}` (expected 32 bytes / 64 hex chars)",
            path.display()
        )
    })?;
    Ok(SigningKey::from_bytes(&secret_bytes))
}

fn cmd_build(args: BuildProfileArgs, json_output: bool) -> CliResult<()> {
    if let Some(BuildSubcommands::ComputeTcbDigest(sub)) = args.subcommand {
        return run_compute_tcb_digest(&sub.crate_dir, json_output);
    }
    if let Some(ref crate_dir) = args.compute_tcb_digest {
        return run_compute_tcb_digest(crate_dir, json_output);
    }

    let profile_path = args.profile.ok_or_else(|| {
        "missing required `--profile <PATH>` (or run `oms build compute-tcb-digest --crate-dir <DIR>`)".to_owned()
    })?;
    let output_dir = args.output_dir.ok_or_else(|| {
        "missing required `--output-dir <DIR>` for `oms build --profile`".to_owned()
    })?;

    let profile_spec = ProfileSpec::from_toml_file(&profile_path).map_err(|error| {
        format!(
            "invalid profile specification `{}`: {error}",
            profile_path.display()
        )
    })?;

    let opt_in_manifest = match args.tcb_opt_in {
        Some(ref opt_in_path) => {
            TcbOptInManifest::from_toml_file(opt_in_path).map_err(|error| {
                format!(
                    "invalid TCB opt-in manifest `{}`: {error}",
                    opt_in_path.display()
                )
            })?
        }
        None => TcbOptInManifest {
            opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
            profile_name: profile_spec.profile_name.clone(),
            approved_by: String::new(),
            approved_modules: Vec::new(),
        },
    };

    let signing_key = match args.signing_key_file {
        Some(ref sk_path) => Some(load_ed25519_signing_key_file(sk_path)?),
        None => None,
    };

    let options = AssembleOptions {
        signing_key,
        compile_binary: args.compile,
        release_mode: args.release,
        cargo_target_dir: args.cargo_target_dir,
        cargo_bin: None,
        rustc_bin: None,
    };

    let report = assemble_profile_bundle(&profile_spec, &opt_in_manifest, &output_dir, &options)
        .map_err(|error| format!("profile assembly failed: {error}"))?;

    let (signed, signer_public_key_hex, signature_hex) = match report.attestation.signature {
        Some(ref sig) => (
            true,
            Some(sig.public_key_hex.clone()),
            Some(sig.signature_hex.clone()),
        ),
        None => (false, None, None),
    };

    let out = BuildProfileOutput {
        profile_name: report.attestation.profile_name,
        binary_name: report.attestation.binary_name,
        output_dir: report.output_dir,
        cargo_toml_path: report.cargo_toml_path,
        main_rs_path: report.main_rs_path,
        attestation_path: report.attestation_path,
        attestation_sha256: report.attestation.attestation_sha256,
        verus_kernel_tree_sha256: report.attestation.verus_kernel_tree_sha256,
        signed,
        signer_public_key_hex,
        signature_hex,
        static_tcb_crates_count: report.attestation.static_tcb_crates.len(),
        bundled_confined_artifacts_count: report.attestation.bundled_confined_artifacts.len(),
        bundled_artifact_paths: report.bundled_artifact_paths,
        compiled_binary_path: report.compiled_binary_path,
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Assembled OMS static profile bundle:");
        println!("  profile_name       : {}", out.profile_name);
        println!("  binary_name        : {}", out.binary_name);
        println!("  output_dir         : {}", out.output_dir.display());
        println!("  cargo_toml         : {}", out.cargo_toml_path.display());
        println!("  main_rs            : {}", out.main_rs_path.display());
        println!("  attestation        : {}", out.attestation_path.display());
        println!("  attestation_sha256 : {}", out.attestation_sha256);
        println!("  verus_kernel_sha   : {}", out.verus_kernel_tree_sha256);
        println!("  ed25519_signed     : {}", out.signed);
        println!("  static_tcb_crates  : {}", out.static_tcb_crates_count);
        println!(
            "  bundled_confined   : {}",
            out.bundled_confined_artifacts_count
        );
        if let Some(ref bin) = out.compiled_binary_path {
            println!("  compiled_binary    : {}", bin.display());
        }
    }
    Ok(())
}

// ============================================================================
// Phase 3 Subcommand 9: `oms session {move, recover-move}`
// ============================================================================

/// Use the explicit `--tx-id`, or reserve the next free one in the coordinator database, so that
/// two concurrent moves never get the same ID.
fn select_move_tx_id(
    coordinator: &TwoPhaseMoveCoordinator,
    explicit_tx_id: Option<u64>,
    session_id: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
) -> CliResult<MoveTxId> {
    match explicit_tx_id {
        Some(0) => Err("--tx-id must be >= 1".to_owned()),
        Some(tx_id) => Ok(MoveTxId::new(tx_id)),
        None => coordinator
            .reserve_next_move_tx(session_id, source_node_id, dest_node_id)
            .map_err(|error| format!("failed to reserve a 2PC move transaction ID: {error}")),
    }
}

fn cmd_session_move(args: &SessionMoveArgs, json_output: bool) -> CliResult<()> {
    if args.session_id == 0 {
        return Err("--session-id must be >= 1".to_owned());
    }
    if args.source_node_id == 0 || args.dest_node_id == 0 {
        return Err("--source-node-id and --dest-node-id must be >= 1".to_owned());
    }
    if args.source_node_id == args.dest_node_id {
        return Err("--source-node-id and --dest-node-id must be distinct".to_owned());
    }

    let new_writer_raw = args
        .new_writer_id
        .unwrap_or_else(|| u64::from(std::process::id()).max(1));
    if new_writer_raw == 0 {
        return Err("--new-writer-id must be >= 1".to_owned());
    }

    let coordinator = TwoPhaseMoveCoordinator::open(&args.coordinator_db).map_err(|error| {
        format!(
            "failed to open 2PC coordinator database `{}`: {error}",
            args.coordinator_db.display()
        )
    })?;
    let source = SqliteSessionStore::open(&args.source_db).map_err(|error| {
        format!(
            "failed to open source session database `{}`: {error}",
            args.source_db.display()
        )
    })?;
    let dest = SqliteSessionStore::open(&args.dest_db).map_err(|error| {
        format!(
            "failed to open destination session database `{}`: {error}",
            args.dest_db.display()
        )
    })?;

    let session_id = SessionId::new(args.session_id);
    let source_node_id = NodeId::new(args.source_node_id);
    let dest_node_id = NodeId::new(args.dest_node_id);
    let tx_id = select_move_tx_id(
        &coordinator,
        args.tx_id,
        session_id,
        source_node_id,
        dest_node_id,
    )?;

    let report = execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        tx_id,
        session_id,
        source_node_id,
        dest_node_id,
        EngineId::new(new_writer_raw),
    )
    .map_err(|error| format!("2PC session move failed: {error}"))?;

    let source_ms = source
        .move_state(report.session_id)
        .map_or_else(|_| "MovedOut".to_owned(), |ms| format!("{ms:?}"));
    let dest_ms = dest
        .move_state(report.session_id)
        .map_or_else(|_| "Active".to_owned(), |ms| format!("{ms:?}"));

    let out = SessionMoveOutput {
        tx_id: report.tx_id,
        session_id: report.session_id.as_u64(),
        source_node_id: report.source_node_id,
        dest_node_id: report.dest_node_id,
        committed_revision: report.committed_revision,
        snapshot_digest_hex: report.snapshot_digest_hex,
        source_final_epoch: report.source_final_epoch.as_u64(),
        staged_dest_prepare_epoch: report.staged_dest_prepare_epoch.as_u64(),
        dest_active_epoch: report.dest_active_epoch.as_u64(),
        dest_lease_holder: report.dest_lease_holder.as_u64(),
        coordinator_decision: format!("{:?}", report.coordinator_decision),
        source_move_state: source_ms,
        dest_move_state: dest_ms,
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Completed Verus-verified 2PC session move:");
        println!("  tx_id               : {}", out.tx_id);
        println!("  session_id          : {}", out.session_id);
        println!(
            "  nodes               : {} -> {}",
            out.source_node_id, out.dest_node_id
        );
        println!("  committed_revision  : {}", out.committed_revision);
        println!("  snapshot_sha256     : {}", out.snapshot_digest_hex);
        println!("  source_move_state   : {}", out.source_move_state);
        println!("  dest_move_state     : {}", out.dest_move_state);
        println!("  dest_lease_holder   : {}", out.dest_lease_holder);
        println!("  dest_active_epoch   : {}", out.dest_active_epoch);
    }
    Ok(())
}

fn cmd_session_recover_move(args: &SessionRecoverMoveArgs, json_output: bool) -> CliResult<()> {
    if args.tx_id == 0 {
        return Err("--tx-id must be >= 1".to_owned());
    }
    let fallback_writer_raw = args
        .fallback_writer_id
        .unwrap_or_else(|| u64::from(std::process::id()).max(1));
    if fallback_writer_raw == 0 {
        return Err("--fallback-writer-id must be >= 1".to_owned());
    }

    let coordinator = TwoPhaseMoveCoordinator::open(&args.coordinator_db).map_err(|error| {
        format!(
            "failed to open 2PC coordinator database `{}`: {error}",
            args.coordinator_db.display()
        )
    })?;
    let source = SqliteSessionStore::open(&args.source_db).map_err(|error| {
        format!(
            "failed to open source session database `{}`: {error}",
            args.source_db.display()
        )
    })?;
    let dest = SqliteSessionStore::open(&args.dest_db).map_err(|error| {
        format!(
            "failed to open destination session database `{}`: {error}",
            args.dest_db.display()
        )
    })?;

    let outcome = recover_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        MoveTxId::new(args.tx_id),
        EngineId::new(fallback_writer_raw),
    )
    .map_err(|error| format!("2PC session move recovery failed: {error}"))?;

    let out = match outcome {
        MoveRecoveryOutcome::RolledForwardCommit(rep) => {
            let source_ms = source
                .move_state(rep.session_id)
                .map_or_else(|_| "MovedOut".to_owned(), |ms| format!("{ms:?}"));
            let dest_ms = dest
                .move_state(rep.session_id)
                .ok()
                .map(|ms| format!("{ms:?}"));
            SessionRecoverMoveOutput {
                tx_id: rep.tx_id,
                outcome: "rolled_forward_commit",
                session_id: rep.session_id.as_u64(),
                revision: rep.committed_revision,
                active_lease_holder: rep.dest_lease_holder.as_u64(),
                active_lease_epoch: rep.dest_active_epoch.as_u64(),
                snapshot_digest_hex: Some(rep.snapshot_digest_hex),
                source_move_state: source_ms,
                dest_move_state: dest_ms,
            }
        }
        MoveRecoveryOutcome::AbortedBackToSource {
            tx_id,
            session_id,
            restored_source_header,
            dest_move_state,
        } => {
            let source_ms = source
                .move_state(session_id)
                .map_or_else(|_| "Active".to_owned(), |ms| format!("{ms:?}"));
            SessionRecoverMoveOutput {
                tx_id,
                outcome: "aborted_back_to_source",
                session_id: session_id.as_u64(),
                revision: restored_source_header.revision,
                active_lease_holder: restored_source_header.lease_holder.as_u64(),
                active_lease_epoch: restored_source_header.lease_epoch.as_u64(),
                snapshot_digest_hex: None,
                source_move_state: source_ms,
                dest_move_state: dest_move_state.map(|ms| format!("{ms:?}")),
            }
        }
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Recovered 2PC session move:");
        println!("  tx_id               : {}", out.tx_id);
        println!("  outcome             : {}", out.outcome);
        println!("  session_id          : {}", out.session_id);
        println!("  revision            : {}", out.revision);
        println!("  source_move_state   : {}", out.source_move_state);
        if let Some(ref dms) = out.dest_move_state {
            println!("  dest_move_state     : {dms}");
        }
        println!("  active_lease_holder : {}", out.active_lease_holder);
        println!("  active_lease_epoch  : {}", out.active_lease_epoch);
    }
    Ok(())
}

// ============================================================================
// Phase 3 Subcommand 10: `oms store {install-oci, import-marketplace}`
// ============================================================================

async fn cmd_store_install_oci(args: InstallOciArgs, json_output: bool) -> CliResult<()> {
    // Reject mutable tags (`:latest`, `:0.1.0`, unpinned repos) immediately fail-closed (`R20`, `R21`).
    let parsed_oci_ref = OciArtifactRef::parse(args.oci_ref.trim())
        .map_err(|error| format!("OCI reference rejected: {error}"))?;

    let trust_root_id = StoreTrustRootId::new(args.trust_root_id.trim())
        .map_err(|error| format!("invalid --trust-root-id: {error}"))?;
    let trusted_root = OciTrustRoot::new(trust_root_id, args.public_key_hex.trim())
        .map_err(|error| format!("invalid OCI trust root / --public-key-hex: {error}"))?;

    let (context, project_path) = match (&args.project_dir, &args.context) {
        (Some(_), Some(_)) => {
            return Err("specify either --project-dir or --context, not both".to_owned());
        }
        (Some(proj), None) => (project_context_scope(proj), Some(proj.clone())),
        (None, Some(raw_ctx)) => parse_context_scope(raw_ctx)?,
        (None, None) => (ExecutionContextScope::UserGlobal, None),
    };

    let att_bytes = fs::read(&args.attestation_file).map_err(|error| {
        format!(
            "failed to read --attestation-file `{}`: {error}",
            args.attestation_file.display()
        )
    })?;
    let signed_entry: OciAttestationEnvelope =
        serde_json::from_slice(&att_bytes).map_err(|error| {
            format!(
                "invalid OCI attestation JSON in `{}`: {error}",
                args.attestation_file.display()
            )
        })?;
    let auth_anchor = OciAuthAnchor::SignedTargetAttestation {
        trusted_root,
        signed_entry,
    };

    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open HostGrantStore: {error}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|error| format!("unsafe grant store location: {error}"))?;
    }
    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|error| format!("failed to read current policy_epoch: {error}"))?;

    let oci_client = OciStoreClient::new();
    let store_mgr = StoreManager::new(args.data_dir, grant_store);
    let installed = store_mgr
        .install_from_oci_with_client(
            &oci_client,
            args.oci_ref.trim(),
            &auth_anchor,
            &context,
            policy_epoch,
            args.allow_ungranted,
        )
        .await
        .map_err(|error| format!("OCI module install failed: {error}"))?;

    let discovered_tools: Vec<String> = installed
        .discovered_tools
        .iter()
        .map(|tool| tool.tool_id.clone())
        .collect();

    let out = InstallOciOutput {
        oci_ref: parsed_oci_ref.to_uri(),
        module_id: installed.identity.module_id.as_str().to_owned(),
        version: installed.identity.version.to_string(),
        target_triple: installed.identity.target_triple.as_str().to_owned(),
        trust_root_id: installed.identity.store_trust_root_id.as_str().to_owned(),
        artifact_digest: installed.identity.artifact_digest.as_hex().to_owned(),
        activated: installed.activated,
        generation_dir: installed.generation_dir,
        entrypoint_path: installed.entrypoint_path,
        discovered_tools,
        grant_authorized: installed.grant_check.is_authorized(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Installed pinned & attested OCI v2 module:");
        println!("  oci_ref          : {}", out.oci_ref);
        println!("  module           : {}@{}", out.module_id, out.version);
        println!("  trust_root       : {}", out.trust_root_id);
        println!("  artifact_sha256  : {}", out.artifact_digest);
        println!("  activated        : {}", out.activated);
        println!("  generation_dir   : {}", out.generation_dir.display());
        println!("  entrypoint       : {}", out.entrypoint_path.display());
        println!("  discovered_tools : [{}]", out.discovered_tools.join(", "));
    }
    Ok(())
}

fn cmd_store_import_marketplace(args: ImportMarketplaceArgs, json_output: bool) -> CliResult<()> {
    let secret_hex = fs::read_to_string(&args.secret_key_file).map_err(|error| {
        format!(
            "failed to read --secret-key-file `{}`: {error}",
            args.secret_key_file.display()
        )
    })?;
    let keypair = StoreKeypair::from_secret_hex(&secret_hex).map_err(|error| {
        format!(
            "invalid Ed25519 secret key in `{}`: {error}",
            args.secret_key_file.display()
        )
    })?;

    let publisher_override = match args.publisher_id {
        Some(ref raw_pub) => Some(
            PublisherId::new(raw_pub.trim())
                .map_err(|error| format!("invalid --publisher-id: {error}"))?,
        ),
        None => None,
    };

    let trust_root_id = if let Some(ref raw_root) = args.trust_root_id {
        StoreTrustRootId::new(raw_root.trim())
            .map_err(|error| format!("invalid --trust-root-id: {error}"))?
    } else {
        let existing_index_path = args.store_dir.join(STORE_INDEX_FILENAME);
        if existing_index_path.exists() {
            let raw_idx = fs::read(&existing_index_path).map_err(|error| {
                format!(
                    "failed to read existing `{}`: {error}",
                    existing_index_path.display()
                )
            })?;
            let parsed_idx: StoreIndex = serde_json::from_slice(&raw_idx).map_err(|error| {
                format!(
                    "failed to parse existing `{}`: {error}",
                    existing_index_path.display()
                )
            })?;
            parsed_idx.store_trust_root_id
        } else {
            StoreTrustRootId::new("oms-quarantine-store")
                .map_err(|error| format!("internal trust root ID error: {error}"))?
        }
    };

    let quarantined = if args.plugin_name.is_none() && publisher_override.is_none() {
        import_legacy_marketplace_plugin(&args.plugin_dir)
    } else {
        import_legacy_marketplace_plugin_with_options(
            &args.plugin_dir,
            args.plugin_name.as_deref(),
            publisher_override.as_ref(),
        )
    }
    .map_err(|error| format!("legacy marketplace plugin quarantine failed: {error}"))?;

    let (trusted_root, signed_target) = package_quarantined_plugin_to_store(
        &quarantined,
        &args.store_dir,
        trust_root_id.clone(),
        &keypair,
        now_unix_secs(),
    )
    .map_err(|error| format!("failed to package quarantined plugin into signed store: {error}"))?;

    let out = ImportMarketplaceOutput {
        trust_root_id: trust_root_id.as_str().to_owned(),
        public_key_hex: keypair.public_key_hex(),
        store_dir: args.store_dir,
        index_path: trusted_root.index_path(),
        signature_path: trusted_root.signature_path(),
        source_format: quarantined.source_format,
        legacy_plugin_name: quarantined.legacy_plugin_name,
        marketplace_name: quarantined.marketplace_name,
        module_id: signed_target.module_id.as_str().to_owned(),
        publisher_id: signed_target.publisher_id.as_str().to_owned(),
        version: signed_target.version.to_string(),
        target_triple: signed_target.target_triple.as_str().to_owned(),
        trust_class: signed_target.trust_class,
        transport: signed_target.transport,
        artifact_digest: signed_target.artifact_digest.as_hex().to_owned(),
        manifest_sha256: signed_target.manifest_sha256.as_hex().to_owned(),
        archive_rel_path: signed_target.archive_rel_path.as_str().to_owned(),
        entrypoint_rel_path: signed_target.entrypoint_rel_path.as_str().to_owned(),
        skills_count: quarantined.skills.len(),
        commands_count: quarantined.commands.len(),
        rules_count: quarantined.rules.len(),
        prompts_count: quarantined.prompts.len(),
        mcp_servers_count: quarantined.mcp_servers.len(),
        required_capabilities_count: quarantined.required_capabilities.len(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!("Imported & quarantined legacy marketplace plugin:");
        println!(
            "  legacy_plugin    : {} ({:?})",
            out.legacy_plugin_name, out.source_format
        );
        println!("  module           : {}@{}", out.module_id, out.version);
        println!("  publisher_id     : {}", out.publisher_id);
        println!("  trust_class      : {:?}", out.trust_class);
        println!("  trust_root       : {}", out.trust_root_id);
        println!("  artifact_sha256  : {}", out.artifact_digest);
        println!("  manifest_sha256  : {}", out.manifest_sha256);
        println!(
            "  assets           : skills={}, commands={}, rules={}, prompts={}, mcp_servers={}",
            out.skills_count,
            out.commands_count,
            out.rules_count,
            out.prompts_count,
            out.mcp_servers_count
        );
        println!("  index_path       : {}", out.index_path.display());
    }
    Ok(())
}

// ============================================================================
// Phase 4: Shared Catalog/Provider Helpers & Interactive `oh-my-soup` TUI
// ============================================================================

fn parse_cli_api_flag(raw: &str) -> CliResult<Option<OpenAiApiKind>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(None),
        "responses" | "openai-responses" | "openai-codex-responses" => {
            Ok(Some(OpenAiApiKind::Responses))
        }
        "chat-completions" | "openai-completions" | "openai-chat-completions" => {
            Ok(Some(OpenAiApiKind::ChatCompletions))
        }
        other => Err(format!(
            "unsupported --api `{other}` (expected `auto`, `responses`, or `chat-completions`)"
        )),
    }
}

fn scrub_text_with_optional_redactor(
    redactor: Option<&StreamingLiteralRedactor>,
    text: &str,
) -> String {
    match redactor {
        Some(active) => String::from_utf8_lossy(&active.redact_bytes(text.as_bytes())).into_owned(),
        None => text.to_owned(),
    }
}

fn apply_catalog_overrides(
    loaded: &mut LoadedLiveModelProfile,
    endpoint_override: Option<&str>,
    api_override: Option<OpenAiApiKind>,
) -> CliResult<()> {
    if let Some(api) = api_override {
        loaded.profile.api_kind = api;
    }

    if endpoint_override.is_none() && api_override.is_none() {
        return Ok(());
    }

    let base_candidate = if let Some(explicit) = endpoint_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        explicit.to_owned()
    } else {
        let trimmed = loaded.profile.endpoint_url.trim().trim_end_matches('/');
        trimmed
            .strip_suffix("/chat/completions")
            .or_else(|| trimmed.strip_suffix("/responses"))
            .unwrap_or(trimmed)
            .to_owned()
    };

    let resolved_url = match loaded.profile.api_kind {
        OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(&base_candidate),
        OpenAiApiKind::Responses => resolve_responses_endpoint(&base_candidate),
    };

    if resolved_url != loaded.profile.endpoint_url {
        let parsed = Url::parse(&resolved_url).map_err(|error| {
            format!("invalid overridden endpoint URL `{resolved_url}`: {error}")
        })?;
        let origin = canonical_origin(&parsed)
            .map_err(|error| format!("invalid overridden endpoint origin: {error}"))?;
        let allowed_paths = if parsed.path().starts_with('/') && !parsed.path().is_empty() {
            vec![parsed.path().to_owned()]
        } else {
            Vec::new()
        };
        let secret_str = String::from_utf8(loaded.protected_secret.literal.clone())
            .map_err(|_| "brokered API secret is not valid UTF-8".to_owned())?;
        loaded
            .http_broker
            .register_secret(
                BrokerSecretEntry::new(
                    loaded.profile.secret_handle.clone(),
                    secret_str,
                    vec![origin],
                    allowed_paths,
                )
                .map_err(|error| {
                    format!("failed to re-register brokered secret for endpoint override: {error}")
                })?,
            )
            .map_err(|error| {
                format!("failed to update HTTP credential broker for endpoint override: {error}")
            })?;
        loaded.profile.endpoint_url = resolved_url;
    }

    Ok(())
}

fn build_any_openai_provider_from_loaded(
    loaded: &LoadedLiveModelProfile,
    epochs: LiveEpochFence,
    session_store: SqliteSessionStore,
    session_id: SessionId,
    thinking_cb: Option<ThinkingCallback>,
    instructions_override: Option<String>,
) -> CliResult<Arc<dyn Provider>> {
    let epoch_adapter: Arc<dyn EpochProvider> = Arc::new(LiveFenceEpochAdapter { fence: epochs });
    let contrib_resolver: Arc<dyn ContributionResolver> =
        Arc::new(SqliteReceiptContributionResolver {
            store: session_store,
            session_id,
            redactor: Some(loaded.redactor.clone()),
        });
    let broker: Arc<dyn HttpCredentialBroker> = Arc::clone(&loaded.http_broker) as _;
    let any_provider = match loaded.profile.api_kind {
        OpenAiApiKind::ChatCompletions => {
            let mut cfg = loaded
                .profile
                .to_chat_completions_config()
                .map_err(|error| format!("invalid Chat Completions catalog config: {error}"))?;
            cfg.instructions_override = instructions_override;
            let mut chat_provider = OpenAiChatCompletionsProvider::new(cfg, broker)
                .map_err(|error| {
                    format!("failed to construct OpenAiChatCompletionsProvider: {error}")
                })?
                .with_epoch_provider(epoch_adapter)
                .with_contribution_resolver(contrib_resolver);
            if let Some(cb) = thinking_cb {
                chat_provider = chat_provider.with_thinking_callback(cb);
            }
            AnyOpenAiProvider::ChatCompletions(chat_provider)
        }
        OpenAiApiKind::Responses => {
            let mut cfg = loaded
                .profile
                .to_responses_config()
                .map_err(|error| format!("invalid Responses catalog config: {error}"))?;
            cfg.instructions_override = instructions_override;
            let responses_provider = OpenAiResponsesProvider::new(cfg, broker)
                .map_err(|error| format!("failed to construct OpenAiResponsesProvider: {error}"))?
                .with_epoch_provider(epoch_adapter)
                .with_contribution_resolver(contrib_resolver);
            AnyOpenAiProvider::Responses(responses_provider)
        }
    };
    Ok(any_provider.into_arc_provider())
}

fn default_oms_data_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("oms-v2");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("share")
                .join("oms-v2");
        }
    }
    std::env::temp_dir().join("oms-v2-data")
}

async fn detect_git_status(workspace: &Path) -> (Option<String>, bool) {
    let branch_fut = tokio::process::Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();

    let rev_parse = match tokio::time::timeout(Duration::from_millis(400), branch_fut).await {
        Ok(Ok(out)) if out.status.success() => out,
        _ => return (None, false),
    };

    let branch = String::from_utf8_lossy(&rev_parse.stdout).trim().to_owned();
    if branch.is_empty() {
        return (None, false);
    }

    let status_fut = tokio::process::Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["status", "--porcelain"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();

    let dirty = match tokio::time::timeout(Duration::from_millis(400), status_fut).await {
        Ok(Ok(out)) if out.status.success() => {
            !String::from_utf8_lossy(&out.stdout).trim().is_empty()
        }
        _ => false,
    };

    (Some(branch), dirty)
}

async fn cmd_tui(args: TuiArgs) -> CliResult<()> {
    // 1. Validate visual & API override CLI flags upfront.
    let theme_name = match args.theme.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            OmsTheme::builtin(trimmed)
                .ok_or_else(|| {
                    format!(
                        "unknown --theme `{trimmed}` (expected `dark`, `light`, `alabaster`, or `amethyst`)"
                    )
                })?
                .name
        }
        None => "dark".to_owned(),
    };

    let composer_shape = match args.shape.as_deref() {
        Some(raw) => ComposerShapeId::parse(raw).ok_or_else(|| {
            format!(
                "unknown --shape `{}` (expected `box`, `band`, `claude`, `pi`, `borderless`, `rule`, `field`, or `rail`)",
                raw.trim()
            )
        })?,
        None => ComposerShapeId::Band,
    };

    let api_override = match args.api.as_deref() {
        Some(raw) => parse_cli_api_flag(raw)?,
        None => None,
    };

    if matches!(args.session_id, Some(0)) {
        return Err("--session-id must be >= 1".to_owned());
    }

    let workspace = match args.workspace {
        Some(dir) => dir,
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    let explicit_data_dir = args.data_dir.is_some();
    let data_dir = args.data_dir.unwrap_or_else(default_oms_data_dir);

    fs::create_dir_all(&data_dir).map_err(|error| {
        format!(
            "failed to create data directory `{}`: {error}",
            data_dir.display()
        )
    })?;

    // 2. Open durable SQLite stores and compute execution context scope cleanly.
    let session_store = SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let memory = Arc::new(
        LocalMemorySystem::open(data_dir.join("memory.sqlite"))
            .map_err(|error| format!("failed to open memory.sqlite: {error}"))?,
    );
    let grant_store = HostGrantStore::open(data_dir.join("grants.sqlite"))
        .map_err(|error| format!("failed to open grants.sqlite: {error}"))?;

    let home_dir_env = std::env::var("HOME").ok();
    let ws_canon = fs::canonicalize(&workspace).unwrap_or_else(|_| workspace.clone());
    let home_canon = home_dir_env
        .as_deref()
        .map(|home| fs::canonicalize(home).unwrap_or_else(|_| PathBuf::from(home)));
    let running_in_home = home_canon.as_ref().is_some_and(|home| home == &ws_canon);
    let data_dir_inside_workspace = grant_store.assert_outside_project(&workspace).is_err();

    let (context_scope, expose_workspace_root) = resolve_tui_workspace_policy(
        &workspace,
        &data_dir,
        explicit_data_dir,
        running_in_home,
        data_dir_inside_workspace,
    )?;

    // 3. Synchronize shared `LiveEpochFence` and confined workspace broker.
    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|error| format!("failed to read policy_epoch: {error}"))?;
    let capability_epoch = grant_store
        .current_capability_epoch()
        .map_err(|error| format!("failed to read capability_epoch: {error}"))?;
    let epochs = LiveEpochFence::new(LiveEpochs::new(
        LeaseEpoch::initial(),
        policy_epoch,
        capability_epoch,
    ));

    let ws_handle = ResourceHandleId::new("workspace")
        .map_err(|error| format!("invalid workspace handle: {error}"))?;
    let fs_broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    if expose_workspace_root {
        let workspace_root =
            BrokeredRoot::open_default(ws_handle.clone(), &workspace).map_err(|error| {
                format!(
                    "failed to open workspace root `{}`: {error}",
                    workspace.display()
                )
            })?;
        fs_broker.register_root(workspace_root);
    }

    // 4. Resolve target `(session_id, branch_id, should_recover)`.
    let branch_id = BranchId::initial();
    let (session_id, should_recover) = if let Some(explicit_id) = args.session_id {
        let sid = SessionId::new(explicit_id);
        let exists = session_store
            .load_header(sid)
            .await
            .map_err(|error| format!("failed checking session {explicit_id}: {error}"))?
            .is_some();
        (sid, exists)
    } else {
        let mut candidate = 1u64;
        loop {
            let sid = SessionId::new(candidate);
            let exists = session_store
                .load_header(sid)
                .await
                .map_err(|error| format!("failed checking session {candidate}: {error}"))?
                .is_some();
            if !exists {
                break (sid, false);
            }
            candidate = candidate
                .checked_add(1)
                .ok_or_else(|| "exhausted session IDs".to_owned())?;
        }
    };

    // 5. Discover live model profile from `~/.oms/agent/{config.yml,models.yml}` or env fallback.
    let mut offline_reason: Option<String> = None;
    let loaded_live: Option<LoadedLiveModelProfile> = if args.offline {
        offline_reason = Some(
            "Running in --offline mode (slash commands & local UI preview enabled; restart without --offline to send prompts)."
                .to_owned(),
        );
        None
    } else {
        let catalog_res = match &args.oms_agent_dir {
            Some(dir) => {
                load_live_model_from_agent_dir(dir, args.model.as_deref(), Some(epochs.clone()))
            }
            None => match default_oms_agent_dir() {
                Some(dir) => load_live_model_from_agent_dir(
                    &dir,
                    args.model.as_deref(),
                    Some(epochs.clone()),
                ),
                None => load_default_oms_live_model(Some(epochs.clone())),
            },
        };

        match catalog_res {
            Ok(mut loaded) => {
                apply_catalog_overrides(&mut loaded, args.endpoint.as_deref(), api_override)?;
                Some(loaded)
            }
            Err(err) => {
                offline_reason = Some(format!(
                    "No live provider configured ({err}). Configure `~/.oms/agent/models.yml` or set `OPENAI_API_KEY`."
                ));
                None
            }
        }
    };

    // 6. Populate `UiChromeConfig` matching upstream `oh-my-soup` 1:1.
    let (git_branch, git_dirty) = detect_git_status(&workspace).await;
    let (model_label, thinking_effort, context_window_tokens) = match &loaded_live {
        Some(loaded) => (
            loaded.profile.display_name.clone(),
            ThinkingEffort::parse(&loaded.profile.thinking_effort).unwrap_or(ThinkingEffort::High),
            loaded.profile.context_window_tokens,
        ),
        None => (
            "offline (no provider configured)".to_owned(),
            ThinkingEffort::High,
            131_072,
        ),
    };

    let chrome = UiChromeConfig {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        model_label,
        thinking_effort,
        cwd_display: workspace.to_string_lossy().into_owned(),
        home_dir: home_dir_env,
        git_branch,
        git_dirty,
        context_window_tokens,
        composer_shape,
        theme_name,
        ..UiChromeConfig::default()
    };

    // 7. Wire R16 physically separated `TrustedTuiApprovalChannel` & live update channels.
    let (approval_channel, approval_driver, _untrusted_ui_handle) =
        TrustedTuiApprovalChannel::new_isolated(32, Duration::from_secs(300));
    let (update_tx, update_rx) = tokio::sync::mpsc::channel::<InteractiveRuntimeUpdate>(1024);
    let (prompt_tx, mut prompt_rx) = tokio::sync::mpsc::channel::<String>(32);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // 8. Spawn background durable `SessionCoordinator` worker (or non-blocking offline handler).
    let worker_handle = if let Some(loaded) = loaded_live {
        let auth_domain = AuthorizationDomain::new(format!(
            "tui:session:{}:branch:{}",
            session_id.as_u64(),
            branch_id.as_u64()
        ))
        .map_err(|error| format!("invalid authorization domain: {error}"))?;

        let store_mgr = StoreManager::new(data_dir.clone(), grant_store);
        let mut tool_host = ToolHost::new();
        let mut tool_registry = ToolRegistry::new();

        // Collect explicit `--module` requests plus any authorized active modules from `data_dir`.
        let explicit_set: BTreeSet<String> = args.modules.iter().cloned().collect();
        let mut auto_modules: Vec<String> = Vec::new();
        if let Ok(profile_summary) = store_mgr.show_profile(&context_scope) {
            for active in profile_summary.active_modules {
                let mid = active.identity.module_id.as_str().to_owned();
                if active.grant_check.is_authorized() && !explicit_set.contains(&mid) {
                    auto_modules.push(mid);
                }
            }
        }

        for module_id in explicit_set {
            if let Err(err) = tool_host
                .load_active_from_store(
                    &store_mgr,
                    &module_id,
                    &context_scope,
                    policy_epoch,
                    &auth_domain,
                    Arc::clone(&fs_broker),
                    &mut tool_registry,
                )
                .await
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort teardown; the original error is returned"
                )]
                let _ = tool_host.shutdown_all().await;
                return Err(format!(
                    "failed to load verified confined module `{module_id}`: {err}"
                ));
            }
        }

        for module_id in auto_modules {
            if let Err(err) = tool_host
                .load_active_from_store(
                    &store_mgr,
                    &module_id,
                    &context_scope,
                    policy_epoch,
                    &auth_domain,
                    Arc::clone(&fs_broker),
                    &mut tool_registry,
                )
                .await
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "advisory UI warning; dropped when the UI channel is full or gone"
                )]
                let _ =
                    update_tx.try_send(InteractiveRuntimeUpdate::Engine(EngineEvent::Warning {
                        code: "MODULE_SKIP".to_owned(),
                        message: format!("skipped auto-loading module `{module_id}`: {err}"),
                    }));
            }
        }

        let streamed_chars = Arc::new(AtomicU64::new(0));

        let ws_instructions = if expose_workspace_root {
            format!(
                "You are OMS v2, a formally verified modular Rust coding assistant. Authorized workspace filesystem root_handle is \"{}\"; pass root_handle: \"{}\" when invoking filesystem tools such as read_file or list_dir.",
                ws_handle.as_str(),
                ws_handle.as_str()
            )
        } else {
            "You are OMS v2, a formally verified modular Rust coding assistant. Direct filesystem tool roots are disabled while launched from $HOME to protect local OMS credentials and grant stores; launch `oms` inside a project directory to enable workspace file tools.".to_owned()
        };
        // No thinking callback: it gets unredacted deltas. The UI shows reasoning from
        // `AssistantReasoningDelta` events, which the coordinator redacts across deltas.
        let provider = build_any_openai_provider_from_loaded(
            &loaded,
            epochs.clone(),
            session_store.clone(),
            session_id,
            None,
            Some(ws_instructions.clone()),
        )?;

        let engine_id = EngineId::new(u64::from(std::process::id()).max(1));
        let mut coord_cfg = SessionCoordinatorConfig::new(
            engine_id,
            session_id,
            branch_id,
            &loaded.profile.model_id,
        );
        coord_cfg.context_scope = context_scope.clone();
        coord_cfg.authorization_domain = auth_domain;
        coord_cfg.system_instructions = ws_instructions;

        let (coord_event_tx, mut coord_event_rx) =
            tokio::sync::broadcast::channel(DEFAULT_EVENT_CHANNEL_CAPACITY);

        let approval_impl: Arc<dyn TrustedApprovalChannel> = if args.auto_approve {
            Arc::new(AutoApproveTrustedChannel)
        } else {
            Arc::new(approval_channel)
        };

        let builder = SessionCoordinator::builder(coord_cfg, session_store, provider)
            .with_epochs(epochs)
            .with_local_memory(memory)
            .with_authority_layers(readonly_workspace_authority_layers(&ws_handle))
            .with_tools(tool_registry)
            .with_host_caps(fs_broker)
            .with_redactor(loaded.redactor.clone())
            .with_event_sender(coord_event_tx)
            .with_approval_channel(approval_impl);

        let mut coordinator = if should_recover {
            match builder.recover_session(true).await {
                Ok((coord, _report)) => coord,
                Err(err) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort teardown; the original error is returned"
                    )]
                    let _ = tool_host.shutdown_all().await;
                    return Err(format!(
                        "failed to recover session {}: {err}",
                        session_id.as_u64()
                    ));
                }
            }
        } else {
            match builder.create_session().await {
                Ok(coord) => coord,
                Err(err) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort teardown; the original error is returned"
                    )]
                    let _ = tool_host.shutdown_all().await;
                    return Err(format!(
                        "failed to create session {}: {err}",
                        session_id.as_u64()
                    ));
                }
            }
        };

        let update_tx_events = update_tx.clone();
        let streamed_chars_for_events = Arc::clone(&streamed_chars);
        let event_forwarder = tokio::spawn(async move {
            let mut turn_started_at = Instant::now();
            loop {
                match coord_event_rx.recv().await {
                    Ok(ev) => {
                        match &ev {
                            EngineEvent::TurnStarted { .. } => {
                                streamed_chars_for_events.store(0, Ordering::Relaxed);
                                turn_started_at = Instant::now();
                            }
                            EngineEvent::AssistantTextDelta { delta, .. }
                            | EngineEvent::AssistantReasoningDelta { delta, .. }
                                if !delta.is_empty() =>
                            {
                                let total_chars = streamed_chars_for_events
                                    .fetch_add(delta.len() as u64, Ordering::Relaxed)
                                    .saturating_add(delta.len() as u64);
                                let elapsed = turn_started_at.elapsed().as_secs_f64();
                                if elapsed >= 0.1 {
                                    #[expect(
                                        clippy::cast_precision_loss,
                                        reason = "approximate token rate for display only"
                                    )]
                                    let est_toks = (total_chars as f64) / 4.0;
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "live telemetry; dropped when the UI is busy or gone"
                                    )]
                                    let _ = update_tx_events.try_send(
                                        InteractiveRuntimeUpdate::Telemetry {
                                            tok_per_sec: Some(est_toks / elapsed),
                                            context_used_tokens: None,
                                        },
                                    );
                                }
                            }
                            _ => {}
                        }
                        if update_tx_events
                            .send(InteractiveRuntimeUpdate::Engine(ev))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        let redactor_for_worker = loaded.redactor;
        let update_tx_worker = update_tx.clone();
        tokio::spawn(async move {
            run_tui_prompts(
                &mut coordinator,
                &mut prompt_rx,
                &mut shutdown_rx,
                &update_tx_worker,
                &streamed_chars,
                &redactor_for_worker,
            )
            .await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort teardown after the TUI has stopped listening"
            )]
            let _ = coordinator.tools().shutdown_confined_tools().await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort teardown after the TUI has stopped listening"
            )]
            let _ = tool_host.shutdown_all().await;
            drop(coordinator);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a forwarder panic only affects display updates during teardown"
            )]
            let _ = event_forwarder.await;
        })
    } else {
        let offline_code = if args.offline {
            "OFFLINE_MODE"
        } else {
            "NO_PROVIDER"
        };
        let notice_msg = offline_reason.unwrap_or_else(|| {
            "No live model provider configured. Configure `~/.oms/agent/models.yml` or set `OPENAI_API_KEY`."
                .to_owned()
        });
        #[expect(
            clippy::let_underscore_must_use,
            reason = "startup UI notice on a fresh channel; display only"
        )]
        let _ = update_tx.try_send(InteractiveRuntimeUpdate::Engine(
            EngineEvent::SessionReady {
                session_id,
                branch_id,
                lease_epoch: LeaseEpoch::initial(),
            },
        ));
        tokio::spawn(async move {
            loop {
                let maybe_prompt = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown_rx) => None,
                    received = prompt_rx.recv() => received,
                };
                let Some(_prompt) = maybe_prompt else {
                    break;
                };
                if update_tx
                    .send(InteractiveRuntimeUpdate::Engine(EngineEvent::Error {
                        code: offline_code.to_owned(),
                        message: notice_msg.clone(),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        })
    };

    // 9. Run the 60 FPS interactive `oh-my-soup` graphical terminal session.
    let mut tui_session = InteractiveTuiSession::new(chrome, approval_driver, update_rx, prompt_tx);
    let run_res = tui_session.run_terminal().await;

    // Closing `tui_session` drops `prompt_tx`. `shutdown_tx` then cancels a running turn, which
    // records its outcome in the journal before the worker stops the tool processes. A worker
    // that takes longer than the limit below is aborted.
    drop(tui_session);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the worker has already exited if the receiver is gone"
    )]
    let _ = shutdown_tx.send(true);
    let abort_handle = worker_handle.abort_handle();
    if tokio::time::timeout(Duration::from_secs(3), worker_handle)
        .await
        .is_err()
    {
        abort_handle.abort();
    }

    run_res.map_err(|error| format!("interactive TUI session error: {error}"))
}

/// Run each prompt from the UI as one turn, until the UI closes or shutdown is signalled.
async fn run_tui_prompts(
    coordinator: &mut SessionCoordinator,
    prompt_rx: &mut tokio::sync::mpsc::Receiver<String>,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
    update_tx: &tokio::sync::mpsc::Sender<InteractiveRuntimeUpdate>,
    streamed_chars: &AtomicU64,
    redactor: &StreamingLiteralRedactor,
) {
    loop {
        let maybe_prompt = tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown_rx) => None,
            received = prompt_rx.recv() => received,
        };
        let Some(prompt) = maybe_prompt else {
            return;
        };
        let started = Instant::now();
        // Shutdown cancels the turn instead of dropping it. A dropped turn cannot write its
        // outcome to the journal, and the next resume would treat it as a crash.
        let (cancel_tx, cancel_signal) = CancelSignal::channel();
        let mut turn = pin!(coordinator.run_turn_cancellable(&prompt, cancel_signal));
        let turn_res = tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown_rx) => {
                cancel_tx.send_replace(true);
                turn.await
            }
            finished = &mut turn => finished,
        };
        match turn_res {
            Ok(summary) => {
                let total_tokens = summary
                    .usage
                    .input_tokens
                    .saturating_add(summary.usage.output_tokens);
                let elapsed = started.elapsed().as_secs_f64().max(0.001);
                let est_from_chars = streamed_chars.load(Ordering::Relaxed).saturating_add(3) / 4;
                let out_tokens = summary.usage.output_tokens.max(est_from_chars);
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "approximate token rate for display only"
                )]
                let tps = (out_tokens > 0).then(|| (out_tokens as f64) / elapsed);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the receiver is gone only when the TUI is shutting down"
                )]
                let _ = update_tx
                    .send(InteractiveRuntimeUpdate::Telemetry {
                        tok_per_sec: tps,
                        context_used_tokens: (total_tokens > 0).then_some(total_tokens),
                    })
                    .await;
            }
            Err(err) => {
                let msg = scrub_text_with_optional_redactor(Some(redactor), &err.to_string());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the receiver is gone only when the TUI is shutting down"
                )]
                let _ = update_tx
                    .send(InteractiveRuntimeUpdate::Engine(EngineEvent::Error {
                        code: "TURN_ERROR".to_owned(),
                        message: msg,
                    }))
                    .await;
            }
        }
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

fn resolve_tui_workspace_policy(
    workspace: &Path,
    data_dir: &Path,
    explicit_data_dir: bool,
    running_in_home: bool,
    data_dir_inside_workspace: bool,
) -> CliResult<(ExecutionContextScope, bool)> {
    if explicit_data_dir && data_dir_inside_workspace {
        return Err(format!(
            "unsafe --data-dir `{}` resides inside workspace `{}`; choose a data directory outside the workspace",
            data_dir.display(),
            workspace.display()
        ));
    }
    if running_in_home {
        // Bare `oms` launched from $HOME runs cleanly in UserGlobal scope WITHOUT registering
        // `$HOME` as an unrestricted BrokeredRoot (protecting grants.sqlite and ~/.oms/agent/models.yml).
        return Ok((ExecutionContextScope::UserGlobal, false));
    }
    if data_dir_inside_workspace {
        return Err(format!(
            "OMS data directory `{}` resides inside workspace `{}`; pass --data-dir outside the workspace or launch `oms` inside a project directory",
            data_dir.display(),
            workspace.display()
        ));
    }
    Ok((project_context_scope(workspace), true))
}

#[cfg(test)]
mod tests {
    use oms_contracts::EffectLifecycleState;
    use oms_frontend_tui::sanitize_terminal_text;

    use super::*;

    #[test]
    fn complete_sequences_are_removed_like_in_the_tui() {
        for text in [
            "plain\n\ttext é",
            "a\x1b]52;c;eA==\x07b",
            "a\x1b]8;;http://x\x1b\\b",
            "a\x1b[31mb\x1b[0m",
            "a\x1bPq\x07\x1b\\b",
            "a\x1bcb",
            "a\x1b\nb",
            "a\x07\x08\rb\x7f",
            "a\u{202E}b",
        ] {
            assert_eq!(
                clean_terminal_text(text),
                sanitize_terminal_text(text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn move_tx_ids_are_reserved_when_chosen() {
        let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        let reserve = |session_id: u64| {
            select_move_tx_id(
                &coordinator,
                None,
                SessionId::new(session_id),
                NodeId::new(1),
                NodeId::new(2),
            )
            .unwrap()
            .as_u64()
        };
        let first = reserve(10);
        let second = reserve(11);
        assert_ne!(first, second, "two moves must not share a transaction ID");
    }

    #[test]
    fn run_workspace_may_be_inside_home_but_not_contain_it() {
        let home = Path::new("/nonexistent/home/user");
        assert!(reject_workspace_with_home(home, Some(home)).is_err());
        assert!(reject_workspace_with_home(Path::new("/nonexistent/home"), Some(home)).is_err());
        assert!(reject_workspace_with_home(&home.join("project"), Some(home)).is_ok());
        assert!(
            reject_workspace_with_home(Path::new("/nonexistent/home/user2"), Some(home)).is_ok()
        );
        assert!(reject_workspace_with_home(home, None).is_ok());
    }

    #[tokio::test]
    async fn shutdown_during_a_turn_records_the_outcome() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("oms-cli-shutdown-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
        fs::write(
            dir.join("config.yml"),
            "modelRoles:\n  default: local/mock\n",
        )
        .unwrap();
        fs::write(
            dir.join("models.yml"),
            format!(
                "providers:\n  local:\n    baseUrl: \"{base_url}\"\n    api: openai-completions\n    apiKey: \"sk-shutdown-test-key\"\n    models:\n      - id: mock\n        name: Mock\n        contextWindow: 131072\n        maxTokens: 1024\n"
            ),
        )
        .unwrap();

        let session_id = SessionId::new(1);
        let epochs = LiveEpochFence::initial();
        let store = SqliteSessionStore::open(dir.join("sessions.sqlite")).unwrap();
        let loaded = load_live_model_from_agent_dir(&dir, None, Some(epochs.clone())).unwrap();
        let provider = build_any_openai_provider_from_loaded(
            &loaded,
            epochs.clone(),
            store.clone(),
            session_id,
            None,
            None,
        )
        .unwrap();
        let config = |engine_id: u64| {
            SessionCoordinatorConfig::new(
                EngineId::new(engine_id),
                session_id,
                BranchId::initial(),
                "mock",
            )
        };
        let mut coordinator =
            SessionCoordinator::builder(config(1), store.clone(), Arc::clone(&provider))
                .with_epochs(epochs.clone())
                .create_session()
                .await
                .unwrap();

        let (prompt_tx, mut prompt_rx) = tokio::sync::mpsc::channel(1);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let (update_tx, _update_rx) = tokio::sync::mpsc::channel(8);
        prompt_tx.send("hello".to_owned()).await.unwrap();

        // The server never answers, so the turn is still running when shutdown is signalled.
        let shut_down_on_request = async {
            let (stream, _) = listener.accept().await.unwrap();
            stream.readable().await.unwrap();
            shutdown_tx.send(true).unwrap();
            stream
        };
        let streamed_chars = AtomicU64::new(0);
        let worker = run_tui_prompts(
            &mut coordinator,
            &mut prompt_rx,
            &mut shutdown_rx,
            &update_tx,
            &streamed_chars,
            &loaded.redactor,
        );
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(shut_down_on_request, worker)
        })
        .await
        .expect("the worker must stop after shutdown");
        drop(coordinator);

        let journal = store.load_journal(session_id).await.unwrap();
        assert!(
            journal
                .iter()
                .any(|entry| entry.state == EffectLifecycleState::OutcomeUnknown),
            "the cancelled turn must write its outcome: {journal:?}"
        );
        let (_recovered, report) = SessionCoordinator::builder(config(2), store, provider)
            .with_epochs(epochs)
            .recover_session(true)
            .await
            .unwrap();
        assert!(
            report.recovered_effects.is_empty(),
            "resume must not treat a clean exit as a crash: {report:?}"
        );

        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of the test directory"
        )]
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn t1_h4_write_file_with_mode_is_atomic_0600_and_rejects_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_dir =
            std::env::temp_dir().join(format!("oms-cli-write-mode-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let target = tmp_dir.join("secret.key");
        write_file_with_mode(&target, b"top-secret-key", 0o600).expect("write secret file");

        assert_eq!(fs::read(&target).unwrap(), b"top-secret-key");
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "secret file must be written with exact mode 0o600"
        );

        // Zero lingering temp files left behind.
        let entries: Vec<_> = fs::read_dir(&tmp_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);

        // Symlink target MUST fail closed without overwriting destination!
        let real_other = tmp_dir.join("victim.txt");
        fs::write(&real_other, b"original").unwrap();
        let sym = tmp_dir.join("sym.key");
        std::os::unix::fs::symlink(&real_other, &sym).unwrap();
        assert!(write_file_with_mode(&sym, b"overwritten", 0o600).is_err());
        assert_eq!(fs::read(&real_other).unwrap(), b"original");

        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of the test directory"
        )]
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn short_api_key_is_not_a_redaction_rule() {
        let short = build_cli_api_key_redactor("localxx").unwrap();
        assert_eq!(short.redact_bytes(b"src/localxx.rs"), b"src/localxx.rs");
        let long = build_cli_api_key_redactor("localxxx").unwrap();
        assert_eq!(long.redact_bytes(b"key localxxx"), b"key [REDACTED]");
    }

    #[test]
    fn stored_contribution_is_redacted_when_it_is_resolved() {
        use oms_contracts::{
            ArtifactDigest, BlobRef, ContentDigest, DeliveryState, PromptRegion, SessionHeader,
            StorageFence,
        };

        let secret = "sk-old-contribution-4242";
        let session_id = SessionId::new(77);
        let branch_id = BranchId::new(1);
        let scope = ExecutionContextScope::Session {
            session_id,
            branch_id,
        };
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let header = store
            .create_session(
                SessionHeader {
                    session_id,
                    active_branch_id: branch_id,
                    revision: 0,
                    lease_holder: EngineId::new(1),
                    lease_epoch: LeaseEpoch::initial(),
                    context_scope: scope.clone(),
                    schema_version: "0.1.0".parse().unwrap(),
                    created_at_unix_ms: 1,
                    updated_at_unix_ms: 1,
                },
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
        let content = format!("deploy with {secret}");
        let digest = ContentDigest::sha256_of(content.as_bytes());
        let receipt = InjectionReceipt {
            injection_id: "inj:old".to_owned(),
            module_digest: ArtifactDigest::sha256_of(b"module"),
            config_digest: ContentDigest::sha256_of(b"config"),
            renderer_version: "0.1.0".parse().unwrap(),
            placement: PromptRegion::SessionStartMemory,
            ordering_key: "02:old".to_owned(),
            rendered_content_ref: BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).unwrap(),
            rendered_content_digest: digest,
            visibility_scope: scope,
            delivery_state: DeliveryState::Frozen,
            delivered_at_unix_ms: None,
        };
        store
            .store_frozen_receipt(
                &StorageFence {
                    session_id,
                    branch_id,
                    writer_id: EngineId::new(1),
                    expected_rev: header.revision,
                    expected_lease_epoch: header.lease_epoch,
                },
                &receipt,
                content.as_bytes(),
            )
            .unwrap();

        let resolver = SqliteReceiptContributionResolver {
            store,
            session_id,
            redactor: Some(build_cli_api_key_redactor(secret).unwrap()),
        };
        assert_eq!(
            resolver.resolve_contribution(&receipt).as_deref(),
            Some("deploy with [REDACTED]")
        );
    }

    #[test]
    fn t1_h4_long_jwt_token_never_disables_cli_redactor() {
        let long_jwt = format!(
            "eyJ{}.eyJ{}.sig{}",
            "a".repeat(180),
            "b".repeat(180),
            "c".repeat(120)
        );
        assert!(long_jwt.len() > DEFAULT_MAX_PATTERN_BYTES);
        let redactor =
            build_cli_api_key_redactor(&long_jwt).expect("long JWT must still build redactor");
        let scrubbed =
            String::from_utf8(redactor.redact_bytes(format!("Bearer {long_jwt} ok").as_bytes()))
                .unwrap();
        assert_eq!(scrubbed, "Bearer [REDACTED] ok");
        assert!(!scrubbed.contains(&long_jwt));
    }

    #[test]
    fn t1_h4_tui_workspace_policy_protects_home_and_rejects_data_dir_inside_workspace() {
        let ws = Path::new("/tmp/proj");
        let data_inside = Path::new("/tmp/proj/data");
        let data_outside = Path::new("/tmp/oms-data");

        // Explicit --data-dir inside workspace MUST fail closed even in $HOME.
        assert!(resolve_tui_workspace_policy(ws, data_inside, true, false, true).is_err());
        assert!(resolve_tui_workspace_policy(ws, data_inside, true, true, true).is_err());

        // Non-home workspace containing default data_dir MUST fail closed (no silent UserGlobal widening).
        assert!(resolve_tui_workspace_policy(ws, data_inside, false, false, true).is_err());

        // Bare `oms` launched from $HOME with default data_dir launches cleanly with expose_workspace_root = false!
        let (home_scope, expose_home) =
            resolve_tui_workspace_policy(ws, data_inside, false, true, true)
                .expect("bare oms in $HOME must launch cleanly");
        assert_eq!(home_scope, ExecutionContextScope::UserGlobal);
        assert!(
            !expose_home,
            "$HOME must NEVER be registered as an unrestricted BrokeredRoot"
        );

        // Normal project workspace with external data_dir gets project scope + BrokeredRoot!
        let (proj_scope, expose_proj) =
            resolve_tui_workspace_policy(ws, data_outside, false, false, false)
                .expect("normal project workspace must succeed");
        assert!(matches!(proj_scope, ExecutionContextScope::Project { .. }));
        assert!(expose_proj);
    }
}
