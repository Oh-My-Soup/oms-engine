//! Command line of `oms`. The `///` comments are its help text.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "oms",
    version,
    about = "OMS v2 CLI — interactive oh-my-soup TUI, signed module store, profiles, and confined durable runtime"
)]
pub(crate) struct Cli {
    /// Emit machine-readable JSON output on stdout.
    #[arg(long, global = true)]
    pub(crate) json: bool,

    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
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
pub(crate) enum StoreCommands {
    /// Initialize a local dev store with a fresh Ed25519 keypair and signed empty index.
    InitDev(InitDevArgs),
    /// Package a compiled module binary + manifest into a local dev store and re-sign the index.
    PublishDev(PublishDevArgs),
    /// Create/update and sign a Phase 2 TUF repository directory (`1.root.json`, `targets`, `snapshot`, `timestamp`).
    PublishTuf(PublishTufArgs),
    /// Authenticate a store target and record an explicit context-bound capability grant locally.
    Grant(GrantArgs),
    /// Revoke every grant of a module in one context. A running session refuses its next call to the module.
    Revoke(RevokeArgs),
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
pub(crate) enum SessionCommands {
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
pub(crate) enum DaemonCommands {
    /// Bind and serve the per-user OMS coordination daemon over a `0o600` Unix domain socket.
    Serve(DaemonServeArgs),
    /// Ping a running OMS coordination daemon over its Unix domain socket.
    Ping(DaemonPingArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProfileCommands {
    /// Show active installed modules, digests, trust roots, and host grants for a context.
    Show(ProfileShowArgs),
}

#[derive(Debug, Args)]
pub(crate) struct InitDevArgs {
    /// Local store directory to initialize.
    #[arg(long)]
    pub(crate) store_dir: PathBuf,
    /// Output path for the Ed25519 secret signing key (written mode 0600).
    #[arg(long)]
    pub(crate) key_out: PathBuf,
    /// Output path for the 64-char hex Ed25519 public key.
    #[arg(long)]
    pub(crate) pubkey_out: PathBuf,
    /// Trust root identifier embedded in `store-index.json`.
    #[arg(long)]
    pub(crate) trust_root: String,
}

#[derive(Debug, Args)]
pub(crate) struct PublishDevArgs {
    /// Local signed store directory.
    #[arg(long)]
    pub(crate) store_dir: PathBuf,
    /// Path to the Ed25519 secret signing key hex file.
    #[arg(long)]
    pub(crate) key_file: PathBuf,
    /// Trust root identifier embedded in `store-index.json`.
    #[arg(long)]
    pub(crate) trust_root: String,
    /// Path to the module's `oms-module.toml` manifest.
    #[arg(long)]
    pub(crate) manifest: PathBuf,
    /// Path to the compiled module entrypoint binary.
    #[arg(long)]
    pub(crate) binary: PathBuf,
    /// Target triple the binary was built for. Default: the target of this program.
    #[arg(long, value_name = "TRIPLE")]
    pub(crate) target: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct PublishTufArgs {
    /// Directory where the TUF repository metadata and `artifacts/` tree will be written.
    #[arg(long)]
    pub(crate) repo_dir: PathBuf,
    /// Trust root identifier embedded in all signed TUF role documents.
    #[arg(long)]
    pub(crate) trust_root: String,
    /// Output path for the Ed25519 secret signing key hex (written mode 0600).
    #[arg(long)]
    pub(crate) key_out: PathBuf,
    /// Output path for the 64-char hex Ed25519 public key.
    #[arg(long)]
    pub(crate) pubkey_out: PathBuf,
    /// Output path for the independently bootstrapped `1.root.json` copy.
    #[arg(long)]
    pub(crate) bootstrap_out: PathBuf,
    /// Path to the module's `oms-module.toml` manifest.
    #[arg(long)]
    pub(crate) manifest: PathBuf,
    /// Path to the compiled module entrypoint binary.
    #[arg(long)]
    pub(crate) binary: PathBuf,
    /// Target triple the binary was built for. Default: the target of this program.
    #[arg(long, value_name = "TRIPLE")]
    pub(crate) target: Option<String>,
    /// Optional existing Ed25519 secret key hex file to reuse when updating an existing TUF repo.
    #[arg(long)]
    pub(crate) key_in: Option<PathBuf>,
    /// Signature quorum threshold embedded in `1.root.json` (defaults to 1).
    #[arg(long, default_value_t = 1)]
    pub(crate) threshold: u64,
    /// Metadata validity horizon in seconds from current UTC time (defaults to 365 days).
    #[arg(long, default_value_t = 365 * 86_400)]
    pub(crate) expires_in_secs: u64,
    /// Optional explicit version number for `(targets, snapshot, timestamp)`.
    #[arg(long)]
    pub(crate) metadata_version: Option<u64>,
}

#[derive(Debug, Args)]
pub(crate) struct GrantArgs {
    /// Local OMS host data directory (must be outside project repositories).
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Local signed store directory path (for local signed stores; pair with `--pubkey`).
    #[arg(long)]
    pub(crate) store_root: Option<String>,
    /// Independently bootstrapped 64-char hex Ed25519 public key (for local signed stores).
    #[arg(long)]
    pub(crate) pubkey: Option<String>,
    /// HTTP(S) TUF repository base URL (for Phase 2 TUF stores; pair with `--bootstrap-root`).
    #[arg(long)]
    pub(crate) repo_url: Option<String>,
    /// Independently bootstrapped `1.root.json` path (for Phase 2 TUF stores; pair with `--repo-url`).
    #[arg(long)]
    pub(crate) bootstrap_root: Option<PathBuf>,
    /// Resolve TUF metadata strictly from cached offline state in `tuf_state.sqlite`.
    #[arg(long)]
    pub(crate) offline: bool,
    /// Expected trust root identifier of the store.
    #[arg(long)]
    pub(crate) trust_root: String,
    /// Module ID to grant (e.g. `oms/tool-files`).
    #[arg(long)]
    pub(crate) module: String,
    /// Optional explicit semantic version to grant (defaults to highest version for host target).
    #[arg(long)]
    pub(crate) version: Option<String>,
    /// Execution context scope (`user` or `project:/abs/or/rel/path`).
    #[arg(long)]
    pub(crate) context: String,
}

#[derive(Debug, Args)]
pub(crate) struct RevokeArgs {
    /// Local OMS host data directory (must be outside project repositories).
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Module ID to revoke (e.g. `oms/tool-files`).
    #[arg(long)]
    pub(crate) module: String,
    /// Execution context scope (`user` or `project:/abs/or/rel/path`).
    #[arg(long)]
    pub(crate) context: String,
}

#[derive(Debug, Args)]
pub(crate) struct InstallArgs {
    /// Module ID to install (e.g. `oms/tool-files`).
    pub(crate) module_id: String,
    /// Local OMS host data directory.
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Local store directory path or URI (remote URLs fail closed in Phase 1).
    #[arg(long)]
    pub(crate) store_root: String,
    /// Independently bootstrapped 64-char hex Ed25519 public key for the store.
    #[arg(long)]
    pub(crate) pubkey: String,
    /// Expected trust root identifier of the store.
    #[arg(long)]
    pub(crate) trust_root: String,
    /// Optional semantic version pin.
    #[arg(long)]
    pub(crate) version: Option<String>,
    /// Execution context scope (`user` or `project:/path`). Defaults to `user`.
    #[arg(long, default_value = "user")]
    pub(crate) context: String,
    /// Stage & publish immutable generation without activating if no host grant exists.
    #[arg(long)]
    pub(crate) allow_ungranted: bool,
}

#[derive(Debug, Args)]
pub(crate) struct InstallTufArgs {
    /// Module ID to install (e.g. `oms/tool-files`).
    pub(crate) module_id: String,
    /// Local OMS host data directory.
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// HTTP(S) TUF remote repository base URL.
    #[arg(long)]
    pub(crate) repo_url: String,
    /// Path to the independently bootstrapped `1.root.json` file.
    #[arg(long)]
    pub(crate) bootstrap_root: PathBuf,
    /// Expected trust root identifier of the TUF repository.
    #[arg(long)]
    pub(crate) trust_root: String,
    /// Verify & install strictly from offline cached metadata/artifacts in `tuf_state.sqlite`.
    #[arg(long)]
    pub(crate) offline: bool,
    /// Optional semantic version pin.
    #[arg(long)]
    pub(crate) version: Option<String>,
    /// Execution context scope (`user` or `project:/path`). Defaults to `user`.
    #[arg(long, default_value = "user")]
    pub(crate) context: String,
    /// Stage & publish immutable generation without activating if no host grant exists.
    #[arg(long)]
    pub(crate) allow_ungranted: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SessionImportV3Args {
    /// Local OMS host data directory containing `sessions.sqlite`.
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Path to the legacy `oh-my-soup` JSONL v3 session file.
    #[arg(long)]
    pub(crate) jsonl: PathBuf,
    /// Non-zero numeric OMS v2 session ID to assign to the imported session.
    #[arg(long)]
    pub(crate) session_id: u64,
}

#[derive(Debug, Args)]
pub(crate) struct SessionExportV4Args {
    /// Local OMS host data directory containing `sessions.sqlite`.
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Non-zero numeric OMS v2 session ID to export.
    #[arg(long)]
    pub(crate) session_id: u64,
    /// Optional destination file path (writes mode 0600; prints to stdout when omitted).
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct SessionImportV4Args {
    /// Local OMS host data directory containing `sessions.sqlite`.
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Path to the OMS v2 JSONL v4 interchange file.
    #[arg(long)]
    pub(crate) jsonl: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct DaemonServeArgs {
    /// Path to the per-user Unix domain socket (`0o600`).
    #[arg(long)]
    pub(crate) socket: PathBuf,
    /// Optional private (`0600`) SQLite WAL state database path for durable leases and mutexes.
    #[arg(long)]
    pub(crate) state_db: Option<PathBuf>,
    /// Optional idle auto-exit timeout in milliseconds once all clients, units, mutexes, and
    /// frozen sessions drain.
    #[arg(long)]
    pub(crate) idle_timeout_ms: Option<u64>,
}

#[derive(Debug, Args)]
pub(crate) struct DaemonPingArgs {
    /// Path to the running daemon's Unix domain socket.
    #[arg(long)]
    pub(crate) socket: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct VerifyArgs {
    /// Installed module ID to verify (e.g. `oms/tool-files`).
    pub(crate) module_id: String,
    /// Local OMS host data directory.
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Execution context scope (`user` or `project:/path`). Defaults to `user`.
    #[arg(long, default_value = "user")]
    pub(crate) context: String,
}

#[derive(Debug, Args)]
pub(crate) struct ProfileShowArgs {
    /// Local OMS host data directory.
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Execution context scope (`user` or `project:/path`). Defaults to `user`.
    #[arg(long, default_value = "user")]
    pub(crate) context: String,
}

#[derive(Debug, Clone, Args, Default)]
pub(crate) struct TuiArgs {
    /// Workspace root directory exposed via `ConfinedFsCapBroker` under handle `"workspace"` (defaults to current working directory).
    #[arg(long)]
    pub(crate) workspace: Option<PathBuf>,
    /// Local OMS host data directory (defaults to `$XDG_DATA_HOME/oms-v2` or `~/.local/share/oms-v2`).
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,
    /// Numeric non-zero session ID (defaults to `1` or next unused ID; recovers if session already exists).
    #[arg(long)]
    pub(crate) session_id: Option<u64>,
    /// Built-in `oh-my-soup` theme preset (`dark` [default], `light`, `alabaster`, `amethyst`).
    #[expect(
        rustdoc::broken_intra_doc_links,
        reason = "clap prints this comment as help text"
    )]
    #[arg(long)]
    pub(crate) theme: Option<String>,
    /// Built-in composer frame shape (`band` [default], `box`, `claude`, `pi`, `borderless`, `rule`, `field`, `rail`).
    #[expect(
        rustdoc::broken_intra_doc_links,
        reason = "clap prints this comment as help text"
    )]
    #[arg(long)]
    pub(crate) shape: Option<String>,
    /// Optional model selector override (`provider/model:effort`, role name, or model ID).
    #[arg(long)]
    pub(crate) model: Option<String>,
    /// Optional OpenAI-compatible base URL or full endpoint override.
    #[arg(long)]
    pub(crate) endpoint: Option<String>,
    /// Optional OpenAI wire dialect override (`responses`, `codex-responses`, or `chat-completions`).
    #[expect(clippy::doc_markdown, reason = "clap prints this comment as help text")]
    #[arg(long)]
    pub(crate) api: Option<String>,
    /// Optional legacy `~/.oms/agent` catalog directory override (defaults to `$OMS_AGENT_DIR` or `~/.oms/agent`).
    #[arg(long)]
    pub(crate) oms_agent_dir: Option<PathBuf>,
    /// Installed verified confined module ID(s) to load (repeatable; authorized active modules in `data_dir` are also auto-loaded).
    #[arg(long = "module")]
    pub(crate) modules: Vec<String>,
    /// Automatically approve interactive tool approval prompts instead of using the R16 dock approval dialog.
    #[arg(long)]
    pub(crate) auto_approve: bool,
    /// Run the graphical TUI without requiring API credentials (local session / slash commands / demo preview).
    #[arg(long)]
    pub(crate) offline: bool,
    /// Optional `oms-daemon` socket path for claiming an exclusive session lease during the
    /// interactive session (auto-discovered from the default per-user daemon socket when running).
    #[arg(long)]
    pub(crate) daemon_socket: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Local OMS host data directory holding `sessions.sqlite`, `memory.sqlite`, `grants.sqlite`.
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Workspace root directory exposed via `ConfinedFsCapBroker` under handle `"workspace"`. Must not be or contain the home directory.
    #[arg(long)]
    pub(crate) workspace: PathBuf,
    /// User prompt text to send for this turn.
    #[arg(long)]
    pub(crate) prompt: String,
    /// Numeric non-zero session ID (defaults to next unused ID for new sessions; required on `--resume`).
    #[arg(long)]
    pub(crate) session_id: Option<u64>,
    /// Recover and resume an existing session from SQLite WAL instead of creating a new one.
    #[arg(long)]
    pub(crate) resume: bool,
    /// Installed verified confined module ID(s) to load for this session (e.g. `oms/tool-files`).
    #[arg(long = "module")]
    pub(crate) modules: Vec<String>,
    /// OpenAI API endpoint URL (defaults to the selected OpenAI API endpoint unless `--oms-catalog` discovers one).
    #[expect(clippy::doc_markdown, reason = "clap prints this comment as help text")]
    #[arg(long)]
    pub(crate) endpoint: Option<String>,
    /// Model identifier or catalog selector (`provider/model:effort` when `--oms-catalog` is set; defaults to `gpt-5-codex` otherwise).
    #[arg(long)]
    pub(crate) model: Option<String>,
    /// OpenAI API wire dialect (`auto` [default], `responses`, `codex-responses`, or `chat-completions`).
    #[expect(
        clippy::doc_markdown,
        rustdoc::broken_intra_doc_links,
        reason = "clap prints this comment as help text"
    )]
    #[arg(long, default_value = "auto")]
    pub(crate) api: String,
    /// Load model, endpoint, dialect compat flags, and brokered secret handle from `~/.oms/agent/{config.yml,models.yml}`.
    #[arg(long)]
    pub(crate) oms_catalog: bool,
    /// Optional path to legacy `~/.oms/agent` directory (used with `--oms-catalog`).
    #[arg(long)]
    pub(crate) oms_agent_dir: Option<PathBuf>,
    /// Environment variable holding the provider API key injected at the HTTP broker boundary.
    #[arg(long, default_value = "OPENAI_API_KEY")]
    pub(crate) api_key_env: String,
    /// Optional memory note(s) `KEY=VALUE` seeded into `LocalMemorySystem` for the context scope.
    #[arg(long = "memory-note")]
    pub(crate) memory_notes: Vec<String>,
    /// Execution context scope (`user` or `project:/path`). Defaults to `project:<workspace>`.
    #[arg(long)]
    pub(crate) context: Option<String>,
    /// Automatically approve interactive approval prompts via `AutoApproveTrustedChannel`.
    #[arg(long)]
    pub(crate) auto_approve: bool,
    /// Optional `oms-daemon` socket path for claiming an exclusive session lease during the run
    /// (auto-discovered from the default per-user daemon socket when running).
    #[arg(long)]
    pub(crate) daemon_socket: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum BuildSubcommands {
    /// Audit a Rust crate source directory and compute its canonical RFC 6962 Merkle SHA-256 TCB digest.
    ComputeTcbDigest(ComputeTcbDigestArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ComputeTcbDigestArgs {
    /// Rust crate source directory containing `Cargo.toml` and `src/`.
    #[arg(long)]
    pub(crate) crate_dir: PathBuf,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct BuildProfileArgs {
    #[command(subcommand)]
    pub(crate) subcommand: Option<BuildSubcommands>,

    /// Audit a Rust crate source directory and compute its canonical RFC 6962 Merkle SHA-256 TCB digest.
    #[arg(long)]
    pub(crate) compute_tcb_digest: Option<PathBuf>,

    /// Path to declarative static profile specification (`oms-profile.toml`).
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,

    /// Path to mandatory explicit operator TCB approval manifest (`tcb-opt-in.toml`).
    #[arg(long)]
    pub(crate) tcb_opt_in: Option<PathBuf>,

    /// Destination directory for generated Cargo crate and `TCB_BUILD_ATTESTATION.json`.
    #[arg(long)]
    pub(crate) output_dir: Option<PathBuf>,

    /// Invoke `cargo build` on the generated profile crate and verify runtime `--print-attestation` & `--list-modules`.
    #[arg(long)]
    pub(crate) compile: bool,

    /// Compile with `--release` when `--compile` is enabled.
    #[arg(long)]
    pub(crate) release: bool,

    /// Optional explicit `CARGO_TARGET_DIR` used when `--compile` is enabled.
    #[arg(long)]
    pub(crate) cargo_target_dir: Option<PathBuf>,

    /// Optional path to a 32-byte hex Ed25519 secret signing key file to sign `TCB_BUILD_ATTESTATION.json`.
    #[arg(long)]
    pub(crate) signing_key_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct SessionMoveArgs {
    /// Source node SQLite WAL session database path (`source.sqlite`).
    #[arg(long)]
    pub(crate) source_db: PathBuf,
    /// Destination node SQLite WAL session database path (`dest.sqlite`).
    #[arg(long)]
    pub(crate) dest_db: PathBuf,
    /// Durable 2PC coordinator SQLite WAL database path (`coordinator.sqlite`).
    #[arg(long)]
    pub(crate) coordinator_db: PathBuf,
    /// Non-zero numeric OMS v2 session ID to move.
    #[arg(long)]
    pub(crate) session_id: u64,
    /// Optional explicit non-zero 2PC move transaction ID (auto-assigned monotonically when omitted).
    #[arg(long)]
    pub(crate) tx_id: Option<u64>,
    /// Non-zero numeric source storage node ID (must differ from `--dest-node-id`).
    #[arg(long, default_value_t = 1)]
    pub(crate) source_node_id: u64,
    /// Non-zero numeric destination storage node ID (must differ from `--source-node-id`).
    #[arg(long, default_value_t = 2)]
    pub(crate) dest_node_id: u64,
    /// Optional non-zero numeric writer/engine ID assigned the active lease on destination.
    #[arg(long)]
    pub(crate) new_writer_id: Option<u64>,
}

#[derive(Debug, Args)]
pub(crate) struct SessionRecoverMoveArgs {
    /// Source node SQLite WAL session database path (`source.sqlite`).
    #[arg(long)]
    pub(crate) source_db: PathBuf,
    /// Destination node SQLite WAL session database path (`dest.sqlite`).
    #[arg(long)]
    pub(crate) dest_db: PathBuf,
    /// Durable 2PC coordinator SQLite WAL database path (`coordinator.sqlite`).
    #[arg(long)]
    pub(crate) coordinator_db: PathBuf,
    /// Non-zero 2PC move transaction ID to recover.
    #[arg(long)]
    pub(crate) tx_id: u64,
    /// Optional non-zero writer/engine ID restored on `--source-db` if conservative abort is required.
    #[arg(long)]
    pub(crate) fallback_writer_id: Option<u64>,
}

#[derive(Debug, Args)]
pub(crate) struct InstallOciArgs {
    /// Digest-pinned OCI module URI (`oci://<host[:port]>/<namespace>/<repo>@sha256:<64-hex>`).
    #[arg(long)]
    pub(crate) oci_ref: String,
    /// Path to the Ed25519-signed OCI attestation envelope JSON (`OciAttestationEnvelope`).
    #[arg(long)]
    pub(crate) attestation_file: PathBuf,
    /// Independently bootstrapped trust root identifier expected on the attestation.
    #[arg(long, visible_alias = "trust-root")]
    pub(crate) trust_root_id: String,
    /// Independently bootstrapped 64-char hex Ed25519 verifying public key.
    #[arg(long, visible_alias = "pubkey")]
    pub(crate) public_key_hex: String,
    /// Local OMS host data directory (must reside outside project repositories).
    #[arg(long)]
    pub(crate) data_dir: PathBuf,
    /// Optional project directory binding installation to `project:<DIR>` context scope.
    #[arg(long)]
    pub(crate) project_dir: Option<PathBuf>,
    /// Optional explicit execution context scope (`user` or `project:/path`) when `--project-dir` is omitted.
    #[arg(long)]
    pub(crate) context: Option<String>,
    /// Stage & publish immutable generation without activating if no host grant exists.
    #[arg(long)]
    pub(crate) allow_ungranted: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ImportMarketplaceArgs {
    /// Path to the untrusted legacy `oh-my-soup` or Claude Code plugin directory.
    #[arg(long)]
    pub(crate) plugin_dir: PathBuf,
    /// Destination local OMS v2 signed store directory.
    #[arg(long)]
    pub(crate) store_dir: PathBuf,
    /// Path to the Ed25519 secret signing key hex file used to sign `store-index.json`.
    #[arg(long)]
    pub(crate) secret_key_file: PathBuf,
    /// Optional publisher identifier override for the quarantined package.
    #[arg(long)]
    pub(crate) publisher_id: Option<String>,
    /// Optional store trust root ID (reuses existing `store-index.json` trust root or defaults to `oms-quarantine-store`).
    #[arg(long, visible_alias = "trust-root")]
    pub(crate) trust_root_id: Option<String>,
    /// Optional plugin name selector when `--plugin-dir` contains a multi-plugin `registry.json` / `marketplace.json`.
    #[arg(long)]
    pub(crate) plugin_name: Option<String>,
}
