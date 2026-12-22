//! `oms` — Command-line interface for OMS v2 signed module store, profiles,
//! and durable session execution (RFC-0001 v5 §5 & §7 Phase 1E).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Phase 1 store policy (`R20`): remote mutable stores (`http://`, `https://`, remote git)
//!   fail closed via `StoreConfig::from_source` + `StoreManager::install_from_store_config`.
//! - Context-bound local Host Grant Store (`R21`, `B5`): grants are stored strictly outside
//!   project repositories and never transfer across contexts. The default data directory shares
//!   `~/.local/share/oms/grants.sqlite` with `oms-next`. Any other one has its own `grants.sqlite`.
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

mod interrupt;
mod openai_provider;
mod redaction;
mod retention_flush;
mod run;
mod tui;

use std::{path::PathBuf, process::ExitCode};

use clap::{Args, Parser, Subcommand};
use oms_admin::{
    build_commands::{self, BuildProfileRequest},
    daemon_commands,
    grant_commands::{self, GrantRequest, RevokeRequest},
    marketplace_commands::{self, ImportMarketplaceRequest},
    oci_commands::{self, InstallOciRequest},
    profile_commands,
    session_commands::{self, ImportV3Summary},
    session_move_commands::{self, MoveDatabasePaths, MoveRequest, RecoverMoveRequest},
    store_commands::{self, InitDevRequest, InstallRequest, PublishDevRequest},
    tuf_commands::{self, InstallTufRequest, PublishTufRequest},
};

use crate::{run::cmd_run, tui::cmd_tui};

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
    /// Target triple the binary was built for. Default: the target of this program.
    #[arg(long, value_name = "TRIPLE")]
    target: Option<String>,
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
    /// Target triple the binary was built for. Default: the target of this program.
    #[arg(long, value_name = "TRIPLE")]
    target: Option<String>,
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
struct RevokeArgs {
    /// Local OMS host data directory (must be outside project repositories).
    #[arg(long)]
    data_dir: PathBuf,
    /// Module ID to revoke (e.g. `oms/tool-files`).
    #[arg(long)]
    module: String,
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
        Some(Commands::Store { command }) => dispatch_store(&command, json_output).await,
        Some(Commands::Profile { command }) => match command {
            ProfileCommands::Show(args) => profile_commands::show(
                &args.data_dir,
                &args.context,
                "OMS Profile Summary:",
                json_output,
            ),
        },
        Some(Commands::Session { command }) => dispatch_session(&command, json_output),
        Some(Commands::Daemon { command }) => match command {
            DaemonCommands::Serve(args) => daemon_commands::serve(&args.socket, json_output).await,
            DaemonCommands::Ping(args) => daemon_commands::ping(&args.socket, json_output).await,
        },
        Some(Commands::Build(args)) => dispatch_build(args, json_output),
        Some(Commands::Run(args)) => cmd_run(args, json_output).await,
    }
}

async fn dispatch_store(command: &StoreCommands, json_output: bool) -> CliResult<()> {
    match command {
        StoreCommands::InitDev(args) => {
            let request = InitDevRequest {
                store_dir: &args.store_dir,
                key_out: &args.key_out,
                pubkey_out: &args.pubkey_out,
                trust_root: &args.trust_root,
            };
            store_commands::init_dev(&request, json_output)
        }
        StoreCommands::PublishDev(args) => {
            let request = PublishDevRequest {
                store_dir: &args.store_dir,
                key_file: &args.key_file,
                trust_root: &args.trust_root,
                manifest: &args.manifest,
                binary: &args.binary,
                target: args.target.as_deref(),
            };
            store_commands::publish_dev(&request, json_output)
        }
        StoreCommands::PublishTuf(args) => {
            let request = PublishTufRequest {
                repo_dir: &args.repo_dir,
                trust_root: &args.trust_root,
                key_out: &args.key_out,
                pubkey_out: &args.pubkey_out,
                bootstrap_out: &args.bootstrap_out,
                manifest: &args.manifest,
                binary: &args.binary,
                target: args.target.as_deref(),
                key_in: args.key_in.as_deref(),
                threshold: args.threshold,
                expires_in_secs: args.expires_in_secs,
                metadata_version: args.metadata_version,
            };
            tuf_commands::publish_tuf(&request, json_output)
        }
        StoreCommands::Grant(args) => {
            let request = GrantRequest {
                data_dir: &args.data_dir,
                store_root: args.store_root.as_deref(),
                pubkey: args.pubkey.as_deref(),
                repo_url: args.repo_url.as_deref(),
                bootstrap_root: args.bootstrap_root.as_deref(),
                offline: args.offline,
                trust_root: &args.trust_root,
                module_id: &args.module,
                version: args.version.as_deref(),
                context: &args.context,
            };
            grant_commands::grant(&request, json_output).await
        }
        StoreCommands::Revoke(args) => {
            let request = RevokeRequest {
                data_dir: &args.data_dir,
                module_id: &args.module,
                context: &args.context,
            };
            grant_commands::revoke(&request, json_output)
        }
        StoreCommands::Install(args) => {
            let request = InstallRequest {
                module_id: &args.module_id,
                data_dir: &args.data_dir,
                store_root: &args.store_root,
                pubkey: &args.pubkey,
                trust_root: &args.trust_root,
                version: args.version.as_deref(),
                context: &args.context,
                allow_ungranted: args.allow_ungranted,
            };
            store_commands::install(&request, json_output).await
        }
        StoreCommands::InstallTuf(args) => {
            let request = InstallTufRequest {
                module_id: &args.module_id,
                data_dir: &args.data_dir,
                repo_url: &args.repo_url,
                bootstrap_root: &args.bootstrap_root,
                trust_root: &args.trust_root,
                offline: args.offline,
                version: args.version.as_deref(),
                context: &args.context,
                allow_ungranted: args.allow_ungranted,
            };
            tuf_commands::install_tuf(&request, json_output).await
        }
        StoreCommands::InstallOci(args) => {
            let request = InstallOciRequest {
                oci_ref: &args.oci_ref,
                attestation_file: &args.attestation_file,
                trust_root_id: &args.trust_root_id,
                public_key_hex: &args.public_key_hex,
                data_dir: &args.data_dir,
                project_dir: args.project_dir.as_deref(),
                context: args.context.as_deref(),
                allow_ungranted: args.allow_ungranted,
            };
            oci_commands::install_oci(&request, json_output).await
        }
        StoreCommands::ImportMarketplace(args) => {
            let request = ImportMarketplaceRequest {
                plugin_dir: &args.plugin_dir,
                store_dir: &args.store_dir,
                secret_key_file: &args.secret_key_file,
                publisher_id: args.publisher_id.as_deref(),
                trust_root_id: args.trust_root_id.as_deref(),
                plugin_name: args.plugin_name.as_deref(),
            };
            marketplace_commands::import_marketplace(&request, json_output)
        }
        StoreCommands::Verify(args) => {
            store_commands::verify(&args.module_id, &args.data_dir, &args.context, json_output)
        }
    }
}

fn dispatch_session(command: &SessionCommands, json_output: bool) -> CliResult<()> {
    match command {
        SessionCommands::ImportV3(args) => session_commands::import_v3(
            &args.data_dir,
            &args.jsonl,
            args.session_id,
            ImportV3Summary::WithEntryCounts,
            json_output,
        ),
        SessionCommands::ExportV4(args) => session_commands::export_v4(
            &args.data_dir,
            args.session_id,
            args.out.as_deref(),
            json_output,
        ),
        SessionCommands::ImportV4(args) => {
            session_commands::import_v4(&args.data_dir, &args.jsonl, json_output)
        }
        SessionCommands::Move(args) => {
            let request = MoveRequest {
                databases: MoveDatabasePaths {
                    source_db: &args.source_db,
                    dest_db: &args.dest_db,
                    coordinator_db: &args.coordinator_db,
                },
                session_id: args.session_id,
                tx_id: args.tx_id,
                source_node_id: args.source_node_id,
                dest_node_id: args.dest_node_id,
                new_writer_id: args.new_writer_id,
                reserve_error: "failed to reserve a 2PC move transaction ID",
            };
            session_move_commands::move_session(&request, json_output)
        }
        SessionCommands::RecoverMove(args) => {
            let request = RecoverMoveRequest {
                databases: MoveDatabasePaths {
                    source_db: &args.source_db,
                    dest_db: &args.dest_db,
                    coordinator_db: &args.coordinator_db,
                },
                tx_id: args.tx_id,
                fallback_writer_id: args.fallback_writer_id,
            };
            session_move_commands::recover_move(&request, json_output)
        }
    }
}

fn dispatch_build(args: BuildProfileArgs, json_output: bool) -> CliResult<()> {
    if let Some(BuildSubcommands::ComputeTcbDigest(sub)) = args.subcommand {
        return build_commands::compute_tcb_digest(&sub.crate_dir, json_output);
    }
    if let Some(ref crate_dir) = args.compute_tcb_digest {
        return build_commands::compute_tcb_digest(crate_dir, json_output);
    }

    let profile = args.profile.ok_or_else(|| {
        "missing required `--profile <PATH>` (or run `oms build compute-tcb-digest --crate-dir <DIR>`)".to_owned()
    })?;
    let output_dir = args.output_dir.ok_or_else(|| {
        "missing required `--output-dir <DIR>` for `oms build --profile`".to_owned()
    })?;
    let request = BuildProfileRequest {
        profile: &profile,
        output_dir: &output_dir,
        tcb_opt_in: args.tcb_opt_in.as_deref(),
        compile: args.compile,
        release: args.release,
        cargo_target_dir: args.cargo_target_dir,
        signing_key_file: args.signing_key_file.as_deref(),
    };
    build_commands::build_profile(request, json_output)
}
