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

use clap::{Args, Parser, Subcommand};
use oms_contracts::{
    AuthorizationDomain, BranchId, EngineEvent, EngineId, ExecutionContextScope, InjectionReceipt,
    LeaseEpoch, ModuleManifest, ProviderAccountAffinity, RedirectPolicy, ResourceHandleId,
    SecretHandleId, SessionId, StoreTrustRootId,
};
use oms_daemon::{DaemonClient, DaemonServer, DaemonServices};
use oms_memory_local::LocalMemorySystem;
use oms_provider_openai::{
    ContributionResolver, EpochProvider, EpochSnapshot, OpenAiResponsesConfig,
    OpenAiResponsesProvider, DEFAULT_OPENAI_RESPONSES_ENDPOINT,
};
use oms_runtime::{
    readonly_workspace_authority_layers, AutoApproveTrustedChannel, DenyAllApprovalChannel,
    SessionCoordinator, SessionCoordinatorConfig, ToolHost, ToolRegistry,
};
use oms_sdk::{SdkError, SessionStore};
use oms_security_runtime::{
    canonical_origin, BrokerSecretEntry, BrokeredRoot, ConfinedFsCapBroker, LiveEpochFence,
    LiveEpochs, ProtectedSecret, ScopedHttpCredentialBroker, StreamingLiteralRedactor,
    DEFAULT_MAX_PATTERN_BYTES,
};
use oms_storage_sqlite::SqliteSessionStore;
use oms_store::{
    current_target_triple, execution_context_key, package_module_tar_gz, project_context_scope,
    sign_local_store, write_packaged_artifact_to_store, HostGrantStore, SignedTufRole, StoreConfig,
    StoreKeypair, StoreManager, TrustedStoreRoot, TufBootstrapRoot, TufRemoteClient,
    TufRemoteStoreConfig, TufRepositoryPublisher, TufSigningKey, TufTargetsRole,
    STORE_INDEX_SIG_FILENAME,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

type CliResult<T> = Result<T, String>;

#[derive(Debug, Parser)]
#[command(
    name = "oms",
    version,
    about = "OMS v2 CLI — signed local module store, profiles, and confined durable runtime"
)]
struct Cli {
    /// Emit machine-readable JSON output on stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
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
    /// Run or resume a durable OMS v2 session turn against an OpenAI Responses endpoint.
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

#[derive(Debug, Args)]
struct RunArgs {
    /// Local OMS host data directory holding `sessions.sqlite`, `memory.sqlite`, `grants.sqlite`.
    #[arg(long)]
    data_dir: PathBuf,
    /// Workspace root directory exposed via `ConfinedFsCapBroker` under handle `"workspace"`.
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
    /// OpenAI Responses API endpoint URL.
    #[arg(long, default_value = DEFAULT_OPENAI_RESPONSES_ENDPOINT)]
    endpoint: String,
    /// Model identifier sent to the provider.
    #[arg(long, default_value = "gpt-5-codex")]
    model: String,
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
}

impl ContributionResolver for SqliteReceiptContributionResolver {
    fn resolve_contribution(&self, receipt: &InjectionReceipt) -> Option<String> {
        let bytes = self
            .store
            .load_receipt_content(&receipt.injection_id, self.session_id)
            .ok()?;
        String::from_utf8(bytes).ok()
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
    finish_reason: String,
    tool_results_count: usize,
    frozen_receipts_count: usize,
    replayed_receipt_ids: Vec<String>,
    recovered_effects_count: usize,
    loaded_modules: Vec<String>,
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
                eprintln!("{}", payload);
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
        Commands::Store { command } => match command {
            StoreCommands::InitDev(args) => cmd_store_init_dev(args, json_output),
            StoreCommands::PublishDev(args) => cmd_store_publish_dev(args, json_output),
            StoreCommands::PublishTuf(args) => cmd_store_publish_tuf(args, json_output),
            StoreCommands::Grant(args) => cmd_store_grant(args, json_output).await,
            StoreCommands::Install(args) => cmd_store_install(args, json_output).await,
            StoreCommands::InstallTuf(args) => cmd_store_install_tuf(args, json_output).await,
            StoreCommands::Verify(args) => cmd_store_verify(args, json_output),
        },
        Commands::Profile { command } => match command {
            ProfileCommands::Show(args) => cmd_profile_show(args, json_output),
        },
        Commands::Session { command } => match command {
            SessionCommands::ImportV3(args) => cmd_session_import_v3(args, json_output),
            SessionCommands::ExportV4(args) => cmd_session_export_v4(args, json_output),
            SessionCommands::ImportV4(args) => cmd_session_import_v4(args, json_output),
        },
        Commands::Daemon { command } => match command {
            DaemonCommands::Serve(args) => cmd_daemon_serve(args, json_output).await,
            DaemonCommands::Ping(args) => cmd_daemon_ping(args, json_output).await,
        },
        Commands::Run(args) => cmd_run(args, json_output).await,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
            .map_err(|e| format!("invalid session_id `{sid_str}`: {e}"))?;
        let bid: u64 = bid_str
            .parse()
            .map_err(|e| format!("invalid branch_id `{bid_str}`: {e}"))?;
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
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
        }
    }
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("failed to open `{}` for writing: {e}", path.display()))?;
    file.write_all(content)
        .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to fsync `{}`: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("failed to set mode {:o} on `{}`: {e}", mode, path.display()))?;
    Ok(())
}

fn print_json<T: Serialize>(value: &T) -> CliResult<()> {
    let serialized = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))?;
    println!("{serialized}");
    Ok(())
}

// ============================================================================
// Subcommand 1: `oms store init-dev`
// ============================================================================

fn cmd_store_init_dev(args: InitDevArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|e| format!("invalid --trust-root: {e}"))?;

    let keypair = StoreKeypair::generate();
    let secret_hex = keypair.secret_key_hex();
    let pubkey_hex = keypair.public_key_hex();

    // Sanity-check hex encoding round-trip (uses `hex` crate explicitly).
    let decoded_pub = hex::decode(&pubkey_hex)
        .map_err(|e| format!("internal error decoding generated public key hex: {e}"))?;
    if decoded_pub.len() != 32 {
        return Err("internal error: generated Ed25519 public key was not 32 bytes".to_owned());
    }

    write_file_with_mode(&args.key_out, format!("{secret_hex}\n").as_bytes(), 0o600)?;
    write_file_with_mode(&args.pubkey_out, format!("{pubkey_hex}\n").as_bytes(), 0o644)?;

    let (trusted_root, _index, sig_hex) = sign_local_store(
        &args.store_dir,
        trust_root_id.clone(),
        &keypair,
        Vec::new(),
        now_unix_secs(),
    )
    .map_err(|e| format!("failed to initialize signed local store: {e}"))?;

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
        println!("  secret_key : {} (mode 0600)", out.secret_key_path.display());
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

fn cmd_store_publish_dev(args: PublishDevArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|e| format!("invalid --trust-root: {e}"))?;

    let secret_hex = fs::read_to_string(&args.key_file)
        .map_err(|e| format!("failed to read --key-file `{}`: {e}", args.key_file.display()))?;
    let keypair = StoreKeypair::from_secret_hex(&secret_hex)
        .map_err(|e| format!("invalid Ed25519 secret key in `{}`: {e}", args.key_file.display()))?;

    let manifest_toml = fs::read_to_string(&args.manifest)
        .map_err(|e| format!("failed to read --manifest `{}`: {e}", args.manifest.display()))?;
    let manifest = ModuleManifest::from_toml_str(&manifest_toml)
        .map_err(|e| format!("invalid module manifest `{}`: {e}", args.manifest.display()))?;

    let binary_bytes = fs::read(&args.binary)
        .map_err(|e| format!("failed to read --binary `{}`: {e}", args.binary.display()))?;

    // Preserve any existing verified targets in `store-index.json` when already signed.
    let mut targets = if args.store_dir.join(STORE_INDEX_SIG_FILENAME).exists() {
        let existing_root = TrustedStoreRoot::new(
            trust_root_id.clone(),
            keypair.public_key_hex(),
            args.store_dir.clone(),
        )
        .map_err(|e| format!("failed to construct trust root for existing store: {e}"))?;
        let verified = existing_root
            .load_verified_index()
            .map_err(|e| format!("existing store index failed verification before publish: {e}"))?;
        verified.index.targets
    } else {
        Vec::new()
    };

    let packaged = package_module_tar_gz(&manifest, &binary_bytes, &[])
        .map_err(|e| format!("failed to package module archive: {e}"))?;
    let target = write_packaged_artifact_to_store(&args.store_dir, &trust_root_id, &packaged)
        .map_err(|e| format!("failed to write packaged artifact into store: {e}"))?;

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
    .map_err(|e| format!("failed to sign updated store index: {e}"))?;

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

fn cmd_store_publish_tuf(args: PublishTufArgs, json_output: bool) -> CliResult<()> {
    let trust_root_id = StoreTrustRootId::new(args.trust_root.trim())
        .map_err(|e| format!("invalid --trust-root: {e}"))?;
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
            let secret_hex = fs::read_to_string(key_in_path).map_err(|e| {
                format!(
                    "failed to read --key-in `{}`: {e}",
                    key_in_path.display()
                )
            })?;
            TufSigningKey::from_secret_hex(1, &secret_hex).map_err(|e| {
                format!(
                    "invalid Ed25519 secret key in `{}`: {e}",
                    key_in_path.display()
                )
            })?
        }
        None => TufSigningKey::generate(1),
    };

    let secret_hex = signer.keypair.secret_key_hex();
    let pubkey_hex = signer.public_key_hex();
    write_file_with_mode(&args.key_out, format!("{secret_hex}\n").as_bytes(), 0o600)?;
    write_file_with_mode(&args.pubkey_out, format!("{pubkey_hex}\n").as_bytes(), 0o644)?;

    let manifest_toml = fs::read_to_string(&args.manifest)
        .map_err(|e| format!("failed to read --manifest `{}`: {e}", args.manifest.display()))?;
    let manifest = ModuleManifest::from_toml_str(&manifest_toml)
        .map_err(|e| format!("invalid module manifest `{}`: {e}", args.manifest.display()))?;
    let binary_bytes = fs::read(&args.binary)
        .map_err(|e| format!("failed to read --binary `{}`: {e}", args.binary.display()))?;

    let now = now_unix_secs();
    let expires_at = now.saturating_add(args.expires_in_secs.max(60));

    let publisher = TufRepositoryPublisher::new(&args.repo_dir, trust_root_id.clone())
        .map_err(|e| format!("failed to initialize TUF repository publisher: {e}"))?;

    // Preserve existing `1.root.json` if updating with `--key-in`, otherwise publish initial root v1.
    let existing_root_path = args.repo_dir.join("1.root.json");
    let (root_version, bootstrap_bytes) = if args.key_in.is_some() && existing_root_path.exists() {
        let bytes = fs::read(&existing_root_path).map_err(|e| {
            format!(
                "failed to read existing `{}`: {e}",
                existing_root_path.display()
            )
        })?;
        let parsed = TufBootstrapRoot::from_json_bytes(trust_root_id.clone(), &bytes, now)
            .map_err(|e| format!("existing 1.root.json failed validation: {e}"))?;
        (parsed.signed_root.signed.version, bytes)
    } else {
        let keys = BTreeMap::from([signer.public_key_entry()]);
        let signed_root = publisher
            .publish_initial_root(args.threshold, keys, &[&signer], expires_at)
            .map_err(|e| format!("failed to publish initial TUF 1.root.json: {e}"))?;
        let bytes = signed_root
            .to_pretty_json_bytes()
            .map_err(|e| format!("failed to serialize 1.root.json: {e}"))?;
        (signed_root.signed.version, bytes)
    };
    write_file_with_mode(&args.bootstrap_out, &bootstrap_bytes, 0o644)?;

    // Preserve existing targets and bump metadata version if updating an existing TUF repo with `--key-in`.
    let existing_targets_path = args.repo_dir.join("targets.json");
    let (mut targets, auto_version) = if args.key_in.is_some() && existing_targets_path.exists() {
        let raw = fs::read(&existing_targets_path).map_err(|e| {
            format!(
                "failed to read existing `{}`: {e}",
                existing_targets_path.display()
            )
        })?;
        let parsed: SignedTufRole<TufTargetsRole> = serde_json::from_slice(&raw)
            .map_err(|e| format!("failed to parse existing targets.json: {e}"))?;
        (
            parsed.signed.targets,
            parsed.signed.version.saturating_add(1),
        )
    } else {
        (Vec::new(), 1u64)
    };

    let meta_version = args.metadata_version.unwrap_or(auto_version);
    if meta_version == 0 {
        return Err("--metadata-version must be >= 1".to_owned());
    }

    let packaged = package_module_tar_gz(&manifest, &binary_bytes, &[])
        .map_err(|e| format!("failed to package module archive: {e}"))?;
    let target = publisher
        .add_packaged_artifact(&packaged)
        .map_err(|e| format!("failed to write packaged artifact to TUF repo: {e}"))?;

    targets.retain(|existing| {
        !(existing.module_id == target.module_id
            && existing.version == target.version
            && existing.target_triple == target.target_triple)
    });
    targets.push(target.clone());

    let published = publisher
        .publish_metadata(
            meta_version,
            meta_version,
            meta_version,
            targets,
            &[&signer],
            expires_at,
        )
        .map_err(|e| format!("failed to publish signed TUF metadata: {e}"))?;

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
        targets_version: published.targets.signed.version,
        snapshot_version: published.snapshot.signed.version,
        timestamp_version: published.timestamp.signed.version,
        expires_at_unix_secs: expires_at,
        module_id: target.module_id.as_str().to_owned(),
        publisher_id: target.publisher_id.as_str().to_owned(),
        version: target.version.to_string(),
        target_triple: target.target_triple.as_str().to_owned(),
        artifact_digest: target.artifact_digest.as_hex().to_owned(),
        manifest_sha256: target.manifest_sha256.as_hex().to_owned(),
        archive_rel_path: target.archive_rel_path.as_str().to_owned(),
        entrypoint_rel_path: target.entrypoint_rel_path.as_str().to_owned(),
        targets_sha256: published.targets_sha256.as_hex().to_owned(),
        snapshot_sha256: published.snapshot_sha256.as_hex().to_owned(),
        total_targets: published.targets.signed.targets.len(),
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
        .map_err(|e| format!("invalid --trust-root: {e}"))?;
    let (context, project_path) = parse_context_scope(&args.context)?;

    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|e| format!("failed to open HostGrantStore: {e}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|e| format!("unsafe grant store location: {e}"))?;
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
                .map_err(|e| format!("store rejected by Phase 1 policy: {e}"))?;
            let verified_index = trusted_root
                .load_verified_index()
                .map_err(|e| format!("failed to verify store index: {e}"))?;
            verified_index
                .index
                .resolve_target(&args.module, args.version.as_deref(), &host_target)
                .map_err(|e| format!("failed to resolve module `{}` in store: {e}", args.module))?
                .clone()
        }
        (None, None, Some(repo_url), Some(bootstrap_path)) => {
            let now = now_unix_secs();
            let bootstrap =
                TufBootstrapRoot::from_path(trust_root_id.clone(), bootstrap_path, now)
                    .map_err(|e| format!("failed to load TUF --bootstrap-root: {e}"))?;
            let tuf_cfg = TufRemoteStoreConfig::new(trust_root_id, repo_url.trim(), bootstrap)
                .map_err(|e| format!("invalid TUF remote configuration: {e}"))?
                .with_offline(args.offline);
            let store_mgr = StoreManager::new(args.data_dir.clone(), grant_store.clone());
            let tuf_state = store_mgr
                .open_tuf_state_store()
                .map_err(|e| format!("failed to open TufStateStore: {e}"))?;
            if let Some(ref proj) = project_path {
                tuf_state
                    .assert_outside_project(proj)
                    .map_err(|e| format!("unsafe TUF state store location: {e}"))?;
            }
            let client = TufRemoteClient::new(tuf_cfg, tuf_state)
                .map_err(|e| format!("failed to initialize TUF client: {e}"))?;
            let catalog = client
                .sync_verified_targets_at(now)
                .await
                .map_err(|e| format!("failed to verify TUF remote metadata: {e}"))?;
            catalog
                .targets
                .signed
                .resolve_target(&args.module, args.version.as_deref(), &host_target)
                .map_err(|e| {
                    format!(
                        "failed to resolve module `{}` in TUF targets: {e}",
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
        .map_err(|e| format!("failed to read current policy_epoch: {e}"))?;
    let identity = target.module_identity();
    let record = grant_store
        .grant(
            &identity,
            &context,
            target.requested_capabilities.clone(),
            policy_epoch,
            None,
        )
        .map_err(|e| format!("failed to persist local host grant: {e}"))?;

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
        .map_err(|e| format!("invalid --trust-root: {e}"))?;
    let (context, project_path) = parse_context_scope(&args.context)?;

    let store_cfg = StoreConfig::from_source(
        trust_root_id,
        args.pubkey.trim().to_owned(),
        args.store_root.trim(),
    );

    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|e| format!("failed to open HostGrantStore: {e}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|e| format!("unsafe grant store location: {e}"))?;
    }
    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|e| format!("failed to read current policy_epoch: {e}"))?;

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
        .map_err(|e| format!("module install failed: {e}"))?;

    let discovered_tools: Vec<String> = installed
        .discovered_tools
        .iter()
        .map(|t| t.tool_id.clone())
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
        .map_err(|e| format!("invalid --trust-root: {e}"))?;
    let (context, project_path) = parse_context_scope(&args.context)?;

    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|e| format!("failed to open HostGrantStore: {e}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|e| format!("unsafe grant store location: {e}"))?;
    }
    let policy_epoch = grant_store
        .current_policy_epoch()
        .map_err(|e| format!("failed to read current policy_epoch: {e}"))?;

    let store_mgr = StoreManager::new(args.data_dir, grant_store);
    let tuf_state = store_mgr
        .open_tuf_state_store()
        .map_err(|e| format!("failed to open TufStateStore: {e}"))?;
    if let Some(ref proj) = project_path {
        tuf_state
            .assert_outside_project(proj)
            .map_err(|e| format!("unsafe TUF state store location: {e}"))?;
    }

    let now = now_unix_secs();
    let bootstrap = TufBootstrapRoot::from_path(trust_root_id.clone(), &args.bootstrap_root, now)
        .map_err(|e| format!("failed to load TUF --bootstrap-root: {e}"))?;
    let tuf_cfg = TufRemoteStoreConfig::new(trust_root_id, args.repo_url.trim(), bootstrap)
        .map_err(|e| format!("invalid TUF remote configuration: {e}"))?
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
        .map_err(|e| format!("TUF module install failed: {e}"))?;

    let discovered_tools: Vec<String> = installed
        .discovered_tools
        .iter()
        .map(|t| t.tool_id.clone())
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
        .map_err(|e| format!("failed to open HostGrantStore: {e}"))?;
    let store_mgr = StoreManager::new(args.data_dir, grant_store);

    let report = store_mgr
        .verify_installed(&args.module_id, &context)
        .map_err(|e| format!("verification failed for `{}`: {e}", args.module_id))?;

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
            .map(|t| t.tool_id.as_str())
            .collect();
        println!("Verified installed module:");
        println!(
            "  module           : {}@{}",
            report.identity.module_id, report.identity.version
        );
        println!("  trust_root       : {}", report.identity.store_trust_root_id);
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
        .map_err(|e| format!("failed to open HostGrantStore: {e}"))?;
    let store_mgr = StoreManager::new(args.data_dir, grant_store);

    let summary = store_mgr
        .show_profile(&context)
        .map_err(|e| format!("failed to inspect profile: {e}"))?;

    if json_output {
        print_json(&summary)?;
    } else {
        println!("OMS Profile Summary:");
        println!("  context_key      : {}", summary.context_key);
        println!("  data_root        : {}", summary.data_root.display());
        println!("  lockfile         : {}", summary.lockfile_path.display());
        println!("  policy_epoch     : {}", summary.policy_epoch.as_u64());
        println!(
            "  capability_epoch : {}",
            summary.capability_epoch.as_u64()
        );
        println!("  active_modules   : {}", summary.active_modules.len());
        for m in &summary.active_modules {
            let tools: Vec<&str> = m
                .discovered_tools
                .iter()
                .map(|t| t.tool_id.as_str())
                .collect();
            println!(
                "    - {}@{} (trust_root={}, digest={}..., authorized={}, tools=[{}])",
                m.identity.module_id,
                m.identity.version,
                m.identity.store_trust_root_id,
                &m.identity.artifact_digest.as_hex()[..16],
                m.grant_check.is_authorized(),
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

fn cmd_session_import_v3(args: SessionImportV3Args, json_output: bool) -> CliResult<()> {
    if args.session_id == 0 {
        return Err("--session-id must be >= 1".to_owned());
    }
    fs::create_dir_all(&args.data_dir).map_err(|e| {
        format!(
            "failed to create --data-dir `{}`: {e}",
            args.data_dir.display()
        )
    })?;

    let jsonl_text = fs::read_to_string(&args.jsonl)
        .map_err(|e| format!("failed to read --jsonl `{}`: {e}", args.jsonl.display()))?;
    let store = SqliteSessionStore::open(args.data_dir.join("sessions.sqlite"))
        .map_err(|e| format!("failed to open sessions.sqlite: {e}"))?;

    let writer_id = EngineId::new(u64::from(std::process::id()).max(1));
    let report = store
        .import_jsonl_v3(
            &jsonl_text,
            SessionId::new(args.session_id),
            writer_id,
            LeaseEpoch::initial(),
        )
        .map_err(|e| format!("JSONL v3 import failed: {e}"))?;

    if json_output {
        print_json(&report)?;
    } else {
        println!("Imported legacy JSONL v3 session:");
        println!("  session_id         : {}", report.header.session_id.as_u64());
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

fn cmd_session_export_v4(args: SessionExportV4Args, json_output: bool) -> CliResult<()> {
    if args.session_id == 0 {
        return Err("--session-id must be >= 1".to_owned());
    }
    let store = SqliteSessionStore::open(args.data_dir.join("sessions.sqlite"))
        .map_err(|e| format!("failed to open sessions.sqlite: {e}"))?;
    let exported = store
        .export_jsonl_v4(SessionId::new(args.session_id))
        .map_err(|e| format!("JSONL v4 export failed: {e}"))?;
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
        let _ = std::io::stdout().flush();
    }
    Ok(())
}

fn cmd_session_import_v4(args: SessionImportV4Args, json_output: bool) -> CliResult<()> {
    fs::create_dir_all(&args.data_dir).map_err(|e| {
        format!(
            "failed to create --data-dir `{}`: {e}",
            args.data_dir.display()
        )
    })?;
    let jsonl_v4 = fs::read_to_string(&args.jsonl)
        .map_err(|e| format!("failed to read --jsonl `{}`: {e}", args.jsonl.display()))?;
    let store = SqliteSessionStore::open(args.data_dir.join("sessions.sqlite"))
        .map_err(|e| format!("failed to open sessions.sqlite: {e}"))?;

    let writer_id = EngineId::new(u64::from(std::process::id()).max(1));
    let header = store
        .import_jsonl_v4(&jsonl_v4, writer_id, LeaseEpoch::initial())
        .map_err(|e| format!("JSONL v4 import failed: {e}"))?;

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
    let server = DaemonServer::bind(&args.socket, DaemonServices::new())
        .map_err(|e| format!("failed to bind daemon socket `{}`: {e}", args.socket.display()))?;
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
    let _ = std::io::stdout().flush();

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("failed to install SIGTERM handler: {e}"))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| format!("failed to install SIGINT handler: {e}"))?;

    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }

    handle.shutdown().await;
    Ok(())
}

async fn cmd_daemon_ping(args: DaemonPingArgs, json_output: bool) -> CliResult<()> {
    let mut client = DaemonClient::connect(&args.socket)
        .await
        .map_err(|e| format!("failed to connect to daemon socket `{}`: {e}", args.socket.display()))?;
    let daemon_pid = client
        .ping()
        .await
        .map_err(|e| format!("daemon ping failed: {e}"))?;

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

async fn cmd_run(args: RunArgs, json_output: bool) -> CliResult<()> {
    fs::create_dir_all(&args.data_dir).map_err(|e| {
        format!(
            "failed to create --data-dir `{}`: {e}",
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
        .map_err(|e| format!("failed to open sessions.sqlite: {e}"))?;
    let memory = Arc::new(
        LocalMemorySystem::open(args.data_dir.join("memory.sqlite"))
            .map_err(|e| format!("failed to open memory.sqlite: {e}"))?,
    );
    let grant_store = HostGrantStore::open(args.data_dir.join("grants.sqlite"))
        .map_err(|e| format!("failed to open grants.sqlite: {e}"))?;

    grant_store
        .assert_outside_project(&args.workspace)
        .map_err(|e| format!("unsafe data-dir inside workspace: {e}"))?;
    if let Some(ref proj) = project_path {
        grant_store
            .assert_outside_project(proj)
            .map_err(|e| format!("unsafe data-dir inside project context: {e}"))?;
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
                    .map_err(|e| format!("failed to update memory note `{key}`: {e}"))?;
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
                    .map_err(|e| format!("failed checking session {candidate}: {e}"))?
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
        .map_err(|e| format!("failed to read policy_epoch: {e}"))?;
    let capability_epoch = grant_store
        .current_capability_epoch()
        .map_err(|e| format!("failed to read capability_epoch: {e}"))?;
    let epochs = LiveEpochFence::new(LiveEpochs::new(
        LeaseEpoch::initial(),
        policy_epoch,
        capability_epoch,
    ));

    // 5. Configure `ConfinedFsCapBroker` with a single `BrokeredRoot` ("workspace").
    let ws_handle = ResourceHandleId::new("workspace")
        .map_err(|e| format!("invalid workspace handle: {e}"))?;
    let fs_broker = Arc::new(ConfinedFsCapBroker::new(epochs.clone()));
    let workspace_root = BrokeredRoot::open_default(ws_handle.clone(), &args.workspace)
        .map_err(|e| {
            format!(
                "failed to open confined workspace root `{}`: {e}",
                args.workspace.display()
            )
        })?;
    fs_broker.register_root(workspace_root);

    // 6. Configure `ScopedHttpCredentialBroker` + `StreamingLiteralRedactor` + `OpenAiResponsesProvider`.
    let parsed_endpoint = Url::parse(args.endpoint.trim())
        .map_err(|e| format!("invalid --endpoint URL `{}`: {e}", args.endpoint))?;
    let endpoint_origin = canonical_origin(&parsed_endpoint)
        .map_err(|e| format!("invalid --endpoint origin: {e}"))?;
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
        .map_err(|e| format!("invalid secret handle: {e}"))?;

    let redactor = if api_key.len() <= DEFAULT_MAX_PATTERN_BYTES {
        Some(
            StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
                "provider_api_key",
                api_key.as_bytes().to_vec(),
                b"[REDACTED]".to_vec(),
            )])
            .map_err(|e| format!("failed to build streaming secret redactor: {e}"))?,
        )
    } else {
        None
    };

    let mut http_broker = ScopedHttpCredentialBroker::new(epochs.clone())
        .map_err(|e| format!("failed to construct HTTP credential broker: {e}"))?;
    if let Some(ref r) = redactor {
        http_broker = http_broker.with_redactor(r.clone());
    }
    http_broker
        .register_secret(
            BrokerSecretEntry::new(
                secret_handle.clone(),
                api_key,
                vec![endpoint_origin],
                allowed_paths,
            )
            .map_err(|e| format!("failed to register provider secret on HTTP broker: {e}"))?,
        )
        .map_err(|e| format!("failed to register secret entry: {e}"))?;
    let http_broker = Arc::new(http_broker);

    let provider_cfg = OpenAiResponsesConfig::new(
        args.endpoint.trim(),
        args.model.trim(),
        ProviderAccountAffinity::new("oms-cli-local")
            .map_err(|e| format!("invalid account affinity: {e}"))?,
        secret_handle,
    )
    .with_redirect_policy(RedirectPolicy::DenyAll);

    let provider = Arc::new(
        OpenAiResponsesProvider::new(provider_cfg, Arc::clone(&http_broker) as _)
            .map_err(|e| format!("failed to construct OpenAiResponsesProvider: {e}"))?
            .with_epoch_provider(Arc::new(LiveFenceEpochAdapter {
                fence: epochs.clone(),
            }))
            .with_contribution_resolver(Arc::new(SqliteReceiptContributionResolver {
                store: session_store.clone(),
                session_id,
            })),
    );

    // 7. Load any requested verified confined modules under real OS confinement (`ToolHost`).
    let auth_domain = AuthorizationDomain::new(format!(
        "cli:session:{}:branch:{}",
        session_id.as_u64(),
        branch_id.as_u64()
    ))
    .map_err(|e| format!("invalid authorization domain: {e}"))?;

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
                let _ = tool_host.shutdown_all().await;
                return Err(format!(
                    "failed to load verified confined module `{module_id}`: {err}"
                ));
            }
        }
    }

    // 8. Build or recover `SessionCoordinator`.
    let engine_id = EngineId::new(u64::from(std::process::id()).max(1));
    let mut coord_cfg = SessionCoordinatorConfig::new(engine_id, session_id, branch_id, &args.model);
    coord_cfg.context_scope = context_scope.clone();
    coord_cfg.authorization_domain = auth_domain;

    let mut builder = SessionCoordinator::builder(coord_cfg, session_store, provider)
        .with_epochs(epochs)
        .with_local_memory(memory)
        .with_authority_layers(readonly_workspace_authority_layers(&ws_handle))
        .with_tools(tool_registry)
        .with_host_caps(fs_broker);

    if let Some(r) = redactor {
        builder = builder.with_redactor(r);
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
        loop {
            match event_rx.recv().await {
                Ok(EngineEvent::AssistantTextDelta { delta, .. }) => {
                    if stream_human_stdout && !delta.is_empty() {
                        print!("{delta}");
                        let _ = std::io::stdout().flush();
                        saw_text_delta = true;
                    }
                }
                Ok(EngineEvent::ToolCallStatus {
                    logical_call_id,
                    tool_name,
                    state,
                    ..
                }) => {
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{}: {} -> {:?}]",
                            logical_call_id.as_u64(),
                            tool_name,
                            state
                        );
                    }
                }
                Ok(EngineEvent::ToolProgress(upd)) => {
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{} progress] {}",
                            upd.logical_call_id.as_u64(),
                            upd.message
                        );
                    }
                }
                Ok(EngineEvent::ToolCallFinished { result, .. }) => {
                    if stream_human_stdout {
                        eprintln!(
                            "[tool #{} ({}) finished]",
                            result.logical_call_id.as_u64(),
                            result.tool_name
                        );
                    }
                }
                Ok(EngineEvent::Warning { code, message }) => {
                    eprintln!("[warning:{code}] {message}");
                }
                Ok(EngineEvent::Error { code, message }) => {
                    eprintln!("[error:{code}] {message}");
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
        if stream_human_stdout && saw_text_delta {
            println!();
        }
    });

    // 10. Execute turn & ALWAYS shut down confined tool processes cleanly.
    let turn_res = coordinator.run_turn(&args.prompt).await;
    let shutdown_tools_res = coordinator.tools().shutdown_confined_tools().await;
    let shutdown_host_res = tool_host.shutdown_all().await;
    drop(coordinator);
    let _ = event_task.await;

    let summary = turn_res.map_err(|e| format!("turn execution failed: {e}"))?;
    if let Err(err) = shutdown_tools_res {
        return Err(format!("failed shutting down confined tools: {err}"));
    }
    if let Err(err) = shutdown_host_res {
        return Err(format!("failed shutting down tool host: {err}"));
    }

    let out = RunSummaryOutput {
        session_id: session_id.as_u64(),
        branch_id: branch_id.as_u64(),
        run_id: summary.run_id.as_u64(),
        turn_id: summary.turn_id.as_u64(),
        resumed: args.resume,
        context_key: execution_context_key(&context_scope),
        steps_executed: summary.steps_executed,
        final_text: summary.final_text,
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
        let summary_json = serde_json::to_string(&out)
            .map_err(|e| format!("failed to serialize summary JSON: {e}"))?;
        eprintln!("{summary_json}");
    }

    Ok(())
}
