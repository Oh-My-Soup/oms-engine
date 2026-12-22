//! Error definitions for `oms-store` (RFC-0001 §5, R20–R22, B5, Scenarios 13 & 14).

use oms_confinement::ConfinementError;
use oms_contracts::{ContractError, ModuleTransport, TrustClass};
use oms_platform_fs_safe::FsSafeError;
use oms_sdk::SdkError;
use oms_store_kernel::{ScopeDenyReason, StoreKernelError};
use thiserror::Error;

/// Unified fail-closed error type for signed store verification, context-bound
/// host grants, resolution-only lockfiles, and transactional confined installation.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Phase 1 Policy (R20): Remote mutable stores (`http://`, `https://`, remote git,
    /// `StoreKind::RemoteTuf`) are disabled until full TUF update verification is active.
    #[error("remote mutable store disabled until full TUF verification is active: '{uri}'")]
    RemoteMutableStoreDisabledUntilTuf { uri: String },

    /// Phase 1 Policy (R21, B5, Scenario 14): Untrusted lockfiles (`oms.lock`) are
    /// resolution-only and MUST NEVER carry capability grants or trust roots.
    #[error(
        "untrusted lockfile cannot grant authority or configure trust roots (forbidden field '{field}')"
    )]
    UntrustedLockfileCannotGrantAuthority { field: String },

    /// Invalid trust root configuration (bad public key, missing/invalid local root, etc.).
    #[error("invalid store trust root: {0}")]
    InvalidTrustRoot(String),

    /// Ed25519 signature verification failed on `store-index.json` or key material is invalid
    /// (Scenario 13).
    #[error("invalid cryptographic signature: {reason}")]
    InvalidSignature { reason: String },

    /// Cryptographic SHA-256 digest mismatch on archive, manifest, or extracted file
    /// (Scenario 13).
    #[error("digest mismatch for {subject}: expected {expected}, actual {actual}")]
    DigestMismatch {
        subject: String,
        expected: String,
        actual: String,
    },

    /// Malformed or inconsistent `store-index.json` (including case-insensitive ID collisions).
    #[error("invalid store index: {0}")]
    InvalidStoreIndex(String),

    /// Requested module/version/target triple was not found in the signed store index.
    #[error(
        "target not found in signed store index: module_id='{module_id}', version={version:?}, target_triple='{target_triple}'"
    )]
    TargetNotFound {
        module_id: String,
        version: Option<String>,
        target_triple: String,
    },

    /// Context-bound non-inheritance denial (R21, B5, Scenario 14): grants exist for this
    /// module artifact ONLY in other execution contexts (e.g. `UserGlobal` or another project).
    #[error(
        "cross-context grant denied for module '{module_id}': requested context {requested_context} has no grant (existing grants in {granted_contexts:?} do not transfer)"
    )]
    CrossContextGrantDenied {
        module_id: String,
        requested_context: String,
        granted_contexts: Vec<String>,
    },

    /// Activation or execution denied because no valid local host grant covers this
    /// cryptographic module identity, context, policy epoch, and capability set.
    #[error("host grant denied for module '{module_id}': {reason}")]
    GrantDenied { module_id: String, reason: String },

    /// A tool of the module asks for a capability that the local grant, or the signed manifest of
    /// a module without a grant, does not cover.
    #[error("tool '{tool_id}' asks for a capability that the module was not granted: {capability}")]
    ToolExceedsGrant { tool_id: String, capability: String },

    /// No default data directory, because the environment names no home directory.
    #[error(
        "no default data directory: set {} to an absolute path, or choose the data directory explicitly",
        if cfg!(windows) { "LOCALAPPDATA" } else { "HOME or XDG_DATA_HOME" }
    )]
    DataHomeUnknown,

    /// Host Grant Store database path was rejected because it lies inside a project repository
    /// or uses an unsafe symlink.
    #[error("host grant store must live strictly outside project repositories: {0}")]
    GrantStorePathUnsafe(String),

    /// Extracted `oms-module.toml` disagreed with the signed target entry metadata.
    #[error("extracted manifest mismatch on '{field}': expected '{expected}', actual '{actual}'")]
    ManifestMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },

    /// The binary of a native module does not fit the target that it is published for.
    #[error("the module cannot be published for target '{target_triple}': {reason}")]
    InvalidExecutable {
        target_triple: String,
        reason: String,
    },

    /// Trust class is not permitted for untrusted store installation in Phase 1 (RFC-0001 §4.3).
    #[error("unsupported trust class {trust_class:?} for store installation: {reason}")]
    UnsupportedTrustClass {
        trust_class: TrustClass,
        reason: String,
    },

    /// Transport is not supported by the Phase 1 confined installer (RFC-0001 §4.3).
    #[error("unsupported transport {transport:?} for store installation: {reason}")]
    UnsupportedTransport {
        transport: ModuleTransport,
        reason: String,
    },

    /// Confined zero-capability handshake smoke-test failed (R18, R22).
    #[error("confined handshake smoke-test failed: {0}")]
    ConfinementHandshakeFailed(String),

    /// Module is not installed/activated in the requested execution context.
    #[error("module '{module_id}' is not installed in context {context}")]
    ModuleNotInstalled { module_id: String, context: String },

    /// Post-install tampering or structural corruption detected during verification (Scenario 13).
    #[error("post-install tampering detected for module '{module_id}': {reason}")]
    TamperDetected { module_id: String, reason: String },

    /// Invalid or structurally corrupt `oms.lock` file.
    #[error("invalid lockfile: {0}")]
    InvalidLockfile(String),

    /// Verus-verified `oms-store-kernel` invariant or state-machine rejection
    /// (TUF root rotation, rollback, freeze/expiry, mix-and-match, threshold quorum,
    /// target digest, or lexical archive budget).
    #[error("verified store kernel rejection: {0:?}")]
    StoreKernel(StoreKernelError),

    /// Malformed or missing TUF metadata document or offline cache entry.
    #[error("invalid TUF metadata: {0}")]
    TufMetadataInvalid(String),

    /// TUF remote HTTP(S) transport, status, URL, or size-limit error.
    #[error("TUF remote transport error for '{url}': {reason}")]
    TufTransport { url: String, reason: String },

    /// Multi-store priority or project shadowing policy denied module resolution
    /// (`oms_store_kernel::resolve_project_shadowing`).
    #[error("multi-store shadowing denied for module '{module_id}' ({reason:?}): {detail}")]
    ShadowingDenied {
        module_id: String,
        reason: ScopeDenyReason,
        detail: String,
    },

    /// Phase 3 Policy (R20, R21): Mutable OCI tag references (`:latest`, `:0.1.0` without
    /// `@sha256:<64-hex>`) fail closed unless resolved to an immutable digest via TUF.
    #[error("mutable or unpinned OCI reference rejected fail-closed ('{reference}'): {reason}")]
    OciMutableTagRejected { reference: String, reason: String },

    /// Malformed `oci://<host[:port]>/<namespace>/<repo>@sha256:<64-hex>` artifact reference.
    #[error("invalid OCI artifact reference '{reference}': {reason}")]
    OciInvalidReference { reference: String, reason: String },

    /// Malformed or unverified OCI Distribution v1.1 manifest, media type, or attestation.
    #[error("invalid OCI manifest or attestation: {0}")]
    OciManifestInvalid(String),

    /// OCI Registry v2 HTTP(S) transport, status, redirect, or bounded-size error.
    #[error("OCI registry transport error for '{url}': {reason}")]
    OciTransport { url: String, reason: String },

    /// Legacy marketplace plugin violated quarantine containment, placeholder safety,
    /// symlink restriction, or zero-ambient-authority rules (RFC-0001 §4.3, §5.2, R18, R21).
    #[error("legacy marketplace plugin quarantine violation ('{plugin}'): {reason}")]
    MarketplaceQuarantineViolation { plugin: String, reason: String },

    /// Malformed legacy `oh-my-soup` or Claude Code marketplace manifest / registry JSON.
    #[error("invalid legacy marketplace manifest: {0}")]
    MarketplaceManifestInvalid(String),

    /// Underlying confined filesystem or archive extraction error.
    #[error("confined filesystem error: {0}")]
    FsSafe(#[from] FsSafeError),

    /// Underlying OS confinement error.
    #[error("OS confinement error: {0}")]
    Confinement(#[from] ConfinementError),

    /// Domain contract validation error.
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    /// RPC / SDK error during confined handshake smoke-test.
    #[error("SDK/RPC error: {0}")]
    Sdk(#[from] SdkError),

    /// SQLite Host Grant Store error.
    #[error("grant store database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// OS I/O error with operation context.
    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

impl StoreError {
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

impl From<StoreKernelError> for StoreError {
    fn from(err: StoreKernelError) -> Self {
        Self::StoreKernel(err)
    }
}
