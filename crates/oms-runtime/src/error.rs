//! Typed error definitions for `oms-runtime` (RFC-0001 v5).

use oms_confinement::ConfinementError;
use oms_contracts::{ContractError, SessionId};
use oms_kernel::KernelError;
use oms_sdk::SdkError;
use oms_security_runtime::RedactorError;
use oms_store::StoreError;
use oms_wasm_host::WasmHostError;
use thiserror::Error;

/// Deterministic crash-injection points for testing durable recovery (RFC-0001 Scenario 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CrashFaultPoint {
    /// Abort immediately after committing `MayHaveDispatched` (`DispatchCommitted`)
    /// to SQLite for a provider request, before calling `Provider::stream_turn`.
    AfterProviderDispatchCommitBeforeIo,
    /// Abort immediately after committing `MayHaveDispatched` (`DispatchCommitted`)
    /// to SQLite for an authorized tool call, before starting external tool I/O.
    AfterDispatchCommitBeforeIo,
    /// Abort immediately after transitioning a tool call to `Dispatched` in SQLite,
    /// before observing or recording any terminal outcome.
    AfterToolDispatchedBeforeOutcome,
    /// Abort immediately after a provider response and the acknowledgement of its contributions
    /// are stored in the journal, before any tool runs and before the exchange is adopted.
    AfterProviderResponseBeforeAdoption,
    /// Abort immediately before the commit that adopts an exchange into the transcript.
    BeforeExchangeCommit,
    /// Abort immediately after the commit that adopts an exchange into the transcript, before
    /// the coordinator updates its own state.
    AfterExchangeCommit,
}

/// Unified fail-closed error surface for `oms-runtime`.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// Verified `oms-kernel` reducer rejected a state transition or admission check.
    #[error("verified kernel error: {0:?}")]
    Kernel(KernelError),

    /// Malformed or duplicate native provider call correlation IDs (`B4`, Scenario 2).
    #[error("malformed native provider correlation: {0}")]
    MalformedNativeCorrelation(String),

    /// Prior approval failed `oms_kernel::ApprovalBinding::revalidate` (TOCTOU protection, Scenario 5).
    #[error("approval invalidated: {0}")]
    ApprovalInvalidated(String),

    /// Attempted to mint an approval from an untrusted channel (R16).
    #[error("untrusted approval channel rejected: {0}")]
    UntrustedApprovalChannel(String),

    /// Requested capability exceeded effective authority (`requested ⊈ G_effective`).
    #[error("capability denied: {0}")]
    CapabilityDenied(String),

    /// Parent lacked `Delegate` permission when attempting subagent delegation (Scenario 6).
    #[error("delegation denied: parent authority lacks delegate permission")]
    DelegationDenied,

    /// Delegated child requested capabilities broader than parent (`G_child ⊈ G_parent`, Scenario 6).
    #[error("authority amplification denied: delegated capabilities exceed parent authority")]
    AuthorityAmplification,

    /// Fencing epoch (`lease_epoch`, `policy_epoch`, or `capability_epoch`) was stale (Scenario 10).
    #[error("stale fencing epoch: {0}")]
    StaleEpoch(String),

    /// Storage optimistic concurrency CAS conflict (`observed_rev != expected_rev`).
    #[error("storage fence conflict: {0}")]
    FenceConflict(String),

    /// Session was not found in storage during recovery/resume.
    #[error("session not found: {0}")]
    SessionNotFound(SessionId),

    /// Tool requested by provider or caller is not registered in the active session registry.
    #[error("tool not found: {0}")]
    ToolNotFound(String),

    /// Tool arguments failed JSON Schema validation during `Proposed -> Prepared`.
    #[error("schema validation failed for tool `{tool_id}`: {reason}")]
    SchemaValidation { tool_id: String, reason: String },

    /// Agentic multi-turn loop exceeded its configured turn limit.
    #[error("maximum turn steps ({max_steps}) exceeded without terminal assistant response")]
    MaxTurnsExceeded { max_steps: usize },

    /// Turn execution was cooperatively cancelled via [`oms_sdk::CancelSignal`].
    #[error("turn cancelled")]
    Cancelled,

    /// Deterministic crash fault hook triggered for crash-recovery testing (Scenario 4).
    #[error("crash fault injected at {0:?}")]
    CrashInjected(CrashFaultPoint),

    /// Underlying `oms-sdk` / provider / memory / storage error.
    #[error("sdk error: {0}")]
    Sdk(SdkError),

    /// Underlying signed module store / Host Grant Store error (Scenarios 13 & 14).
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// Underlying OS confinement error.
    #[error("confinement error: {0}")]
    Confinement(#[from] ConfinementError),

    /// Underlying Wasmtime Component Model (`ConfinedComponent`) host error.
    #[error("wasm host error: {0}")]
    WasmHost(#[from] WasmHostError),

    /// Underlying contract validation error.
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    /// Underlying streaming secret redactor configuration error.
    #[error("redactor error: {0}")]
    Redactor(#[from] RedactorError),

    /// JSON serialization/deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Repeating the last turn was refused, because a tool with side effects could run twice.
    ///
    /// `prompt` is the redacted text of that turn, so that a caller can offer to send it again as
    /// a new turn.
    #[error("cannot retry the last turn: {reason}")]
    RetryRefused { reason: String, prompt: String },

    /// Invalid runtime configuration or argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Internal runtime error.
    #[error("internal runtime error: {0}")]
    Internal(String),
}

impl From<KernelError> for RuntimeError {
    fn from(err: KernelError) -> Self {
        match err {
            KernelError::MalformedNativeCorrelation => {
                Self::MalformedNativeCorrelation("missing or duplicate native call IDs".to_owned())
            }
            KernelError::ApprovalInvalidated => Self::ApprovalInvalidated(
                "bound approval failed dispatch or post-middleware revalidation".to_owned(),
            ),
            KernelError::UntrustedApprovalChannel => Self::UntrustedApprovalChannel(
                "approval must originate from TrustedApprovalUi".to_owned(),
            ),
            KernelError::CapabilityDenied => {
                Self::CapabilityDenied("requested capabilities exceed G_effective".to_owned())
            }
            KernelError::DelegationDenied => Self::DelegationDenied,
            KernelError::AuthorityAmplification => Self::AuthorityAmplification,
            KernelError::StaleLeaseFence => {
                Self::StaleEpoch("kernel lease fence rejected stale writer".to_owned())
            }
            other => Self::Kernel(other),
        }
    }
}

impl From<SdkError> for RuntimeError {
    fn from(err: SdkError) -> Self {
        match err {
            SdkError::StaleEpoch(msg) => Self::StaleEpoch(msg),
            SdkError::FenceConflict(msg) => Self::FenceConflict(msg),
            SdkError::CapabilityDenied(msg) => Self::CapabilityDenied(msg),
            other => Self::Sdk(other),
        }
    }
}
