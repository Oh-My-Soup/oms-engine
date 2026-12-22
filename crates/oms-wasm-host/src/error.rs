//! Deterministic error taxonomy for the `ConfinedComponent` Wasmtime host
//! (RFC-0001 §4.3, §7 Phase 2).

#![forbid(unsafe_code)]

use std::time::Duration;

use oms_sdk::SdkError;
use thiserror::Error;

/// Unified error type returned by [`crate::WasmComponentHost`] and [`crate::WasmComponentTool`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WasmHostError {
    /// Host configuration failed validation (e.g., zero limits or invalid durations).
    #[error("invalid wasm component configuration: {0}")]
    InvalidConfig(String),

    /// Component bytes failed WebAssembly Component Model compilation or validation.
    #[error("failed to compile wasm component: {0}")]
    ComponentCompileFailed(String),

    /// Component instantiation failed (e.g., missing imports, memory cap exceeded at init).
    #[error("failed to instantiate wasm component: {0}")]
    InstantiationFailed(String),

    /// Guest component exhausted its deterministic Wasmtime fuel budget.
    #[error("wasm component exhausted fuel limit ({max_fuel} fuel)")]
    FuelExhausted { max_fuel: u64 },

    /// Guest component attempted to exceed its configured linear memory byte cap.
    #[error(
        "wasm component exceeded memory limit (requested {requested_bytes} bytes, limit {limit_bytes} bytes)"
    )]
    MemoryLimitExceeded {
        requested_bytes: usize,
        limit_bytes: usize,
    },

    /// Guest component attempted to exceed its configured table element cap.
    #[error("wasm component exceeded table element limit ({limit_elements} elements)")]
    TableLimitExceeded { limit_elements: usize },

    /// Guest component exceeded its epoch / wall-clock execution deadline.
    #[error("wasm component execution timed out after {timeout:?}")]
    ExecutionTimedOut { timeout: Duration },

    /// Guest component exceeded the per-invocation host capability call quota.
    #[error("wasm component exceeded host-call quota (limit {max_host_calls} calls)")]
    HostCallQuotaExceeded { max_host_calls: u32 },

    /// Guest component returned an output exceeding `max_output_bytes`.
    #[error(
        "wasm component output exceeded byte cap ({actual_bytes} bytes > limit {limit_bytes} bytes)"
    )]
    OutputLimitExceeded {
        actual_bytes: usize,
        limit_bytes: usize,
    },

    /// Guest component exported more tools than permitted by `oms-contracts` WIT bounds.
    #[error("wasm component exported {actual_tools} tools (limit {limit_tools})")]
    TooManyTools {
        actual_tools: usize,
        limit_tools: usize,
    },

    /// Guest component returned an invalid tool descriptor (e.g., malformed JSON schema).
    #[error("invalid wasm tool descriptor for '{tool_name}': {reason}")]
    InvalidToolDescriptor { tool_name: String, reason: String },

    /// Invocation lacked a host-minted [`oms_contracts::AuthorizationBinding`].
    #[error("missing host authorization binding")]
    MissingAuthorizationBinding,

    /// Invocation was cancelled via [`oms_sdk::CancelSignal`].
    #[error("wasm component execution cancelled")]
    Cancelled,

    /// Guest component returned an explicit WIT `result::err(string)` error.
    ///
    /// If the host capability broker denied a call during this invocation,
    /// `last_broker_error` preserves the structured [`SdkError`] (such as
    /// [`SdkError::CapabilityDenied`] or [`SdkError::StaleEpoch`]).
    #[error("wasm guest returned error: {message}")]
    GuestError {
        message: String,
        last_broker_error: Option<SdkError>,
    },

    /// Guest component trapped for a reason other than fuel, memory, table, quota, or epoch timeout.
    #[error("wasm component trapped: {0}")]
    Trap(String),

    /// Host I/O error (e.g., reading a `.wasm` component file from disk).
    #[error("wasm host I/O error: {0}")]
    Io(String),
}

impl WasmHostError {
    /// Returns `true` if this error stems from a host capability broker denial.
    pub fn is_capability_denied(&self) -> bool {
        matches!(
            self,
            Self::MissingAuthorizationBinding
                | Self::GuestError {
                    last_broker_error: Some(SdkError::CapabilityDenied(_)),
                    ..
                }
        )
    }

    /// Returns `true` if this error stems from a stale fencing epoch at the broker boundary.
    pub fn is_stale_epoch(&self) -> bool {
        matches!(
            self,
            Self::GuestError {
                last_broker_error: Some(SdkError::StaleEpoch(_)),
                ..
            }
        )
    }

    /// Convert into [`SdkError`] for [`oms_sdk::Tool::execute`] integration.
    pub fn into_sdk_error(self) -> SdkError {
        match self {
            Self::MissingAuthorizationBinding => {
                SdkError::CapabilityDenied("missing host authorization binding".to_owned())
            }
            Self::Cancelled => SdkError::Cancelled(self.to_string()),
            Self::ExecutionTimedOut { .. } => SdkError::TimedOut(self.to_string()),
            Self::GuestError {
                message,
                last_broker_error,
            } => match last_broker_error {
                Some(SdkError::StaleEpoch(reason)) => {
                    SdkError::StaleEpoch(format!("{reason} (guest: {message})"))
                }
                Some(SdkError::CapabilityDenied(reason)) => {
                    SdkError::CapabilityDenied(format!("{reason} (guest: {message})"))
                }
                Some(SdkError::NotFound(reason)) => {
                    SdkError::NotFound(format!("{reason} (guest: {message})"))
                }
                Some(SdkError::InvalidArgument(reason)) => {
                    SdkError::InvalidArgument(format!("{reason} (guest: {message})"))
                }
                Some(SdkError::Cancelled(reason)) => {
                    SdkError::Cancelled(format!("{reason} (guest: {message})"))
                }
                Some(SdkError::TimedOut(reason)) => {
                    SdkError::TimedOut(format!("{reason} (guest: {message})"))
                }
                Some(SdkError::Contract(contract_err)) => SdkError::Contract(contract_err),
                _ => SdkError::Internal(format!("wasm guest returned error: {message}")),
            },
            Self::InvalidConfig(msg) => SdkError::InvalidArgument(msg),
            Self::InvalidToolDescriptor { .. } => SdkError::InvalidArgument(self.to_string()),
            other => SdkError::Internal(other.to_string()),
        }
    }
}

impl From<WasmHostError> for SdkError {
    fn from(value: WasmHostError) -> Self {
        value.into_sdk_error()
    }
}
