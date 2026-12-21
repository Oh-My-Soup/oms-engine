//! Error types and wire error codes for `oms-daemon`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable wire error codes returned in [`crate::protocol::DaemonResponse::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonErrorCode {
    FrameTooLarge,
    MalformedFrame,
    LeaseConflict,
    LeaseNotFound,
    StaleLeaseEpoch,
    SessionFrozen,
    UpgradeBlocked,
    InvalidLaneKey,
    SlotNotFound,
    CredentialNotFound,
    RefreshFailed,
    InvalidArgument,
    Internal,
}

/// Unified error type for `oms-daemon` services, IPC framing, server, and client.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DaemonError {
    #[error("IPC frame size {len} bytes exceeds MAX_IPC_FRAME ({max} bytes)")]
    FrameTooLarge { len: usize, max: usize },

    #[error("malformed IPC frame: {0}")]
    MalformedFrame(String),

    #[error("session lease conflict: {0}")]
    LeaseConflict(String),

    #[error("session lease not found: {0}")]
    LeaseNotFound(String),

    #[error("stale lease epoch or holder mismatch: {0}")]
    StaleLeaseEpoch(String),

    #[error("session is frozen for 2PC move: {0}")]
    SessionFrozen(String),

    #[error("daemon self-upgrade blocked by frozen session: {0}")]
    UpgradeBlocked(String),

    #[error("invalid provider slot lane key `{0}` (expected `shared:<provider>:<cred_sha256>`)")]
    InvalidLaneKey(String),

    #[error("provider slot lease not found: {0}")]
    SlotNotFound(u64),

    #[error("credential not found: {0}")]
    CredentialNotFound(String),

    #[error("server-side credential refresh failed: {0}")]
    RefreshFailed(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("remote daemon error ({code:?}): {message}")]
    Remote {
        code: DaemonErrorCode,
        message: String,
    },

    #[error("client disconnected")]
    Disconnected,

    #[error("I/O error: {0}")]
    Io(String),

    #[error("internal daemon error: {0}")]
    Internal(String),
}

impl DaemonError {
    /// Classify a local [`DaemonError`] into a wire [`DaemonErrorCode`].
    pub fn code(&self) -> DaemonErrorCode {
        match self {
            Self::FrameTooLarge { .. } => DaemonErrorCode::FrameTooLarge,
            Self::MalformedFrame(_) => DaemonErrorCode::MalformedFrame,
            Self::LeaseConflict(_) => DaemonErrorCode::LeaseConflict,
            Self::LeaseNotFound(_) => DaemonErrorCode::LeaseNotFound,
            Self::StaleLeaseEpoch(_) => DaemonErrorCode::StaleLeaseEpoch,
            Self::SessionFrozen(_) => DaemonErrorCode::SessionFrozen,
            Self::UpgradeBlocked(_) => DaemonErrorCode::UpgradeBlocked,
            Self::InvalidLaneKey(_) => DaemonErrorCode::InvalidLaneKey,
            Self::SlotNotFound(_) => DaemonErrorCode::SlotNotFound,
            Self::CredentialNotFound(_) => DaemonErrorCode::CredentialNotFound,
            Self::RefreshFailed(_) => DaemonErrorCode::RefreshFailed,
            Self::InvalidArgument(_) => DaemonErrorCode::InvalidArgument,
            Self::Remote { code, .. } => *code,
            Self::Disconnected | Self::Io(_) | Self::Internal(_) => DaemonErrorCode::Internal,
        }
    }

    /// Reconstruct a typed [`DaemonError`] from a wire `(code, message)` pair.
    pub fn from_remote(code: DaemonErrorCode, message: String) -> Self {
        match code {
            DaemonErrorCode::FrameTooLarge => Self::MalformedFrame(message),
            DaemonErrorCode::MalformedFrame => Self::MalformedFrame(message),
            DaemonErrorCode::LeaseConflict => Self::LeaseConflict(message),
            DaemonErrorCode::LeaseNotFound => Self::LeaseNotFound(message),
            DaemonErrorCode::StaleLeaseEpoch => Self::StaleLeaseEpoch(message),
            DaemonErrorCode::SessionFrozen => Self::SessionFrozen(message),
            DaemonErrorCode::UpgradeBlocked => Self::UpgradeBlocked(message),
            DaemonErrorCode::InvalidLaneKey => Self::InvalidLaneKey(message),
            DaemonErrorCode::SlotNotFound => Self::Remote { code, message },
            DaemonErrorCode::CredentialNotFound => Self::CredentialNotFound(message),
            DaemonErrorCode::RefreshFailed => Self::RefreshFailed(message),
            DaemonErrorCode::InvalidArgument => Self::InvalidArgument(message),
            DaemonErrorCode::Internal => Self::Remote { code, message },
        }
    }
}
