//! Errors of two-phase session moves.

use oms_contracts::SessionId;
use oms_move_kernel::MoveKernelError;
use oms_sdk::SdkError;
use thiserror::Error;

use crate::schema::MoveState;

/// Typed error surface for Distributed Two-Phase Session Moves (`2PC`).
#[derive(Debug, Error)]
pub enum SessionMoveError {
    /// Mutation blocked because session is in a non-Active move state (`PreparingMove`,
    /// `PreparedInbound`, `MovedOut`, `AbortedInbound`, or `Frozen`).
    #[error(
        "session {session_id} move_state `{move_state:?}` blocks mutations (split-brain protection)"
    )]
    SessionMoveBlocksMutation {
        session_id: SessionId,
        move_state: MoveState,
    },

    /// Writer presented an invalidated lease, wrong writer ID, or stale `lease_epoch`.
    #[error("stale or invalid lease fence on session {session_id}: {reason}")]
    StaleLeaseFence {
        session_id: SessionId,
        reason: String,
    },

    /// Staged or observed session revision did not match expected revision.
    #[error("session {session_id} revision mismatch: expected {expected}, observed {observed}")]
    RevisionMismatch {
        session_id: SessionId,
        expected: u64,
        observed: u64,
    },

    /// The move kernel arrived at another lease epoch than the stored rows imply.
    #[error(
        "session {session_id} lease epoch mismatch: the database implies epoch {expected}, but the move protocol returned {found}; this step of the move was rolled back"
    )]
    LeaseEpochMismatch {
        session_id: SessionId,
        expected: u64,
        found: u64,
    },

    /// Snapshot or blob SHA-256 digest mismatch detected prior to destination activation.
    #[error(
        "2PC snapshot/blob SHA-256 digest mismatch ({context}): expected {expected}, computed {actual}"
    )]
    DigestMismatch {
        context: String,
        expected: String,
        actual: String,
    },

    /// The move was prepared by an older build, whose snapshot digest does not cover everything
    /// this build moves. Recovering the move restores the session.
    #[error(
        "session {0} has a move that was prepared by an older version of OMS; recover that move, then start it again"
    )]
    OutdatedSnapshot(SessionId),

    /// Coordinator has already durably decided `Commit`; abort or conflicting transition refused.
    #[error("2PC move transaction {tx_id} has already durably decided Commit; abort is forbidden")]
    CommitAlreadyDecided { tx_id: u64 },

    /// Coordinator has already durably decided `Abort`; commit or prepare refused.
    #[error("2PC move transaction {tx_id} has already durably decided Abort")]
    AbortAlreadyDecided { tx_id: u64 },

    /// Target session was not found on the storage node.
    #[error("session {0} not found")]
    SessionNotFound(SessionId),

    /// Unknown 2PC move transaction ID across coordinator and participant nodes.
    #[error("2PC move transaction {0} not found")]
    TransactionNotFound(u64),

    /// Destination already holds an active or conflicting session with the same `SessionId`.
    #[error("session {0} already exists on destination node")]
    SessionAlreadyExistsOnDest(SessionId),

    /// Malformed bundle, invalid identifier, or unauthorized blob scope.
    #[error("invalid 2PC session move bundle: {0}")]
    InvalidBundle(String),

    /// Direct protocol error returned by the Verus-verified `oms-move-kernel` state machine.
    #[error("move kernel protocol error: {0:?}")]
    Kernel(MoveKernelError),

    /// Underlying `SqliteSessionStore` / `oms-sdk` storage error.
    #[error("storage error: {0}")]
    Storage(#[from] SdkError),
}

impl SessionMoveError {
    pub(super) fn from_kernel_err(
        err: MoveKernelError,
        tx_id: Option<u64>,
        session_id: Option<SessionId>,
        move_state: Option<MoveState>,
    ) -> Self {
        match err {
            MoveKernelError::CommitAlreadyDecided => Self::CommitAlreadyDecided {
                tx_id: tx_id.unwrap_or(0),
            },
            MoveKernelError::AbortAlreadyDecided => Self::AbortAlreadyDecided {
                tx_id: tx_id.unwrap_or(0),
            },
            MoveKernelError::SplitBrainBlocked => match (session_id, move_state) {
                (Some(sid), Some(ms)) => Self::SessionMoveBlocksMutation {
                    session_id: sid,
                    move_state: ms,
                },
                _ => Self::Kernel(err),
            },
            MoveKernelError::StaleSourceFence | MoveKernelError::StaleDestFence => match session_id
            {
                Some(sid) => Self::StaleLeaseFence {
                    session_id: sid,
                    reason: format!("{err:?}"),
                },
                None => Self::Kernel(err),
            },
            _ => Self::Kernel(err),
        }
    }
}
