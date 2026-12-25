//! Kernel state built from persisted rows, and the kernel checks on it.

use oms_contracts::{EngineId, SessionId, StorageFence};
use oms_move_kernel::{
    CoordinatorDecision, DestNodeState, LeaseEpoch as KernelLeaseEpoch, Move2pcMachine,
    MoveKernelError, MoveTxId, NodeId, NodeMoveMode, PayloadDigest256, SessionRev, SourceNodeState,
    WriterId,
};
use rusqlite::{OptionalExtension, params};

use super::{
    coordinator::CoordinatorTxRecord, error::SessionMoveError, node_state::ObservedNodeSession,
};
use crate::{
    schema::{MoveState, i64_to_u64, sqlite_err, u64_to_i64},
    store::SqliteSessionStore,
};

impl SqliteSessionStore {
    /// Validate a fenced mutation attempt against this node's live `(move_state, revision,
    /// lease_holder, lease_epoch, lease_valid)` using the Verus-verified
    /// [`oms_move_kernel::validate_fenced_write_on_node`] predicate.
    pub fn validate_fenced_mutation(&self, fence: &StorageFence) -> Result<u64, SessionMoveError> {
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<(i64, i64, i64, i64, String)> = conn
            .query_row(
                "SELECT revision, lease_holder, lease_epoch, lease_valid, move_state
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite_err)?;

        let Some((rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str)) = row else {
            return Err(SessionMoveError::SessionNotFound(fence.session_id));
        };

        let observed_rev = i64_to_u64(rev_i64, "revision")?;
        let observed_holder = i64_to_u64(holder_i64, "lease_holder")?;
        let observed_epoch = i64_to_u64(epoch_i64, "lease_epoch")?;
        let move_state = MoveState::from_db_str(&move_state_str)?;

        match oms_move_kernel::validate_fenced_write_on_node(
            move_state.to_kernel_node_mode(),
            SessionRev::new(observed_rev),
            WriterId::new(observed_holder),
            KernelLeaseEpoch::new(observed_epoch),
            lease_valid == 1,
            SessionRev::new(fence.expected_rev),
            WriterId::new(fence.writer_id.as_u64()),
            KernelLeaseEpoch::new(fence.expected_lease_epoch.as_u64()),
        ) {
            Ok(next_rev) => Ok(next_rev.as_u64()),
            Err(MoveKernelError::SplitBrainBlocked) => {
                Err(SessionMoveError::SessionMoveBlocksMutation {
                    session_id: fence.session_id,
                    move_state,
                })
            }
            Err(MoveKernelError::StaleSourceFence | MoveKernelError::StaleDestFence) => {
                let reason = if lease_valid != 1 {
                    "lease is invalidated".to_owned()
                } else if observed_epoch != fence.expected_lease_epoch.as_u64() {
                    format!(
                        "stale lease_epoch (expected {}, active {})",
                        fence.expected_lease_epoch.as_u64(),
                        observed_epoch
                    )
                } else {
                    format!(
                        "lease_holder mismatch (writer {}, active holder {})",
                        fence.writer_id.as_u64(),
                        observed_holder
                    )
                };
                Err(SessionMoveError::StaleLeaseFence {
                    session_id: fence.session_id,
                    reason,
                })
            }
            Err(MoveKernelError::RevisionMismatch) => Err(SessionMoveError::RevisionMismatch {
                session_id: fence.session_id,
                expected: fence.expected_rev,
                observed: observed_rev,
            }),
            Err(other) => Err(SessionMoveError::Kernel(other)),
        }
    }
}

pub(super) fn ensure_machine_inv(machine: &Move2pcMachine) -> Result<(), SessionMoveError> {
    if !machine.check_inv() {
        return Err(SessionMoveError::InvalidBundle(
            "2PC kernel invariant violated on persisted state".to_owned(),
        ));
    }
    Ok(())
}

/// Check that the kernel arrived at the lease epoch that the stored rows imply.
pub(super) const fn ensure_lease_epoch(
    session_id: SessionId,
    expected: u64,
    found: KernelLeaseEpoch,
) -> Result<(), SessionMoveError> {
    if found.as_u64() != expected {
        return Err(SessionMoveError::LeaseEpochMismatch {
            session_id,
            expected,
            found: found.as_u64(),
        });
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument seeds one independent field of the kernel machine state"
)]
pub(super) fn build_pending_p1_machine(
    tx_id: MoveTxId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
    expected_rev: u64,
    expected_digest: PayloadDigest256,
    src_holder: u64,
    src_epoch: u64,
    dst_epoch: u64,
) -> Result<Move2pcMachine, SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    if source_node_id == dest_node_id {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::DistinctNodesRequired,
        ));
    }
    Ok(Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(expected_rev),
        expected_digest,
        decision: CoordinatorDecision::Pending,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: NodeMoveMode::PreparingMove,
            rev: SessionRev::new(expected_rev),
            snapshot_digest: expected_digest,
            lease_holder: WriterId::new(src_holder),
            lease_epoch: KernelLeaseEpoch::new(src_epoch),
            lease_valid: false,
            active_tx: Some(tx_id),
            target_dest: Some(dest_node_id),
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: NodeMoveMode::Unallocated,
            rev: SessionRev::new(0),
            snapshot_digest: PayloadDigest256::zero(),
            lease_holder: WriterId::new(0),
            lease_epoch: KernelLeaseEpoch::new(dst_epoch),
            lease_valid: false,
            active_tx: None,
            source_node: Some(source_node_id),
        },
    })
}

pub(super) fn build_committed_machine_view(
    rec: &CoordinatorTxRecord,
    src_obs: Option<&ObservedNodeSession>,
    dst_obs: Option<&ObservedNodeSession>,
    committed_writer: EngineId,
) -> Move2pcMachine {
    let tx_id = MoveTxId::new(rec.tx_id);
    let source_node_id = NodeId::new(rec.source_node_id);
    let dest_node_id = NodeId::new(rec.dest_node_id);

    let src_mode = match src_obs.map(|observed| observed.move_state) {
        Some(MoveState::MovedOut) => NodeMoveMode::MovedOut,
        _ => NodeMoveMode::PreparingMove,
    };
    let dst_mode = match dst_obs.map(|observed| (observed.move_state, observed.lease_valid)) {
        Some((MoveState::Active, true)) => NodeMoveMode::Active,
        Some((MoveState::PreparedInbound, _)) => NodeMoveMode::PreparedInbound,
        _ if src_mode == NodeMoveMode::MovedOut => NodeMoveMode::Active,
        _ => NodeMoveMode::PreparedInbound,
    };

    Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(rec.expected_revision),
        expected_digest: rec.snapshot_digest,
        decision: CoordinatorDecision::Commit,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: src_mode,
            rev: SessionRev::new(rec.expected_revision),
            snapshot_digest: rec.snapshot_digest,
            lease_holder: WriterId::new(src_obs.map_or(1, |observed| observed.lease_holder)),
            lease_epoch: KernelLeaseEpoch::new(
                src_obs.map_or(rec.source_lease_epoch, |observed| observed.lease_epoch),
            ),
            lease_valid: false,
            active_tx: Some(tx_id),
            target_dest: Some(dest_node_id),
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: dst_mode,
            rev: SessionRev::new(rec.expected_revision),
            snapshot_digest: rec.snapshot_digest,
            lease_holder: WriterId::new(committed_writer.as_u64()),
            lease_epoch: KernelLeaseEpoch::new(
                dst_obs.map_or(rec.dest_lease_epoch, |observed| observed.lease_epoch),
            ),
            lease_valid: dst_mode == NodeMoveMode::Active,
            active_tx: Some(tx_id),
            source_node: Some(source_node_id),
        },
    }
}
