//! Phase 2 after a `Commit` decision: activate the destination and fence the source.

use oms_contracts::{ContractError, EngineId, LeaseEpoch, SessionHeader, SessionId};
use oms_move_kernel::{
    CoordinatorDecision, DestNodeState, LeaseEpoch as KernelLeaseEpoch, Move2pcMachine,
    MoveKernelError, MoveTxId, NodeId, NodeMoveMode, SessionRev, SourceNodeState, WriterId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{
    bundle::SnapshotVersion,
    coordinator::TwoPhaseMoveCoordinator,
    error::SessionMoveError,
    kernel_view::{ensure_lease_epoch, ensure_machine_inv},
    node_state::{
        NodeRole, RecordedTxOutcome, bind_node_meta_coordinator_if_missing_tx,
        check_tx_not_completed_or_superseded_conn, coordinator_ids_compatible,
        inspect_node_session_state, load_node_move_meta_conn, record_node_tx_outcome_tx,
    },
    snapshot::{compute_session_snapshot_from_conn, has_outdated_snapshot_digest},
};
use crate::{
    schema::{MoveState, i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64},
    store::SqliteSessionStore,
};

/// Phase 2b (`Commit Destination`): verify coordinator `Commit`, drive
/// [`Move2pcMachine::commit_dest`], assert `check_inv()`, and atomically flip destination
/// `sessions.move_state = 'Active'`, `lease_valid = 1`, `lease_holder = new_dest_writer`, and
/// monotonically bumped `lease_epoch`.
///
/// Idempotent on retry when `dest` is already `Active` under `tx_id`.
pub fn commit_dest_move_in(
    coordinator: &TwoPhaseMoveCoordinator,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
    new_dest_writer: EngineId,
) -> Result<SessionHeader, SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    if new_dest_writer.as_u64() == 0 {
        return Err(SessionMoveError::Storage(SdkError::Contract(
            ContractError::ZeroIdentifier("new_dest_writer"),
        )));
    }

    let coord_rec = coordinator
        .load_transaction(tx_id)?
        .ok_or(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ))?;
    if coord_rec.session_id != session_id {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    match coord_rec.decision {
        CoordinatorDecision::Abort => {
            return Err(SessionMoveError::AbortAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
        CoordinatorDecision::Pending => {
            return Err(SessionMoveError::Kernel(
                MoveKernelError::InvalidPhaseTransition,
            ));
        }
        CoordinatorDecision::Commit => {
            if coord_rec.new_dest_writer != Some(new_dest_writer) {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
        }
    }
    coordinator.ensure_not_superseded_by_newer_commit(tx_id, session_id)?;

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut conn = dest.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row: Option<(String, i64, i64, i64, i64, String)> = tx
        .query_row(
            "SELECT header_json, revision, lease_holder, lease_epoch, lease_valid, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((header_json, rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str)) = row
    else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };

    let obs_rev = i64_to_u64(rev_i64, "revision")?;
    let obs_holder = i64_to_u64(holder_i64, "lease_holder")?;
    let obs_epoch = i64_to_u64(epoch_i64, "lease_epoch")?;
    let move_state = MoveState::from_db_str(&move_state_str)?;

    let coordinator_id = coordinator.coordinator_id();
    let meta = load_node_move_meta_conn(&tx, session_id_i64)?
        .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
    if meta.role != NodeRole::Destination
        || meta.local_node_id != coord_rec.dest_node_id
        || meta.active_tx_id != Some(tx_id.as_u64())
        || meta.peer_node_id != Some(coord_rec.source_node_id)
        || !coordinator_ids_compatible(meta.coordinator_id.as_deref(), Some(coordinator_id))
    {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    let source_node_id = NodeId::new(coord_rec.source_node_id);
    let dest_node_id = NodeId::new(coord_rec.dest_node_id);

    // Idempotent retry branch: destination is already `Active` under `tx_id`.
    if move_state == MoveState::Active {
        if lease_valid != 1 {
            return Err(SessionMoveError::StaleLeaseFence {
                session_id,
                reason: "destination Active session has invalidated lease".to_owned(),
            });
        }
        let mut machine = Move2pcMachine {
            tx_id,
            expected_rev: SessionRev::new(coord_rec.expected_revision),
            expected_digest: coord_rec.snapshot_digest,
            decision: CoordinatorDecision::Commit,
            source: SourceNodeState {
                node_id: source_node_id,
                mode: NodeMoveMode::PreparingMove,
                rev: SessionRev::new(coord_rec.expected_revision),
                snapshot_digest: coord_rec.snapshot_digest,
                lease_holder: WriterId::new(1),
                lease_epoch: KernelLeaseEpoch::new(coord_rec.source_lease_epoch.max(1)),
                lease_valid: false,
                active_tx: Some(tx_id),
                target_dest: Some(dest_node_id),
            },
            dest: DestNodeState {
                node_id: dest_node_id,
                mode: NodeMoveMode::Active,
                rev: SessionRev::new(coord_rec.expected_revision),
                snapshot_digest: coord_rec.snapshot_digest,
                lease_holder: WriterId::new(obs_holder),
                lease_epoch: KernelLeaseEpoch::new(obs_epoch),
                lease_valid: true,
                active_tx: Some(tx_id),
                source_node: Some(source_node_id),
            },
        };
        ensure_machine_inv(&machine)?;
        let idemp_epoch = machine
            .commit_dest(WriterId::new(new_dest_writer.as_u64()))
            .map_err(|error| {
                SessionMoveError::from_kernel_err(
                    error,
                    Some(tx_id.as_u64()),
                    Some(session_id),
                    Some(move_state),
                )
            })?;
        ensure_machine_inv(&machine)?;
        ensure_lease_epoch(session_id, obs_epoch, idemp_epoch)?;

        let mut current_header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        current_header.revision = obs_rev;
        tx.commit().map_err(sqlite_err)?;
        return Ok(current_header);
    }

    if move_state != MoveState::PreparedInbound {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ));
    }

    check_tx_not_completed_or_superseded_conn(&tx, session_id, tx_id, Some(coordinator_id))?;

    let (staged_rev, staged_digest) = compute_session_snapshot_from_conn(
        &tx,
        session_id,
        SnapshotVersion::CURRENT,
        meta.blob_scope_grants.as_ref(),
    )?;
    if staged_rev != coord_rec.expected_revision {
        return Err(SessionMoveError::RevisionMismatch {
            session_id,
            expected: coord_rec.expected_revision,
            observed: staged_rev,
        });
    }
    // A commit decided by an older build cannot be aborted, so refusing its outdated digest would
    // leave the session without a writable copy. Verify the staged rows against it.
    if staged_digest != coord_rec.snapshot_digest
        && !has_outdated_snapshot_digest(
            &tx,
            session_id,
            &coord_rec.snapshot_digest,
            meta.blob_scope_grants.as_ref(),
        )?
    {
        return Err(SessionMoveError::DigestMismatch {
            context: format!("commit_dest verification for session {session_id}"),
            expected: coord_rec.snapshot_digest_hex,
            actual: hex::encode(staged_digest.as_bytes()),
        });
    }

    let mut machine = Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(coord_rec.expected_revision),
        expected_digest: coord_rec.snapshot_digest,
        decision: CoordinatorDecision::Commit,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: NodeMoveMode::PreparingMove,
            rev: SessionRev::new(coord_rec.expected_revision),
            snapshot_digest: coord_rec.snapshot_digest,
            lease_holder: WriterId::new(1),
            lease_epoch: KernelLeaseEpoch::new(coord_rec.source_lease_epoch.max(1)),
            lease_valid: false,
            active_tx: Some(tx_id),
            target_dest: Some(dest_node_id),
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: NodeMoveMode::PreparedInbound,
            rev: SessionRev::new(staged_rev),
            snapshot_digest: coord_rec.snapshot_digest,
            lease_holder: WriterId::new(new_dest_writer.as_u64()),
            lease_epoch: KernelLeaseEpoch::new(obs_epoch),
            lease_valid: false,
            active_tx: Some(tx_id),
            source_node: Some(source_node_id),
        },
    };
    ensure_machine_inv(&machine)?;
    let committed_epoch = machine
        .commit_dest(WriterId::new(new_dest_writer.as_u64()))
        .map_err(|error| {
            SessionMoveError::from_kernel_err(
                error,
                Some(tx_id.as_u64()),
                Some(session_id),
                Some(move_state),
            )
        })?;
    ensure_machine_inv(&machine)?;

    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = staged_rev;
    header.lease_holder = new_dest_writer;
    header.lease_epoch = LeaseEpoch::new(committed_epoch.as_u64());
    header.updated_at_unix_ms = now_unix_ms();
    let updated_header_json = serde_json::to_string(&header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;

    let changed = tx
        .execute(
            "UPDATE sessions
             SET header_json = ?1,
                 lease_holder = ?2,
                 lease_epoch = ?3,
                 lease_valid = 1,
                 move_state = 'Active',
                 move_tx_id = NULL
             WHERE session_id = ?4
               AND move_state = 'PreparedInbound'
               AND (move_tx_id = ?5 OR move_tx_id IS NULL)",
            params![
                updated_header_json,
                u64_to_i64(new_dest_writer.as_u64(), "lease_holder")?,
                u64_to_i64(committed_epoch.as_u64(), "lease_epoch")?,
                session_id_i64,
                u64_to_i64(tx_id.as_u64(), "move_tx_id")?
            ],
        )
        .map_err(sqlite_err)?;
    if changed != 1 {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ));
    }

    // Clear any `was_moved_out = 1` tombstone left when a prior `MovedOut` stub was cleaned up.
    tx.execute(
        "DELETE FROM deleted_sessions WHERE session_id = ?1 AND was_moved_out = 1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;

    bind_node_meta_coordinator_if_missing_tx(&tx, session_id_i64, coordinator_id)?;
    record_node_tx_outcome_tx(
        &tx,
        session_id,
        coordinator_id,
        tx_id,
        RecordedTxOutcome::Committed,
    )?;

    tx.commit().map_err(sqlite_err)?;
    drop(conn);

    coordinator.update_dest_epoch_best_effort(tx_id.as_u64(), committed_epoch.as_u64())?;
    Ok(header)
}

/// Phase 2c (`Finalize Source MovedOut`): verify coordinator `Commit` and active `dest`, drive
/// [`Move2pcMachine::finalize_source_moved_out`], assert `check_inv()`, and atomically flip
/// `source` `sessions.move_state = 'MovedOut'` (`lease_valid = 0` permanently).
///
/// Idempotent on retry when `source` is already `MovedOut` for `tx_id`.
pub fn finalize_source_moved_out(
    coordinator: &TwoPhaseMoveCoordinator,
    source: &SqliteSessionStore,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
) -> Result<(), SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    let coord_rec = coordinator
        .load_transaction(tx_id)?
        .ok_or(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ))?;
    if coord_rec.session_id != session_id {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    match coord_rec.decision {
        CoordinatorDecision::Abort => {
            return Err(SessionMoveError::AbortAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
        CoordinatorDecision::Pending => {
            return Err(SessionMoveError::Kernel(
                MoveKernelError::InvalidPhaseTransition,
            ));
        }
        CoordinatorDecision::Commit => {}
    }
    coordinator.ensure_not_superseded_by_newer_commit(tx_id, session_id)?;

    let coordinator_id = coordinator.coordinator_id();
    let dst_obs = inspect_node_session_state(dest, session_id, false)?.ok_or(
        SessionMoveError::Kernel(MoveKernelError::InvalidPhaseTransition),
    )?;
    let dst_meta = dst_obs
        .move_meta
        .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
    if dst_meta.role != NodeRole::Destination
        || dst_meta.local_node_id != coord_rec.dest_node_id
        || dst_meta.active_tx_id != Some(tx_id.as_u64())
        || !coordinator_ids_compatible(dst_meta.coordinator_id.as_deref(), Some(coordinator_id))
    {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut conn = source.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row: Option<(i64, i64, i64, String)> = tx
        .query_row(
            "SELECT revision, lease_holder, lease_epoch, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let Some((rev_i64, holder_i64, epoch_i64, move_state_str)) = row else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };

    let obs_rev = i64_to_u64(rev_i64, "revision")?;
    let obs_holder = i64_to_u64(holder_i64, "lease_holder")?;
    let obs_epoch = i64_to_u64(epoch_i64, "lease_epoch")?;
    let src_move_state = MoveState::from_db_str(&move_state_str)?;

    let src_meta = load_node_move_meta_conn(&tx, session_id_i64)?
        .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
    if src_meta.role != NodeRole::Source
        || src_meta.local_node_id != coord_rec.source_node_id
        || src_meta.active_tx_id != Some(tx_id.as_u64())
        || src_meta.peer_node_id != Some(coord_rec.dest_node_id)
        || !coordinator_ids_compatible(src_meta.coordinator_id.as_deref(), Some(coordinator_id))
    {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    if !matches!(
        src_move_state,
        MoveState::PreparingMove | MoveState::MovedOut
    ) {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ));
    }
    if !matches!(
        dst_obs.move_state,
        MoveState::PreparedInbound | MoveState::Active
    ) {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ));
    }

    let source_node_id = NodeId::new(coord_rec.source_node_id);
    let dest_node_id = NodeId::new(coord_rec.dest_node_id);
    let dst_is_active = dst_obs.move_state == MoveState::Active && dst_obs.lease_valid;

    let mut machine = Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(coord_rec.expected_revision),
        expected_digest: coord_rec.snapshot_digest,
        decision: CoordinatorDecision::Commit,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: src_move_state.to_kernel_node_mode(),
            rev: SessionRev::new(obs_rev),
            snapshot_digest: coord_rec.snapshot_digest,
            lease_holder: WriterId::new(obs_holder),
            lease_epoch: KernelLeaseEpoch::new(obs_epoch),
            lease_valid: false,
            active_tx: Some(tx_id),
            target_dest: Some(dest_node_id),
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: if dst_is_active {
                NodeMoveMode::Active
            } else {
                NodeMoveMode::PreparedInbound
            },
            rev: SessionRev::new(coord_rec.expected_revision),
            snapshot_digest: coord_rec.snapshot_digest,
            lease_holder: WriterId::new(dst_obs.lease_holder),
            lease_epoch: KernelLeaseEpoch::new(dst_obs.lease_epoch),
            lease_valid: dst_is_active,
            active_tx: Some(tx_id),
            source_node: Some(source_node_id),
        },
    };
    ensure_machine_inv(&machine)?;
    machine.finalize_source_moved_out().map_err(|error| {
        SessionMoveError::from_kernel_err(
            error,
            Some(tx_id.as_u64()),
            Some(session_id),
            Some(src_move_state),
        )
    })?;
    ensure_machine_inv(&machine)?;

    if src_move_state == MoveState::PreparingMove {
        let tx_id_i64 = u64_to_i64(tx_id.as_u64(), "move_tx_id")?;
        let changed = tx
            .execute(
                "UPDATE sessions
                 SET move_state = 'MovedOut', lease_valid = 0, move_tx_id = ?2
                 WHERE session_id = ?1
                   AND move_state = 'PreparingMove'
                   AND (move_tx_id = ?2 OR move_tx_id IS NULL)",
                params![session_id_i64, tx_id_i64],
            )
            .map_err(sqlite_err)?;
        if changed != 1 {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        bind_node_meta_coordinator_if_missing_tx(&tx, session_id_i64, coordinator_id)?;
        record_node_tx_outcome_tx(
            &tx,
            session_id,
            coordinator_id,
            tx_id,
            RecordedTxOutcome::MovedOut,
        )?;
    }

    tx.commit().map_err(sqlite_err)?;
    Ok(())
}
