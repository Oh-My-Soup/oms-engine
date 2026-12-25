//! Conservative abort: restore the source and clean the destination.

use oms_contracts::{ContractError, EngineId, LeaseEpoch, SessionHeader, SessionId};
use oms_move_kernel::{
    CoordinatorDecision, DestNodeState, LeaseEpoch as KernelLeaseEpoch, Move2pcMachine,
    MoveKernelError, MoveTxId, NodeId, NodeMoveMode, SessionRev, SourceNodeState, WriterId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{
    coordinator::TwoPhaseMoveCoordinator,
    coordinator_schema::{load_coordinator_tx_with_reserved_conn, record_abort_in_coordinator},
    error::SessionMoveError,
    kernel_view::{build_committed_machine_view, build_pending_p1_machine, ensure_machine_inv},
    node_state::{
        NodeMoveMetaWrite, NodeRole, RecordedTxOutcome, bind_node_meta_coordinator_if_missing_tx,
        coordinator_ids_compatible, find_node_meta_by_active_tx, inspect_node_session_state,
        load_node_move_meta_conn, record_node_tx_outcome_tx, upsert_node_move_meta_tx,
    },
    snapshot::purge_session_child_rows_and_blobs_tx,
};
use crate::{
    schema::{MoveState, i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64},
    store::SqliteSessionStore,
};

/// Conservative 2PC abort: permitted **only** when `coordinator` has NOT decided `Commit` and
/// `dest` is NOT `Active`.
///
/// Drives [`Move2pcMachine::decide_and_abort`], records `decision = 'Abort'` durably in
/// `coordinator` WAL, cleans staged child rows on `dest` while marking `sessions.move_state = 'AbortedInbound'`
/// (`lease_valid = 0`), and restores `source` `sessions.move_state = 'Active'` with a strictly
/// bumped `lease_epoch` so all pre-move stale writers remain fenced out.
pub fn abort_two_phase_move(
    coordinator: &TwoPhaseMoveCoordinator,
    source: &SqliteSessionStore,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    restored_source_writer: EngineId,
) -> Result<SessionHeader, SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    if restored_source_writer.as_u64() == 0 {
        return Err(SessionMoveError::Storage(SdkError::Contract(
            ContractError::ZeroIdentifier("restored_source_writer"),
        )));
    }

    let coordinator_id = coordinator.coordinator_id();
    let coord_pair = {
        let conn = coordinator.lock_conn()?;
        load_coordinator_tx_with_reserved_conn(&conn, tx_id.as_u64())?
    };
    let (coord_existing, coord_is_reserved) = match coord_pair {
        Some((rec, reserved)) => (Some(rec), reserved),
        None => (None, false),
    };

    // Resolve transaction identity from coordinator WAL or participant node metadata.
    let (session_id, source_node_id, dest_node_id, mut expected_rev, mut expected_digest) =
        if let Some(rec) = &coord_existing {
            (
                rec.session_id,
                NodeId::new(rec.source_node_id),
                NodeId::new(rec.dest_node_id),
                rec.expected_revision,
                rec.snapshot_digest,
            )
        } else if let Some((sid, meta)) =
            find_node_meta_by_active_tx(source, tx_id.as_u64(), coordinator_id)?
        {
            let peer = meta
                .peer_node_id
                .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
            (
                sid,
                NodeId::new(meta.local_node_id),
                NodeId::new(peer),
                meta.snapshot_revision,
                meta.snapshot_digest,
            )
        } else if let Some((sid, meta)) =
            find_node_meta_by_active_tx(dest, tx_id.as_u64(), coordinator_id)?
        {
            let peer = meta
                .peer_node_id
                .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
            (
                sid,
                NodeId::new(peer),
                NodeId::new(meta.local_node_id),
                meta.snapshot_revision,
                meta.snapshot_digest,
            )
        } else {
            return Err(SessionMoveError::TransactionNotFound(tx_id.as_u64()));
        };

    let src_obs = inspect_node_session_state(source, session_id, false)?
        .ok_or(SessionMoveError::SessionNotFound(session_id))?;
    let dst_obs = inspect_node_session_state(dest, session_id, false)?;

    let source_frozen_by_tx = src_obs.move_state == MoveState::PreparingMove
        && src_obs.move_tx_id == Some(tx_id.as_u64())
        && src_obs.move_meta.as_ref().is_some_and(|meta| {
            meta.role == NodeRole::Source
                && meta.active_tx_id == Some(tx_id.as_u64())
                && coordinator_ids_compatible(meta.coordinator_id.as_deref(), Some(coordinator_id))
        });
    // The source can be frozen after the abort was recorded: recovery ran while the move was
    // between two of its steps, or the ID of an aborted move was used again. The recorded epoch is
    // then no longer above the one of the source, so this freeze needs an abort of its own.
    let frozen_after_abort = source_frozen_by_tx
        && coord_existing.as_ref().is_some_and(|rec| {
            rec.decision == CoordinatorDecision::Abort
                && src_obs.lease_epoch >= rec.source_lease_epoch
        });

    if coord_is_reserved {
        let dst_prepared_for_this_tx = dst_obs.as_ref().is_some_and(|observed| {
            observed.move_state == MoveState::PreparedInbound
                && observed.move_tx_id == Some(tx_id.as_u64())
                && observed.move_meta.as_ref().is_some_and(|meta| {
                    meta.role == NodeRole::Destination
                        && meta.active_tx_id == Some(tx_id.as_u64())
                        && coordinator_ids_compatible(
                            meta.coordinator_id.as_deref(),
                            Some(coordinator_id),
                        )
                })
        });

        // The move never started. Record the abort and leave the source alone, because a newer
        // move can be active there.
        if !source_frozen_by_tx && !dst_prepared_for_this_tx {
            record_abort_in_coordinator(
                coordinator,
                tx_id.as_u64(),
                session_id,
                source_node_id.as_u64(),
                dest_node_id.as_u64(),
                src_obs.revision,
                &hex::encode(expected_digest.as_bytes()),
                restored_source_writer,
                src_obs.lease_epoch.max(1),
                dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
            )?;
            let header = load_session_header_sync(source, session_id)?;
            return Ok(header);
        }
    }

    // The coordinator does not have the revision and the digest of this freeze yet.
    if source_frozen_by_tx && (coord_is_reserved || frozen_after_abort) {
        if let Some(meta) = &src_obs.move_meta {
            expected_rev = meta.snapshot_revision;
            expected_digest = meta.snapshot_digest;
        }
    }

    // Refuse unconditionally if coordinator already recorded `Commit`, driving `Move2pcMachine`!
    if let Some(rec) = &coord_existing {
        if rec.decision == CoordinatorDecision::Commit {
            let committed_writer = rec.new_dest_writer.unwrap_or(restored_source_writer);
            let mut machine = build_committed_machine_view(
                rec,
                Some(&src_obs),
                dst_obs.as_ref(),
                committed_writer,
            );
            ensure_machine_inv(&machine)?;
            let Err(err) = machine.decide_and_abort(WriterId::new(restored_source_writer.as_u64()))
            else {
                return Err(SessionMoveError::Storage(SdkError::Internal(
                    "decide_and_abort after Commit must be rejected by kernel".to_owned(),
                )));
            };
            return Err(SessionMoveError::from_kernel_err(
                err,
                Some(tx_id.as_u64()),
                Some(session_id),
                Some(src_obs.move_state),
            ));
        }
    }

    // Also refuse if destination is already `Active` under `tx_id`!
    if let Some(dst) = &dst_obs {
        if dst.move_state == MoveState::Active
            && dst.move_meta.as_ref().is_some_and(|meta| {
                meta.active_tx_id == Some(tx_id.as_u64())
                    && coordinator_ids_compatible(
                        meta.coordinator_id.as_deref(),
                        Some(coordinator_id),
                    )
            })
        {
            return Err(SessionMoveError::CommitAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
    }

    // Determine target restored epoch & writer (idempotent if coordinator already recorded `Abort`!).
    let (target_restored_epoch, effective_writer) = match &coord_existing {
        Some(rec) if rec.decision == CoordinatorDecision::Abort && !frozen_after_abort => {
            let writer = rec.restored_writer.unwrap_or(restored_source_writer);
            if writer != restored_source_writer {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            (rec.source_lease_epoch, writer)
        }
        _ => {
            // Fresh conservative abort: nothing is decided yet, or the source was frozen again.
            let dst_staged_for_tx = dst_obs.as_ref().filter(|observed| {
                observed.move_state == MoveState::PreparedInbound
                    && (observed.move_tx_id.is_none()
                        || observed.move_tx_id == Some(tx_id.as_u64()))
                    && observed.move_meta.as_ref().is_some_and(|meta| {
                        meta.active_tx_id == Some(tx_id.as_u64())
                            && coordinator_ids_compatible(
                                meta.coordinator_id.as_deref(),
                                Some(coordinator_id),
                            )
                    })
            });

            let mut machine = if src_obs.move_state == MoveState::PreparingMove {
                // Never restore a source that another transaction froze.
                if !source_frozen_by_tx {
                    return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
                }

                if let Some(dst) = dst_staged_for_tx {
                    Move2pcMachine {
                        tx_id,
                        expected_rev: SessionRev::new(expected_rev),
                        expected_digest,
                        decision: CoordinatorDecision::Pending,
                        source: SourceNodeState {
                            node_id: source_node_id,
                            mode: NodeMoveMode::PreparingMove,
                            rev: SessionRev::new(expected_rev),
                            snapshot_digest: expected_digest,
                            lease_holder: WriterId::new(src_obs.lease_holder),
                            lease_epoch: KernelLeaseEpoch::new(src_obs.lease_epoch),
                            lease_valid: false,
                            active_tx: Some(tx_id),
                            target_dest: Some(dest_node_id),
                        },
                        dest: DestNodeState {
                            node_id: dest_node_id,
                            mode: NodeMoveMode::PreparedInbound,
                            rev: SessionRev::new(expected_rev),
                            snapshot_digest: expected_digest,
                            lease_holder: WriterId::new(dst.lease_holder),
                            lease_epoch: KernelLeaseEpoch::new(dst.lease_epoch),
                            lease_valid: false,
                            active_tx: Some(tx_id),
                            source_node: Some(source_node_id),
                        },
                    }
                } else {
                    build_pending_p1_machine(
                        tx_id,
                        source_node_id,
                        dest_node_id,
                        expected_rev,
                        expected_digest,
                        src_obs.lease_holder,
                        src_obs.lease_epoch,
                        dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
                    )?
                }
            } else if src_obs.move_state == MoveState::Active {
                Move2pcMachine::init_move(
                    tx_id,
                    SourceNodeState {
                        node_id: source_node_id,
                        mode: NodeMoveMode::Active,
                        rev: SessionRev::new(expected_rev),
                        snapshot_digest: expected_digest,
                        lease_holder: WriterId::new(src_obs.lease_holder),
                        lease_epoch: KernelLeaseEpoch::new(src_obs.lease_epoch),
                        lease_valid: src_obs.lease_valid,
                        active_tx: None,
                        target_dest: None,
                    },
                    dest_node_id,
                    KernelLeaseEpoch::new(
                        dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
                    ),
                )
                .map_err(|error| {
                    SessionMoveError::from_kernel_err(
                        error,
                        Some(tx_id.as_u64()),
                        Some(session_id),
                        Some(src_obs.move_state),
                    )
                })?
            } else {
                return Err(SessionMoveError::Kernel(
                    MoveKernelError::InvalidPhaseTransition,
                ));
            };

            ensure_machine_inv(&machine)?;
            let bumped_src_epoch = machine
                .decide_and_abort(WriterId::new(restored_source_writer.as_u64()))
                .map_err(|error| {
                    SessionMoveError::from_kernel_err(
                        error,
                        Some(tx_id.as_u64()),
                        Some(session_id),
                        Some(src_obs.move_state),
                    )
                })?;
            ensure_machine_inv(&machine)?;

            // Step 1: Durably record `Abort` in coordinator SQLite WAL BEFORE unfreezing `source`!
            record_abort_in_coordinator(
                coordinator,
                tx_id.as_u64(),
                session_id,
                source_node_id.as_u64(),
                dest_node_id.as_u64(),
                expected_rev,
                &hex::encode(expected_digest.as_bytes()),
                restored_source_writer,
                bumped_src_epoch.as_u64(),
                dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
            )?;

            (bumped_src_epoch.as_u64(), restored_source_writer)
        }
    };

    // Step 2: Clean staged inbound payload rows on `dest` and mark `AbortedInbound` (`lease_valid = 0`).
    clean_and_mark_dest_aborted_inbound(dest, session_id, coordinator_id, tx_id)?;

    // Step 3: Restore `source` to `Active` with `lease_valid = 1` and bumped `lease_epoch`!
    let restored_header = restore_source_after_abort(
        source,
        session_id,
        coordinator_id,
        tx_id,
        effective_writer,
        target_restored_epoch,
    )?;

    // Verify idempotent kernel state (`CoordinatorDecision::Abort`) satisfies `check_inv()`!
    let idemp_check = Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(expected_rev),
        expected_digest,
        decision: CoordinatorDecision::Abort,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: NodeMoveMode::Active,
            rev: SessionRev::new(expected_rev),
            snapshot_digest: expected_digest,
            lease_holder: WriterId::new(effective_writer.as_u64()),
            lease_epoch: KernelLeaseEpoch::new(target_restored_epoch),
            lease_valid: true,
            active_tx: None,
            target_dest: None,
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: NodeMoveMode::AbortedInbound,
            rev: SessionRev::new(expected_rev),
            snapshot_digest: expected_digest,
            lease_holder: WriterId::new(0),
            lease_epoch: KernelLeaseEpoch::new(
                dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
            ),
            lease_valid: false,
            active_tx: Some(tx_id),
            source_node: Some(source_node_id),
        },
    };
    ensure_machine_inv(&idemp_check)?;

    Ok(restored_header)
}

fn load_session_header_sync(
    store: &SqliteSessionStore,
    session_id: SessionId,
) -> Result<SessionHeader, SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let conn = store.lock_conn()?;
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT header_json, revision FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let Some((header_json, rev_i64)) = row else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };
    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = i64_to_u64(rev_i64, "revision")?;
    Ok(header)
}

fn clean_and_mark_dest_aborted_inbound(
    dest: &SqliteSessionStore,
    session_id: SessionId,
    coordinator_id: &str,
    tx_id: MoveTxId,
) -> Result<(), SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let tx_id_i64 = u64_to_i64(tx_id.as_u64(), "move_tx_id")?;
    let mut conn = dest.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row_opt: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT move_state, move_tx_id FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((move_state_str, move_tx_id_opt)) = row_opt else {
        tx.commit().map_err(sqlite_err)?;
        return Ok(());
    };
    let move_state = MoveState::from_db_str(&move_state_str)?;
    let obs_move_tx_id = match move_tx_id_opt {
        Some(stored_tx_id) => Some(i64_to_u64(stored_tx_id, "move_tx_id")?),
        None => None,
    };
    let meta = load_node_move_meta_conn(&tx, session_id_i64)?;

    let owned_by_tx = meta.as_ref().is_some_and(|node_meta| {
        node_meta.role == NodeRole::Destination
            && node_meta.active_tx_id == Some(tx_id.as_u64())
            && coordinator_ids_compatible(node_meta.coordinator_id.as_deref(), Some(coordinator_id))
    }) && (obs_move_tx_id.is_none() || obs_move_tx_id == Some(tx_id.as_u64()));

    if owned_by_tx {
        if move_state == MoveState::Active {
            return Err(SessionMoveError::CommitAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
        if matches!(
            move_state,
            MoveState::PreparedInbound | MoveState::AbortedInbound
        ) {
            purge_session_child_rows_and_blobs_tx(&tx, session_id)?;
            // The session stays on the source, which can give its UUID to another session.
            let changed = tx
                .execute(
                    "UPDATE sessions
                     SET move_state = 'AbortedInbound', lease_valid = 0, move_tx_id = ?2,
                         session_uuid = NULL
                     WHERE session_id = ?1
                       AND move_state IN ('PreparedInbound', 'AbortedInbound')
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
                RecordedTxOutcome::Aborted,
            )?;
        }
    }

    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

fn restore_source_after_abort(
    source: &SqliteSessionStore,
    session_id: SessionId,
    coordinator_id: &str,
    tx_id: MoveTxId,
    restored_writer: EngineId,
    restored_epoch: u64,
) -> Result<SessionHeader, SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let tx_id_i64 = u64_to_i64(tx_id.as_u64(), "move_tx_id")?;
    let mut conn = source.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row: Option<(String, i64, i64, i64, String, Option<i64>)> = tx
        .query_row(
            "SELECT header_json, revision, lease_epoch, lease_valid, move_state, move_tx_id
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

    let Some((header_json, rev_i64, obs_epoch_i64, lease_valid, move_state_str, move_tx_id_opt)) =
        row
    else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };

    let obs_rev = i64_to_u64(rev_i64, "revision")?;
    let obs_epoch = i64_to_u64(obs_epoch_i64, "lease_epoch")?;
    let move_state = MoveState::from_db_str(&move_state_str)?;
    let obs_move_tx_id = match move_tx_id_opt {
        Some(stored_tx_id) => Some(i64_to_u64(stored_tx_id, "move_tx_id")?),
        None => None,
    };
    let meta_opt = load_node_move_meta_conn(&tx, session_id_i64)?;

    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = obs_rev;

    match move_state {
        MoveState::PreparingMove => {
            // Both rows must name this transaction, so that a newer prepared move is never undone.
            let meta_matches = meta_opt.as_ref().is_some_and(|meta| {
                meta.role == NodeRole::Source
                    && meta.active_tx_id == Some(tx_id.as_u64())
                    && coordinator_ids_compatible(
                        meta.coordinator_id.as_deref(),
                        Some(coordinator_id),
                    )
            });
            if obs_move_tx_id != Some(tx_id.as_u64()) || !meta_matches {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            if restored_epoch <= obs_epoch {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }

            header.lease_holder = restored_writer;
            header.lease_epoch = LeaseEpoch::new(restored_epoch);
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
                       AND move_state = 'PreparingMove'
                       AND move_tx_id = ?5
                       AND lease_epoch = ?6
                       AND lease_epoch < ?3",
                    params![
                        updated_header_json,
                        u64_to_i64(restored_writer.as_u64(), "lease_holder")?,
                        u64_to_i64(restored_epoch, "lease_epoch")?,
                        session_id_i64,
                        tx_id_i64,
                        obs_epoch_i64
                    ],
                )
                .map_err(sqlite_err)?;

            if changed != 1 {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }

            if let Some(meta) = meta_opt {
                upsert_node_move_meta_tx(
                    &tx,
                    &NodeMoveMetaWrite {
                        session_id_i64,
                        local_node_id: meta.local_node_id,
                        role: NodeRole::Source,
                        active_tx_id: None,
                        peer_node_id: None,
                        snapshot_revision: meta.snapshot_revision,
                        snapshot_digest_hex: &meta.snapshot_digest_hex,
                        blob_scope_grants: None,
                        coordinator_id: None,
                    },
                )?;
            }
            record_node_tx_outcome_tx(
                &tx,
                session_id,
                coordinator_id,
                tx_id,
                RecordedTxOutcome::Aborted,
            )?;

            tx.commit().map_err(sqlite_err)?;
            Ok(header)
        }
        MoveState::Active => {
            if obs_move_tx_id.is_some() && obs_move_tx_id != Some(tx_id.as_u64()) {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            // Never rewind lease_epoch or resurrect an invalidated lease on an Active session.
            if lease_valid != 1 {
                return Err(SessionMoveError::StaleLeaseFence {
                    session_id,
                    reason: "source Active session has invalidated lease".to_owned(),
                });
            }
            // Idempotent retry: `source` was already restored to `Active` with `lease_valid == 1`
            // and `obs_epoch >= restored_epoch`.
            if obs_epoch >= restored_epoch {
                if let Some(meta) = meta_opt {
                    if meta.role == NodeRole::Source
                        && meta.active_tx_id == Some(tx_id.as_u64())
                        && coordinator_ids_compatible(
                            meta.coordinator_id.as_deref(),
                            Some(coordinator_id),
                        )
                    {
                        upsert_node_move_meta_tx(
                            &tx,
                            &NodeMoveMetaWrite {
                                session_id_i64,
                                local_node_id: meta.local_node_id,
                                role: NodeRole::Source,
                                active_tx_id: None,
                                peer_node_id: None,
                                snapshot_revision: meta.snapshot_revision,
                                snapshot_digest_hex: &meta.snapshot_digest_hex,
                                blob_scope_grants: None,
                                coordinator_id: None,
                            },
                        )?;
                    }
                }
                tx.commit().map_err(sqlite_err)?;
                return Ok(header);
            }

            if let Some(ref meta) = meta_opt {
                if meta.role == NodeRole::Source
                    && meta.active_tx_id.is_some()
                    && (meta.active_tx_id != Some(tx_id.as_u64())
                        || !coordinator_ids_compatible(
                            meta.coordinator_id.as_deref(),
                            Some(coordinator_id),
                        ))
                {
                    return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
                }
            }

            header.lease_holder = restored_writer;
            header.lease_epoch = LeaseEpoch::new(restored_epoch);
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
                       AND move_state = 'Active'
                       AND move_tx_id IS NULL
                       AND lease_valid = 1
                       AND lease_epoch = ?5
                       AND lease_epoch < ?3",
                    params![
                        updated_header_json,
                        u64_to_i64(restored_writer.as_u64(), "lease_holder")?,
                        u64_to_i64(restored_epoch, "lease_epoch")?,
                        session_id_i64,
                        obs_epoch_i64
                    ],
                )
                .map_err(sqlite_err)?;
            if changed != 1 {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }

            if let Some(meta) = meta_opt {
                upsert_node_move_meta_tx(
                    &tx,
                    &NodeMoveMetaWrite {
                        session_id_i64,
                        local_node_id: meta.local_node_id,
                        role: NodeRole::Source,
                        active_tx_id: None,
                        peer_node_id: None,
                        snapshot_revision: meta.snapshot_revision,
                        snapshot_digest_hex: &meta.snapshot_digest_hex,
                        blob_scope_grants: None,
                        coordinator_id: None,
                    },
                )?;
            }
            record_node_tx_outcome_tx(
                &tx,
                session_id,
                coordinator_id,
                tx_id,
                RecordedTxOutcome::Aborted,
            )?;

            tx.commit().map_err(sqlite_err)?;
            Ok(header)
        }
        _ => Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        )),
    }
}
