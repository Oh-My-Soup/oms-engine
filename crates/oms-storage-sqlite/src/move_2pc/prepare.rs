//! Phase 1: freeze the source and stage the snapshot on the destination.

use std::collections::HashSet;

use oms_contracts::{LeaseEpoch, SessionHeader, SessionId};
use oms_move_kernel::{
    CoordinatorDecision, DestNodeState, LeaseEpoch as KernelLeaseEpoch, Move2pcMachine,
    MoveKernelError, MoveTxId, NodeId, NodeMoveMode, SessionRev, SourceNodeState, WriterId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{
    bundle::{
        PreparedDestMove, PreparedSourceMove, SessionMoveBundle, SnapshotVersion,
        blob_scope_grants_from_blobs, parse_and_verify_declared_bundle_digest,
        verify_bundle_blob_integrity,
    },
    coordinator::TwoPhaseMoveCoordinator,
    error::SessionMoveError,
    kernel_view::{build_pending_p1_machine, ensure_lease_epoch, ensure_machine_inv},
    node_state::{
        NodeMoveMetaWrite, NodeRole, bind_node_meta_coordinator_if_missing_tx,
        check_tx_not_completed_or_superseded_conn, coordinator_ids_compatible,
        load_node_move_meta_conn, upsert_node_move_meta_tx,
    },
    snapshot::{
        BundleExportContext, compute_session_snapshot_from_conn, export_session_move_bundle_conn,
        has_outdated_snapshot_digest, purge_session_rows_tx, stage_execution_journal_tx,
        stage_injection_receipts_tx, stage_replay_state_tx, stage_retention_outbox_tx,
        stage_session_lifecycle_metadata_tx, stage_session_notes_tx, stage_transcript_arena_tx,
    },
};
use crate::{
    schema::{
        MoveState, context_blob_scope, i64_to_u64, session_blob_scope, sqlite_err, u64_to_i64,
        validate_session_uuid,
    },
    session_rows::MAX_IMPORTED_ROW_NUMBER,
    store::{
        SqliteSessionStore, ensure_session_not_deleted_for_move_in_tx, persist_verified_blob_tx,
        verify_blob_persisted_tx,
    },
};

impl SqliteSessionStore {
    /// Delegate to [`prepare_source_move_out`] on `self`.
    pub fn prepare_source_move_out(
        &self,
        tx_id: MoveTxId,
        session_id: SessionId,
        source_node_id: NodeId,
        dest_node_id: NodeId,
    ) -> Result<PreparedSourceMove, SessionMoveError> {
        prepare_source_move_out(self, tx_id, session_id, source_node_id, dest_node_id)
    }

    /// Delegate to [`prepare_dest_move_in`] on `self`.
    pub fn prepare_dest_move_in(
        &self,
        tx_id: MoveTxId,
        bundle: &SessionMoveBundle,
    ) -> Result<PreparedDestMove, SessionMoveError> {
        prepare_dest_move_in(self, tx_id, bundle)
    }
}

type SourceSessionRow = (
    String,
    Option<String>,
    i64,
    i64,
    i64,
    i64,
    String,
    Option<i64>,
);

/// Phase 1a (`Prepare Source`): inside `BEGIN IMMEDIATE` on `source`, drive
/// [`Move2pcMachine::init_move`] + [`Move2pcMachine::prepare_source`], transition
/// `sessions.move_state = 'PreparingMove'`, invalidate `lease_valid = 0`, monotonically bump
/// `lease_epoch`, and export a frozen [`SessionMoveBundle`] + [`PayloadDigest256`].
///
/// Idempotent on retry when `source` is already `PreparingMove` for `(tx_id, source_node_id, dest_node_id)`.
///
/// [`PayloadDigest256`]: oms_move_kernel::PayloadDigest256
pub fn prepare_source_move_out(
    source: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
) -> Result<PreparedSourceMove, SessionMoveError> {
    freeze_source(
        source,
        tx_id,
        session_id,
        source_node_id,
        dest_node_id,
        None,
        None,
    )
}

/// Do the work of [`prepare_source_move_out`].
///
/// With `expected_epoch`, the source must still have this lease epoch. Every move raises it, so
/// the caller can rely on what it read together with the epoch.
pub(super) fn freeze_source(
    source: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
    expected_epoch: Option<u64>,
    coordinator_id: Option<&str>,
) -> Result<PreparedSourceMove, SessionMoveError> {
    if source_node_id.as_u64() == 0 || dest_node_id.as_u64() == 0 {
        return Err(SessionMoveError::InvalidBundle(
            "source_node_id and dest_node_id must be >= 1".to_owned(),
        ));
    }

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut conn = source.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row: Option<SourceSessionRow> = tx
        .query_row(
            "SELECT header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state, move_tx_id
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
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((
        header_json,
        _title,
        rev_i64,
        holder_i64,
        epoch_i64,
        lease_valid,
        move_state_str,
        move_tx_id_opt,
    )) = row
    else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };

    let observed_rev = i64_to_u64(rev_i64, "revision")?;
    let observed_holder = i64_to_u64(holder_i64, "lease_holder")?;
    let observed_epoch = i64_to_u64(epoch_i64, "lease_epoch")?;
    if let Some(expected) = expected_epoch.filter(|&expected| expected != observed_epoch) {
        return Err(SessionMoveError::StaleLeaseFence {
            session_id,
            reason: format!(
                "the session changed while the move started (lease epoch {expected}, now {observed_epoch})"
            ),
        });
    }
    let move_state = MoveState::from_db_str(&move_state_str)?;
    let obs_move_tx_id = match move_tx_id_opt {
        Some(stored_tx_id) => Some(i64_to_u64(stored_tx_id, "move_tx_id")?),
        None => None,
    };
    let existing_meta = load_node_move_meta_conn(&tx, session_id_i64)?;

    // Idempotent retry branch: already `PreparingMove` on `source` for the exact same `tx_id`.
    if move_state == MoveState::PreparingMove {
        let meta = existing_meta.ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
        if meta.role != NodeRole::Source
            || meta.local_node_id != source_node_id.as_u64()
            || meta.active_tx_id != Some(tx_id.as_u64())
            || meta.peer_node_id != Some(dest_node_id.as_u64())
            || (obs_move_tx_id.is_some() && obs_move_tx_id != Some(tx_id.as_u64()))
            || !coordinator_ids_compatible(meta.coordinator_id.as_deref(), coordinator_id)
        {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        if let Some(cid) = coordinator_id {
            bind_node_meta_coordinator_if_missing_tx(&tx, session_id_i64, cid)?;
        }

        let mut machine = build_pending_p1_machine(
            tx_id,
            source_node_id,
            dest_node_id,
            observed_rev,
            meta.snapshot_digest,
            observed_holder,
            observed_epoch,
            0,
        )?;
        ensure_machine_inv(&machine)?;
        let idemp_epoch = machine.prepare_source().map_err(|error| {
            SessionMoveError::from_kernel_err(
                error,
                Some(tx_id.as_u64()),
                Some(session_id),
                Some(move_state),
            )
        })?;
        ensure_machine_inv(&machine)?;
        ensure_lease_epoch(session_id, observed_epoch, idemp_epoch)?;

        let pre_prepare_epoch = observed_epoch.saturating_sub(1).max(1);
        let export_context = BundleExportContext {
            tx_id,
            source_node_id,
            dest_node_id,
            source_pre_prepare_epoch: pre_prepare_epoch,
        };
        let bundle = export_session_move_bundle_conn(
            &tx,
            session_id,
            &export_context,
            meta.blob_scope_grants.as_ref(),
        )?;
        if bundle.snapshot_digest() != meta.snapshot_digest {
            if bundle.has_outdated_digest(&meta.snapshot_digest)? {
                return Err(SessionMoveError::OutdatedSnapshot(session_id));
            }
            return Err(SessionMoveError::DigestMismatch {
                context: format!("frozen source re-export for session {session_id}"),
                expected: meta.snapshot_digest_hex,
                actual: bundle.snapshot_digest_hex,
            });
        }

        tx.commit().map_err(sqlite_err)?;
        return Ok(PreparedSourceMove {
            tx_id: tx_id.as_u64(),
            session_id,
            source_node_id: source_node_id.as_u64(),
            dest_node_id: dest_node_id.as_u64(),
            frozen_revision: observed_rev,
            source_lease_epoch: LeaseEpoch::new(idemp_epoch.as_u64()),
            snapshot_digest_bytes: bundle.snapshot_digest_bytes,
            snapshot_digest_hex: bundle.snapshot_digest_hex.clone(),
            bundle,
        });
    }

    if move_state == MoveState::MovedOut {
        if let Some(meta) = &existing_meta {
            if coordinator_ids_compatible(meta.coordinator_id.as_deref(), coordinator_id)
                && meta.active_tx_id == Some(tx_id.as_u64())
            {
                return Err(SessionMoveError::CommitAlreadyDecided {
                    tx_id: tx_id.as_u64(),
                });
            }
        }
    }

    // If this replica was previously an inbound destination that committed `Active`, verify
    // `DestNodeState::into_active_source()` promotion cleanly via the Verus kernel!
    if move_state == MoveState::Active {
        if let Some(meta) = &existing_meta {
            if meta.local_node_id != source_node_id.as_u64() {
                return Err(SessionMoveError::InvalidBundle(format!(
                    "source node_id mismatch for session {session_id}: recorded {}, requested {}",
                    meta.local_node_id,
                    source_node_id.as_u64()
                )));
            }
            if meta.role == NodeRole::Destination && lease_valid == 1 {
                let committed_dst = DestNodeState {
                    node_id: source_node_id,
                    mode: NodeMoveMode::Active,
                    rev: SessionRev::new(observed_rev),
                    snapshot_digest: meta.snapshot_digest,
                    lease_holder: WriterId::new(observed_holder),
                    lease_epoch: KernelLeaseEpoch::new(observed_epoch),
                    lease_valid: true,
                    active_tx: meta.active_tx_id.map(MoveTxId::new),
                    source_node: meta.peer_node_id.map(NodeId::new),
                };
                let promoted = committed_dst.into_active_source().map_err(|error| {
                    SessionMoveError::from_kernel_err(
                        error,
                        Some(tx_id.as_u64()),
                        Some(session_id),
                        Some(move_state),
                    )
                })?;
                if promoted.mode != NodeMoveMode::Active {
                    return Err(SessionMoveError::Kernel(MoveKernelError::SourceNotActive));
                }
            }
        }
    }

    let export_context = BundleExportContext {
        tx_id,
        source_node_id,
        dest_node_id,
        source_pre_prepare_epoch: observed_epoch,
    };
    let mut bundle = export_session_move_bundle_conn(&tx, session_id, &export_context, None)?;
    let snapshot_digest = bundle.snapshot_digest();
    let blob_scope_grants = blob_scope_grants_from_blobs(&bundle.blobs);

    let existing_active_tx = match &existing_meta {
        Some(meta) if meta.role == NodeRole::Source => meta.active_tx_id.map(MoveTxId::new),
        _ => None,
    };

    let src_state = SourceNodeState {
        node_id: source_node_id,
        mode: move_state.to_kernel_node_mode(),
        rev: SessionRev::new(observed_rev),
        snapshot_digest,
        lease_holder: WriterId::new(observed_holder),
        lease_epoch: KernelLeaseEpoch::new(observed_epoch),
        lease_valid: move_state.permits_mutation() && lease_valid == 1,
        active_tx: existing_active_tx,
        target_dest: None,
    };

    let mut machine =
        Move2pcMachine::init_move(tx_id, src_state, dest_node_id, KernelLeaseEpoch::new(0))
            .map_err(|error| {
                SessionMoveError::from_kernel_err(
                    error,
                    Some(tx_id.as_u64()),
                    Some(session_id),
                    Some(move_state),
                )
            })?;
    ensure_machine_inv(&machine)?;

    let bumped_epoch = machine.prepare_source().map_err(|error| {
        SessionMoveError::from_kernel_err(
            error,
            Some(tx_id.as_u64()),
            Some(session_id),
            Some(move_state),
        )
    })?;
    ensure_machine_inv(&machine)?;

    let mut updated_header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    updated_header.revision = observed_rev;
    updated_header.lease_epoch = LeaseEpoch::new(bumped_epoch.as_u64());
    let updated_header_json = serde_json::to_string(&updated_header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;
    bundle.header = updated_header;
    let bumped_epoch_i64 = u64_to_i64(bumped_epoch.as_u64(), "lease_epoch")?;
    let tx_id_i64 = u64_to_i64(tx_id.as_u64(), "move_tx_id")?;

    let changed = tx
        .execute(
            "UPDATE sessions
             SET header_json = ?1,
                 lease_epoch = ?2,
                 lease_valid = 0,
                 move_state = 'PreparingMove',
                 move_tx_id = ?3
             WHERE session_id = ?4 AND move_state = 'Active'",
            params![
                updated_header_json,
                bumped_epoch_i64,
                tx_id_i64,
                session_id_i64
            ],
        )
        .map_err(sqlite_err)?;
    if changed != 1 {
        return Err(SessionMoveError::Kernel(MoveKernelError::SourceNotActive));
    }

    upsert_node_move_meta_tx(
        &tx,
        &NodeMoveMetaWrite {
            session_id_i64,
            local_node_id: source_node_id.as_u64(),
            role: NodeRole::Source,
            active_tx_id: Some(tx_id.as_u64()),
            peer_node_id: Some(dest_node_id.as_u64()),
            snapshot_revision: observed_rev,
            snapshot_digest_hex: &bundle.snapshot_digest_hex,
            blob_scope_grants: Some(&blob_scope_grants),
            coordinator_id,
        },
    )?;

    tx.commit().map_err(sqlite_err)?;

    Ok(PreparedSourceMove {
        tx_id: tx_id.as_u64(),
        session_id,
        source_node_id: source_node_id.as_u64(),
        dest_node_id: dest_node_id.as_u64(),
        frozen_revision: observed_rev,
        source_lease_epoch: LeaseEpoch::new(bumped_epoch.as_u64()),
        snapshot_digest_bytes: bundle.snapshot_digest_bytes,
        snapshot_digest_hex: bundle.snapshot_digest_hex.clone(),
        bundle,
    })
}

/// Same as [`prepare_dest_move_in`], after first verifying against `coordinator` that `tx_id`
/// has not already been decided (`Commit` or `Abort`) or superseded by a newer committed move.
pub(super) fn prepare_dest_move_in_checked(
    coordinator: &TwoPhaseMoveCoordinator,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    bundle: &SessionMoveBundle,
) -> Result<PreparedDestMove, SessionMoveError> {
    coordinator.validate_tx_for_dest_prepare(
        tx_id,
        bundle.header.session_id,
        bundle.source_node_id,
        bundle.dest_node_id,
    )?;
    prepare_dest_move_in_inner(dest, tx_id, bundle, Some(coordinator.coordinator_id()))
}

/// Phase 1b (`Prepare Destination`): inside `BEGIN IMMEDIATE` on `dest`, verify & persist every
/// referenced blob's SHA-256 first (RFC-0001 §4.4 Slot 4), stage all session tables under
/// `sessions.move_state = 'PreparedInbound'` and `lease_valid = 0` (mutations strictly blocked),
/// recompute `staged_digest` directly from the staged SQLite rows, verify
/// `staged_digest == bundle.snapshot_digest`, and drive [`Move2pcMachine::prepare_dest`].
///
/// Idempotent on retry with identical `(tx_id, bundle)`.
pub fn prepare_dest_move_in(
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    bundle: &SessionMoveBundle,
) -> Result<PreparedDestMove, SessionMoveError> {
    prepare_dest_move_in_inner(dest, tx_id, bundle, None)
}

fn prepare_dest_move_in_inner(
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    bundle: &SessionMoveBundle,
    coordinator_id: Option<&str>,
) -> Result<PreparedDestMove, SessionMoveError> {
    if tx_id.as_u64() == 0 || bundle.tx_id != tx_id.as_u64() {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    if bundle.source_node_id == 0 || bundle.dest_node_id == 0 {
        return Err(SessionMoveError::InvalidBundle(
            "source_node_id and dest_node_id must be >= 1".to_owned(),
        ));
    }
    let source_node_id = NodeId::new(bundle.source_node_id);
    let dest_node_id = NodeId::new(bundle.dest_node_id);
    if source_node_id == dest_node_id {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::DistinctNodesRequired,
        ));
    }

    let expected_digest = parse_and_verify_declared_bundle_digest(bundle)?;
    let session_id = bundle.header.session_id;
    if session_id.as_u64() == 0 || bundle.header.active_branch_id.as_u64() == 0 {
        return Err(SessionMoveError::InvalidBundle(
            "session_id and active_branch_id must be >= 1".to_owned(),
        ));
    }

    for (field, id) in [
        ("session_id", session_id.as_u64()),
        ("lease_holder", bundle.header.lease_holder.as_u64()),
    ] {
        if id > MAX_IMPORTED_ROW_NUMBER.unsigned_abs() {
            return Err(SessionMoveError::InvalidBundle(format!(
                "{field} {id} is too large, because new IDs are higher than all existing ones"
            )));
        }
    }

    if let Some(ref uuid) = bundle.session_uuid {
        let normalized = validate_session_uuid(uuid)?;
        if normalized != *uuid {
            return Err(SessionMoveError::InvalidBundle(format!(
                "bundle session_uuid `{uuid}` must use canonical lowercase format `{normalized}`"
            )));
        }
    }

    let sess_scope = session_blob_scope(session_id);
    let ctx_scope = context_blob_scope(&bundle.header.context_scope);

    // Pre-verify every blob's uniqueness, SHA-256, and scope authorization before touching SQLite rows!
    let mut seen_blob_refs: HashSet<&str> = HashSet::with_capacity(bundle.blobs.len());
    for blob in &bundle.blobs {
        if !seen_blob_refs.insert(blob.blob_ref.as_str()) {
            return Err(SessionMoveError::InvalidBundle(format!(
                "duplicate blob `{}` in move bundle",
                blob.blob_ref
            )));
        }
        verify_bundle_blob_integrity(blob, &sess_scope, &ctx_scope)?;
    }

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut conn = dest.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    check_tx_not_completed_or_superseded_conn(&tx, session_id, tx_id, coordinator_id)?;
    ensure_session_not_deleted_for_move_in_tx(&tx, session_id)?;

    let existing_session: Option<(i64, i64, i64, String)> = tx
        .query_row(
            "SELECT revision, lease_holder, lease_epoch, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let existing_meta = load_node_move_meta_conn(&tx, session_id_i64)?;

    let mut initial_dest_epoch: u64 = 0;

    if let Some((obs_rev_i64, obs_holder_i64, obs_epoch_i64, obs_move_state_str)) = existing_session
    {
        let obs_rev = i64_to_u64(obs_rev_i64, "revision")?;
        let obs_holder = i64_to_u64(obs_holder_i64, "lease_holder")?;
        let obs_epoch = i64_to_u64(obs_epoch_i64, "lease_epoch")?;
        let obs_move_state = MoveState::from_db_str(&obs_move_state_str)?;

        match obs_move_state {
            MoveState::PreparedInbound => {
                let meta =
                    existing_meta.ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
                if meta.role != NodeRole::Destination
                    || meta.local_node_id != dest_node_id.as_u64()
                    || meta.active_tx_id != Some(tx_id.as_u64())
                    || meta.peer_node_id != Some(source_node_id.as_u64())
                    || !coordinator_ids_compatible(meta.coordinator_id.as_deref(), coordinator_id)
                {
                    return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
                }
                if let Some(cid) = coordinator_id {
                    bind_node_meta_coordinator_if_missing_tx(&tx, session_id_i64, cid)?;
                }

                // Recompute both currently staged SQLite digest AND incoming retry bundle digest!
                let (staged_rev, staged_digest) = compute_session_snapshot_from_conn(
                    &tx,
                    session_id,
                    SnapshotVersion::CURRENT,
                    meta.blob_scope_grants.as_ref(),
                )?;
                if staged_digest != meta.snapshot_digest
                    && has_outdated_snapshot_digest(
                        &tx,
                        session_id,
                        &meta.snapshot_digest,
                        meta.blob_scope_grants.as_ref(),
                    )?
                {
                    return Err(SessionMoveError::OutdatedSnapshot(session_id));
                }
                if expected_digest != meta.snapshot_digest {
                    return Err(SessionMoveError::DigestMismatch {
                        context: format!(
                            "idempotent prepare_dest declared digest mismatch for session {session_id}"
                        ),
                        expected: meta.snapshot_digest_hex,
                        actual: hex::encode(expected_digest.as_bytes()),
                    });
                }
                let incoming_digest = bundle.compute_canonical_digest()?;
                let source_epoch = bundle
                    .source_pre_prepare_epoch
                    .checked_add(1)
                    .ok_or(SessionMoveError::Kernel(MoveKernelError::CounterOverflow))?;

                let mut machine = Move2pcMachine {
                    tx_id,
                    expected_rev: SessionRev::new(meta.snapshot_revision),
                    expected_digest: meta.snapshot_digest,
                    decision: CoordinatorDecision::Pending,
                    source: SourceNodeState {
                        node_id: source_node_id,
                        mode: NodeMoveMode::PreparingMove,
                        rev: SessionRev::new(meta.snapshot_revision),
                        snapshot_digest: meta.snapshot_digest,
                        lease_holder: WriterId::new(bundle.header.lease_holder.as_u64()),
                        lease_epoch: KernelLeaseEpoch::new(source_epoch),
                        lease_valid: false,
                        active_tx: Some(tx_id),
                        target_dest: Some(dest_node_id),
                    },
                    dest: DestNodeState {
                        node_id: dest_node_id,
                        mode: NodeMoveMode::PreparedInbound,
                        rev: SessionRev::new(staged_rev),
                        snapshot_digest: staged_digest,
                        lease_holder: WriterId::new(obs_holder),
                        lease_epoch: KernelLeaseEpoch::new(obs_epoch),
                        lease_valid: false,
                        active_tx: Some(tx_id),
                        source_node: Some(source_node_id),
                    },
                };
                ensure_machine_inv(&machine)?;
                let idemp_dest_epoch = machine
                    .prepare_dest(SessionRev::new(bundle.header.revision), incoming_digest)
                    .map_err(|error| match error {
                        MoveKernelError::DigestMismatch => SessionMoveError::DigestMismatch {
                            context: format!("idempotent prepare_dest for session {session_id}"),
                            expected: meta.snapshot_digest_hex.clone(),
                            actual: hex::encode(incoming_digest.as_bytes()),
                        },
                        MoveKernelError::RevisionMismatch => SessionMoveError::RevisionMismatch {
                            session_id,
                            expected: meta.snapshot_revision,
                            observed: bundle.header.revision,
                        },
                        other => SessionMoveError::from_kernel_err(
                            other,
                            Some(tx_id.as_u64()),
                            Some(session_id),
                            Some(obs_move_state),
                        ),
                    })?;
                ensure_machine_inv(&machine)?;
                ensure_lease_epoch(session_id, obs_epoch, idemp_dest_epoch)?;
                if staged_rev != obs_rev {
                    return Err(SessionMoveError::RevisionMismatch {
                        session_id,
                        expected: obs_rev,
                        observed: staged_rev,
                    });
                }

                tx.commit().map_err(sqlite_err)?;
                return Ok(PreparedDestMove {
                    tx_id: tx_id.as_u64(),
                    session_id,
                    source_node_id: source_node_id.as_u64(),
                    dest_node_id: dest_node_id.as_u64(),
                    staged_revision: staged_rev,
                    dest_lease_epoch: LeaseEpoch::new(idemp_dest_epoch.as_u64()),
                    snapshot_digest_bytes: *staged_digest.as_bytes(),
                    snapshot_digest_hex: hex::encode(staged_digest.as_bytes()),
                });
            }
            MoveState::AbortedInbound => {
                if let Some(meta) = &existing_meta {
                    if coordinator_ids_compatible(meta.coordinator_id.as_deref(), coordinator_id)
                        && meta.active_tx_id == Some(tx_id.as_u64())
                    {
                        return Err(SessionMoveError::AbortAlreadyDecided {
                            tx_id: tx_id.as_u64(),
                        });
                    }
                }
                initial_dest_epoch = obs_epoch;
                purge_session_rows_tx(&tx, session_id)?;
            }
            MoveState::MovedOut => {
                if let Some(meta) = &existing_meta {
                    let is_replay = match (meta.coordinator_id.as_deref(), coordinator_id) {
                        (Some(recorded), Some(expected)) => {
                            recorded == expected
                                && meta
                                    .active_tx_id
                                    .is_some_and(|moved_tx| tx_id.as_u64() <= moved_tx)
                        }
                        // A legacy row without a coordinator ID cannot establish cross-coordinator
                        // transaction ordering; only refuse the exact same transaction ID.
                        (None, _) | (_, None) => meta.active_tx_id == Some(tx_id.as_u64()),
                    };
                    if is_replay {
                        return Err(SessionMoveError::CommitAlreadyDecided {
                            tx_id: tx_id.as_u64(),
                        });
                    }
                }
                initial_dest_epoch = obs_epoch;
                purge_session_rows_tx(&tx, session_id)?;
            }
            MoveState::Active => {
                if let Some(meta) = &existing_meta {
                    if meta.role == NodeRole::Destination
                        && coordinator_ids_compatible(
                            meta.coordinator_id.as_deref(),
                            coordinator_id,
                        )
                        && meta.active_tx_id == Some(tx_id.as_u64())
                    {
                        return Err(SessionMoveError::CommitAlreadyDecided {
                            tx_id: tx_id.as_u64(),
                        });
                    }
                }
                return Err(SessionMoveError::SessionAlreadyExistsOnDest(session_id));
            }
            MoveState::Frozen | MoveState::PreparingMove => {
                return Err(SessionMoveError::SessionAlreadyExistsOnDest(session_id));
            }
        }
    }

    // Verify the incoming bundle's canonical digest (including every blob's intrinsic scope grants)
    // before writing any blobs or session rows to destination SQLite!
    let incoming_digest = bundle.compute_canonical_digest()?;
    if incoming_digest != expected_digest {
        if bundle.has_outdated_digest(&expected_digest)? {
            return Err(SessionMoveError::OutdatedSnapshot(session_id));
        }
        return Err(SessionMoveError::DigestMismatch {
            context: format!("incoming destination bundle for session {session_id}"),
            expected: hex::encode(expected_digest.as_bytes()),
            actual: hex::encode(incoming_digest.as_bytes()),
        });
    }

    // Build `Move2pcMachine` in verified `p1` (`source = PreparingMove`, `dest = Unallocated`)!
    let pre_src = SourceNodeState::new_active(
        source_node_id,
        SessionRev::new(bundle.header.revision),
        expected_digest,
        WriterId::new(bundle.header.lease_holder.as_u64()),
        KernelLeaseEpoch::new(bundle.source_pre_prepare_epoch.max(1)),
    );
    let mut machine = Move2pcMachine::init_move(
        tx_id,
        pre_src,
        dest_node_id,
        KernelLeaseEpoch::new(initial_dest_epoch),
    )
    .map_err(|error| {
        SessionMoveError::from_kernel_err(error, Some(tx_id.as_u64()), Some(session_id), None)
    })?;
    ensure_machine_inv(&machine)?;
    machine.prepare_source().map_err(|error| {
        SessionMoveError::from_kernel_err(error, Some(tx_id.as_u64()), Some(session_id), None)
    })?;
    ensure_machine_inv(&machine)?;

    // 1. RFC-0001 §4.4 Slot 4: Persist & SHA-256-verify every referenced blob BEFORE staging rows!
    for blob in &bundle.blobs {
        for scope in &blob.scopes {
            persist_verified_blob_tx(&tx, &blob.blob_ref, scope, &blob.bytes, &blob.sha256_hex)?;
        }
        verify_blob_persisted_tx(&tx, &blob.blob_ref, &blob.sha256_hex)?;
    }

    // 2. Stage session header (`move_state = 'PreparedInbound'`, `lease_valid = 0`) + all tables!
    let tentative_dest_epoch = initial_dest_epoch
        .checked_add(1)
        .ok_or(SessionMoveError::Kernel(MoveKernelError::CounterOverflow))?;
    let mut staged_header = bundle.header.clone();
    staged_header.lease_epoch = LeaseEpoch::new(tentative_dest_epoch);
    let staged_header_json = serde_json::to_string(&staged_header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;

    tx.execute(
        "INSERT INTO sessions
            (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid,
             move_state, move_tx_id, pinned, session_uuid)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 'PreparedInbound', ?7, ?8, ?9)",
        params![
            session_id_i64,
            staged_header_json,
            bundle.title.as_deref(),
            u64_to_i64(bundle.header.revision, "revision")?,
            u64_to_i64(bundle.header.lease_holder.as_u64(), "lease_holder")?,
            u64_to_i64(tentative_dest_epoch, "lease_epoch")?,
            u64_to_i64(tx_id.as_u64(), "move_tx_id")?,
            i64::from(bundle.pinned),
            bundle.session_uuid.as_deref(),
        ],
    )
    .map_err(|err| match &err {
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            SdkError::FenceConflict(format!(
                "staged session {session_id} violates uniqueness constraint: {err}"
            ))
        }
        _ => sqlite_err(err),
    })?;

    stage_transcript_arena_tx(&tx, session_id, &bundle.transcript_arena)?;
    stage_execution_journal_tx(&tx, session_id, &bundle.execution_journal)?;
    stage_injection_receipts_tx(&tx, session_id, &bundle.injection_receipts)?;
    stage_retention_outbox_tx(
        &tx,
        session_id,
        &bundle.retention_outbox,
        &bundle.retention_scopes,
    )?;
    stage_replay_state_tx(
        &tx,
        session_id,
        &bundle.replay_attachments,
        bundle.id_counters,
    )?;
    stage_session_notes_tx(&tx, session_id, &bundle.session_notes)?;
    stage_session_lifecycle_metadata_tx(
        &tx,
        session_id,
        &bundle.branch_metadata,
        &bundle.entry_labels,
        &bundle.checkpoints,
        &bundle.reset_boundaries,
    )?;

    let bundle_grants = blob_scope_grants_from_blobs(&bundle.blobs);

    // 3. Recompute `(staged_rev, staged_digest)` directly from the staged SQLite rows on `dest`
    //    (excluding ambient destination-only blob scopes from unrelated sessions) and drive
    //    `Move2pcMachine::prepare_dest`! Any 1-byte mismatch aborts & rolls back `tx`!
    let (staged_rev, staged_digest) = compute_session_snapshot_from_conn(
        &tx,
        session_id,
        SnapshotVersion::CURRENT,
        Some(&bundle_grants),
    )?;
    let dest_epoch = machine
        .prepare_dest(SessionRev::new(staged_rev), staged_digest)
        .map_err(|error| match error {
            MoveKernelError::DigestMismatch
                if bundle
                    .has_outdated_digest(&expected_digest)
                    .unwrap_or(false) =>
            {
                SessionMoveError::OutdatedSnapshot(session_id)
            }
            MoveKernelError::DigestMismatch => SessionMoveError::DigestMismatch {
                context: format!("staged destination snapshot for session {session_id}"),
                expected: hex::encode(expected_digest.as_bytes()),
                actual: hex::encode(staged_digest.as_bytes()),
            },
            MoveKernelError::RevisionMismatch => SessionMoveError::RevisionMismatch {
                session_id,
                expected: bundle.header.revision,
                observed: staged_rev,
            },
            other => SessionMoveError::from_kernel_err(
                other,
                Some(tx_id.as_u64()),
                Some(session_id),
                Some(MoveState::PreparedInbound),
            ),
        })?;
    ensure_machine_inv(&machine)?;
    ensure_lease_epoch(session_id, tentative_dest_epoch, dest_epoch)?;

    let staged_digest_hex = hex::encode(staged_digest.as_bytes());
    upsert_node_move_meta_tx(
        &tx,
        &NodeMoveMetaWrite {
            session_id_i64,
            local_node_id: dest_node_id.as_u64(),
            role: NodeRole::Destination,
            active_tx_id: Some(tx_id.as_u64()),
            peer_node_id: Some(source_node_id.as_u64()),
            snapshot_revision: staged_rev,
            snapshot_digest_hex: &staged_digest_hex,
            blob_scope_grants: Some(&bundle_grants),
            coordinator_id,
        },
    )?;

    tx.commit().map_err(sqlite_err)?;

    Ok(PreparedDestMove {
        tx_id: tx_id.as_u64(),
        session_id,
        source_node_id: source_node_id.as_u64(),
        dest_node_id: dest_node_id.as_u64(),
        staged_revision: staged_rev,
        dest_lease_epoch: LeaseEpoch::new(dest_epoch.as_u64()),
        snapshot_digest_bytes: *staged_digest.as_bytes(),
        snapshot_digest_hex: staged_digest_hex,
    })
}
