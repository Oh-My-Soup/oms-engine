//! Complete moves, and recovery of a move that a crash interrupted.

use oms_contracts::{EngineId, LeaseEpoch, SessionHeader, SessionId};
use oms_move_kernel::{CoordinatorDecision, MoveKernelError, MoveTxId, NodeId, PayloadDigest256};
use oms_sdk::SdkError;

use super::{
    abort::abort_two_phase_move,
    commit::{commit_dest_move_in, finalize_source_moved_out},
    coordinator::TwoPhaseMoveCoordinator,
    error::SessionMoveError,
    node_state::{NodeRole, coordinator_ids_compatible, inspect_node_session_state},
    prepare::{freeze_source, prepare_dest_move_in_checked},
};
use crate::{schema::MoveState, store::SqliteSessionStore};

/// Summary report returned upon successful completion of a distributed 2PC session move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedSessionMoveReport {
    pub tx_id: u64,
    pub session_id: SessionId,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub committed_revision: u64,
    pub snapshot_digest: PayloadDigest256,
    pub snapshot_digest_hex: String,
    pub source_final_epoch: LeaseEpoch,
    pub staged_dest_prepare_epoch: LeaseEpoch,
    pub dest_active_epoch: LeaseEpoch,
    pub dest_lease_holder: EngineId,
    pub dest_header: SessionHeader,
    pub coordinator_decision: CoordinatorDecision,
}

/// Crash-recovery outcome returned by [`recover_two_phase_session_move`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveRecoveryOutcome {
    /// Coordinator had durably decided `Commit`; recovery idempotently rolled forward
    /// `dest -> Active` and `source -> MovedOut` with zero duplicate rows.
    RolledForwardCommit(CompletedSessionMoveReport),
    /// Coordinator had NOT decided `Commit` (`Pending` or `Abort`); recovery conservatively
    /// aborted inbound staging on `dest` (`AbortedInbound` / `lease_valid = 0`) and restored
    /// `source -> Active` with a monotonically bumped `lease_epoch`.
    AbortedBackToSource {
        tx_id: u64,
        session_id: SessionId,
        restored_source_header: SessionHeader,
        dest_move_state: Option<MoveState>,
    },
}

/// Execute a complete end-to-end distributed 2PC session move from `source` to `dest` across
/// `coordinator` (`prepare_source` -> `register_pending` -> `prepare_dest` -> `record_commit` ->
/// `commit_dest` -> `finalize_source_moved_out`).
///
/// `tx_id` must be new, reserved for exactly this move, or the one of an unfinished attempt at it.
/// Otherwise the call fails before it freezes the source. It also does if another process moves the
/// session at the same time.
#[expect(
    clippy::too_many_arguments,
    reason = "public API; the three stores and the move identities are independent inputs"
)]
pub fn execute_two_phase_session_move(
    coordinator: &TwoPhaseMoveCoordinator,
    source: &SqliteSessionStore,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
    new_dest_writer: EngineId,
) -> Result<CompletedSessionMoveReport, SessionMoveError> {
    let coordinator_id = coordinator.coordinator_id();
    let observed = inspect_node_session_state(source, session_id, false)?
        .ok_or(SessionMoveError::SessionNotFound(session_id))?;
    let source_is_frozen = observed.move_state == MoveState::PreparingMove
        && observed.move_tx_id == Some(tx_id.as_u64())
        && observed.move_meta.as_ref().is_some_and(|meta| {
            meta.role == NodeRole::Source
                && meta.active_tx_id == Some(tx_id.as_u64())
                && coordinator_ids_compatible(meta.coordinator_id.as_deref(), Some(coordinator_id))
        });
    // Recovery finds the frozen session through the coordinator, so the coordinator has to know
    // about it first.
    coordinator.claim_move_tx(
        tx_id,
        session_id,
        source_node_id,
        dest_node_id,
        source_is_frozen,
    )?;
    // The claim relied on the state above. If another process finished this move since, a freeze
    // under its ID could never be undone.
    let prepared_src = freeze_source(
        source,
        tx_id,
        session_id,
        source_node_id,
        dest_node_id,
        Some(observed.lease_epoch),
        Some(coordinator_id),
    )?;
    let registered = coordinator.register_pending_move(&prepared_src)?;
    let staged_dest_prepare_epoch = if registered.decision == CoordinatorDecision::Commit {
        // Coordinator already decided `Commit` for this unfinished move; skip re-preparing `dest`
        // and roll forward idempotently through commit and source finalization.
        let dest_pre_obs = inspect_node_session_state(dest, session_id, false)?;
        match &dest_pre_obs {
            Some(dest_obs) if dest_obs.move_state == MoveState::PreparedInbound => {
                LeaseEpoch::new(dest_obs.lease_epoch)
            }
            Some(dest_obs) => LeaseEpoch::new(dest_obs.lease_epoch.saturating_sub(1).max(1)),
            None => LeaseEpoch::new(registered.dest_lease_epoch.max(1)),
        }
    } else {
        prepare_dest_move_in_checked(coordinator, dest, tx_id, &prepared_src.bundle)?
            .dest_lease_epoch
    };
    let coord_rec =
        coordinator.record_commit_decision(source, dest, tx_id, session_id, new_dest_writer)?;
    let dest_header = commit_dest_move_in(coordinator, dest, tx_id, session_id, new_dest_writer)?;
    finalize_source_moved_out(coordinator, source, dest, tx_id, session_id)?;

    Ok(CompletedSessionMoveReport {
        tx_id: tx_id.as_u64(),
        session_id,
        source_node_id: source_node_id.as_u64(),
        dest_node_id: dest_node_id.as_u64(),
        committed_revision: dest_header.revision,
        snapshot_digest: prepared_src.snapshot_digest(),
        snapshot_digest_hex: prepared_src.snapshot_digest_hex,
        source_final_epoch: prepared_src.source_lease_epoch,
        staged_dest_prepare_epoch,
        dest_active_epoch: dest_header.lease_epoch,
        dest_lease_holder: dest_header.lease_holder,
        dest_header,
        coordinator_decision: coord_rec.decision,
    })
}

/// Reconcile a mid-move crash for `tx_id`:
/// - If `coordinator` durably recorded `CoordinatorDecision::Commit`, idempotently rolls forward
///   `dest -> Active` and `source -> MovedOut` with zero duplicate rows.
/// - If `coordinator` was still `Pending` (or not yet written) or `Abort`, conservatively aborts
///   inbound staging on `dest` (`AbortedInbound` / `lease_valid = 0`) and restores
///   `source -> Active` with a strictly higher `lease_epoch` fencing pre-move writers.
pub fn recover_two_phase_session_move(
    coordinator: &TwoPhaseMoveCoordinator,
    source: &SqliteSessionStore,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    fallback_restored_source_writer: EngineId,
) -> Result<MoveRecoveryOutcome, SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    if let Some(coord_rec) = coordinator.load_transaction(tx_id)? {
        if coord_rec.decision == CoordinatorDecision::Commit {
            let new_dest_writer = coord_rec.new_dest_writer.ok_or_else(|| {
                SessionMoveError::InvalidBundle(format!(
                    "committed coordinator tx {} missing new_dest_writer",
                    tx_id.as_u64()
                ))
            })?;
            let dest_pre_obs = inspect_node_session_state(dest, coord_rec.session_id, false)?;
            let staged_prepare_epoch = match &dest_pre_obs {
                Some(observed) if observed.move_state == MoveState::PreparedInbound => {
                    LeaseEpoch::new(observed.lease_epoch)
                }
                Some(observed) => LeaseEpoch::new(observed.lease_epoch.saturating_sub(1).max(1)),
                None => LeaseEpoch::new(coord_rec.dest_lease_epoch.max(1)),
            };

            let dest_header = commit_dest_move_in(
                coordinator,
                dest,
                tx_id,
                coord_rec.session_id,
                new_dest_writer,
            )?;
            finalize_source_moved_out(coordinator, source, dest, tx_id, coord_rec.session_id)?;

            let src_post = inspect_node_session_state(source, coord_rec.session_id, false)?;
            let source_final_epoch = LeaseEpoch::new(
                src_post
                    .map_or(coord_rec.source_lease_epoch, |observed| {
                        observed.lease_epoch
                    })
                    .max(1),
            );

            return Ok(MoveRecoveryOutcome::RolledForwardCommit(
                CompletedSessionMoveReport {
                    tx_id: tx_id.as_u64(),
                    session_id: coord_rec.session_id,
                    source_node_id: coord_rec.source_node_id,
                    dest_node_id: coord_rec.dest_node_id,
                    committed_revision: dest_header.revision,
                    snapshot_digest: coord_rec.snapshot_digest,
                    snapshot_digest_hex: coord_rec.snapshot_digest_hex,
                    source_final_epoch,
                    staged_dest_prepare_epoch: staged_prepare_epoch,
                    dest_active_epoch: dest_header.lease_epoch,
                    dest_lease_holder: dest_header.lease_holder,
                    dest_header,
                    coordinator_decision: CoordinatorDecision::Commit,
                },
            ));
        }
    }

    // Coordinator decision is `Pending` (or not yet logged) or `Abort` -> conservative abort!
    let effective_writer = coordinator
        .load_transaction(tx_id)?
        .and_then(|record| record.restored_writer)
        .unwrap_or(fallback_restored_source_writer);

    let restored_source_header =
        abort_two_phase_move(coordinator, source, dest, tx_id, effective_writer)?;
    let session_id = restored_source_header.session_id;
    let dest_move_state = match dest.move_state(session_id) {
        Ok(ms) => Some(ms),
        Err(SdkError::NotFound(_)) => None,
        Err(error) => return Err(SessionMoveError::Storage(error)),
    };

    Ok(MoveRecoveryOutcome::AbortedBackToSource {
        tx_id: tx_id.as_u64(),
        session_id,
        restored_source_header,
        dest_move_state,
    })
}

#[cfg(test)]
mod tests {
    use oms_contracts::{
        ArtifactDigest, BranchId, ContentDigest, DeliveryState, EffectId, ExecutionContextScope,
        InjectionReceipt, PromptRegion, StorageFence,
    };
    use rusqlite::params;
    use semver::Version;

    use super::*;
    use crate::{
        move_2pc::{
            bundle::{SessionMoveBundle, SnapshotVersion},
            prepare::{prepare_dest_move_in, prepare_source_move_out},
        },
        schema::blob_ref_for_digest,
        store::SessionIdCounters,
    };

    const TX_ID: MoveTxId = MoveTxId::new(1);
    const SOURCE_NODE: NodeId = NodeId::new(1);
    const DEST_NODE: NodeId = NodeId::new(2);
    const SESSION: SessionId = SessionId::new(7);
    const EFFECT: EffectId = EffectId::new(5);
    const SOURCE_WRITER: EngineId = EngineId::new(11);
    const DEST_WRITER: EngineId = EngineId::new(22);

    struct OldMove {
        coordinator: TwoPhaseMoveCoordinator,
        source: SqliteSessionStore,
        dest: SqliteSessionStore,
        bundle: SessionMoveBundle,
    }

    fn create_session(store: &SqliteSessionStore) -> SessionHeader {
        let branch_id = BranchId::new(1);
        let header = SessionHeader {
            session_id: SESSION,
            active_branch_id: branch_id,
            revision: 0,
            lease_holder: SOURCE_WRITER,
            lease_epoch: LeaseEpoch::new(1),
            context_scope: ExecutionContextScope::Session {
                session_id: SESSION,
                branch_id,
            },
            schema_version: Version::new(0, 1, 0),
            created_at_unix_ms: 1_700_100_000_000,
            updated_at_unix_ms: 1_700_100_000_000,
        };
        store
            .create_session(header.clone(), SOURCE_WRITER, header.lease_epoch)
            .unwrap();
        header
    }

    fn overwrite_recorded_digest(store: &SqliteSessionStore, digest_hex: &str) {
        let changed = store
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE session_move_node_state SET snapshot_digest_hex = ?1",
                params![digest_hex],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    impl OldMove {
        /// A move that a build with `version` digests prepared on the source and registered as
        /// `Pending`. The session has one receipt that is bound to [`EFFECT`].
        fn prepared_on_source(version: SnapshotVersion) -> Self {
            let source = SqliteSessionStore::open_in_memory().unwrap();
            let header = create_session(&source);
            let content = b"remembered";
            let digest = ContentDigest::sha256_of(content);
            source
                .store_frozen_receipt_for_effect(
                    &StorageFence {
                        session_id: SESSION,
                        branch_id: header.active_branch_id,
                        writer_id: SOURCE_WRITER,
                        expected_rev: 0,
                        expected_lease_epoch: header.lease_epoch,
                    },
                    &InjectionReceipt {
                        injection_id: "inj-old".to_owned(),
                        module_digest: ArtifactDigest::sha256_of(b"module"),
                        config_digest: ContentDigest::sha256_of(b"config"),
                        renderer_version: Version::new(0, 1, 0),
                        placement: PromptRegion::SessionStartMemory,
                        ordering_key: "02:0:oms-memory-local:inj-old".to_owned(),
                        rendered_content_ref: blob_ref_for_digest(&digest).unwrap(),
                        rendered_content_digest: digest,
                        visibility_scope: header.context_scope,
                        delivery_state: DeliveryState::Frozen,
                        delivered_at_unix_ms: None,
                    },
                    content,
                    Some(EFFECT),
                )
                .unwrap();

            let mut prepared =
                prepare_source_move_out(&source, TX_ID, SESSION, SOURCE_NODE, DEST_NODE).unwrap();
            if version == SnapshotVersion::V1 {
                for record in &mut prepared.bundle.injection_receipts {
                    record.provider_effect_id = None;
                }
            }
            if version < SnapshotVersion::V3 {
                prepared.bundle.id_counters = None;
            }
            if version < SnapshotVersion::V4 {
                prepared.bundle.pinned = false;
                prepared.bundle.session_uuid = None;
                prepared.bundle.branch_metadata.clear();
                prepared.bundle.entry_labels.clear();
                prepared.bundle.checkpoints.clear();
                prepared.bundle.reset_boundaries.clear();
            }
            if version < SnapshotVersion::V5 {
                prepared.bundle.session_notes.clear();
            }
            let old_digest = prepared.bundle.compute_digest(version).unwrap();
            let old_hex = hex::encode(old_digest.as_bytes());
            prepared.bundle.snapshot_digest_bytes = *old_digest.as_bytes();
            prepared.bundle.snapshot_digest_hex.clone_from(&old_hex);
            prepared.snapshot_digest_bytes = *old_digest.as_bytes();
            prepared.snapshot_digest_hex.clone_from(&old_hex);
            overwrite_recorded_digest(&source, &old_hex);

            let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
            coordinator.register_pending_move(&prepared).unwrap();
            Self {
                coordinator,
                source,
                dest: SqliteSessionStore::open_in_memory().unwrap(),
                bundle: prepared.bundle,
            }
        }

        /// Stage the rows on the destination as the older build did.
        fn stage_on_dest(&self) {
            let mut bundle = self.bundle.clone();
            bundle.id_counters = Some(SessionIdCounters::default());
            let digest = bundle.compute_canonical_digest().unwrap();
            bundle.snapshot_digest_bytes = *digest.as_bytes();
            bundle.snapshot_digest_hex = hex::encode(digest.as_bytes());
            prepare_dest_move_in(&self.dest, TX_ID, &bundle).unwrap();
            overwrite_recorded_digest(&self.dest, &self.bundle.snapshot_digest_hex);
        }
    }

    /// Another process can finish the same move, and move the session back, after this one read
    /// the session. A trigger on the claim of the ID changes the session at that moment.
    #[test]
    fn a_session_that_moved_since_it_was_read_is_not_frozen() {
        let dir = std::env::temp_dir().join(format!("oms-move-epoch-{}", std::process::id()));
        let source_path = dir.join("source.sqlite");
        let source = SqliteSessionStore::open(&source_path).unwrap();
        create_session(&source);
        let dest = SqliteSessionStore::open_in_memory().unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        {
            let conn = coordinator.lock_conn().unwrap();
            conn.execute(
                "ATTACH DATABASE ?1 AS source_node",
                params![source_path.to_str().unwrap()],
            )
            .unwrap();
            // Only a temporary trigger can change another database.
            conn.execute_batch(
                "CREATE TEMP TRIGGER moved_meanwhile AFTER INSERT ON move_2pc_transactions
                 BEGIN
                     UPDATE sessions SET lease_epoch = lease_epoch + 3;
                 END;",
            )
            .unwrap();
        }

        let refused = execute_two_phase_session_move(
            &coordinator,
            &source,
            &dest,
            TX_ID,
            SESSION,
            SOURCE_NODE,
            DEST_NODE,
            DEST_WRITER,
        );
        assert!(
            matches!(
                refused,
                Err(SessionMoveError::StaleLeaseFence {
                    session_id: SESSION,
                    ..
                })
            ),
            "{refused:?}"
        );
        assert_eq!(source.move_state(SESSION).unwrap(), MoveState::Active);

        drop((coordinator, source));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn move_prepared_by_older_build_fails_closed_and_can_be_aborted() {
        for version in SnapshotVersion::OUTDATED {
            check_outdated_move_is_refused_and_aborted(version);
        }
    }

    fn check_outdated_move_is_refused_and_aborted(version: SnapshotVersion) {
        let old = OldMove::prepared_on_source(version);

        let error = prepare_source_move_out(&old.source, TX_ID, SESSION, SOURCE_NODE, DEST_NODE)
            .unwrap_err();
        assert!(matches!(error, SessionMoveError::OutdatedSnapshot(SESSION)));
        assert!(error.to_string().contains("older version of OMS"));

        assert!(matches!(
            prepare_dest_move_in(&old.dest, TX_ID, &old.bundle),
            Err(SessionMoveError::OutdatedSnapshot(SESSION))
        ));
        assert!(matches!(
            old.dest.move_state(SESSION),
            Err(SdkError::NotFound(_))
        ));

        old.stage_on_dest();
        assert!(matches!(
            prepare_dest_move_in(&old.dest, TX_ID, &old.bundle),
            Err(SessionMoveError::OutdatedSnapshot(SESSION))
        ));
        assert!(matches!(
            old.coordinator.record_commit_decision(
                &old.source,
                &old.dest,
                TX_ID,
                SESSION,
                DEST_WRITER
            ),
            Err(SessionMoveError::OutdatedSnapshot(SESSION))
        ));

        abort_two_phase_move(
            &old.coordinator,
            &old.source,
            &old.dest,
            TX_ID,
            SOURCE_WRITER,
        )
        .unwrap();
        assert_eq!(old.source.move_state(SESSION).unwrap(), MoveState::Active);

        execute_two_phase_session_move(
            &old.coordinator,
            &old.source,
            &old.dest,
            MoveTxId::new(2),
            SESSION,
            SOURCE_NODE,
            DEST_NODE,
            DEST_WRITER,
        )
        .unwrap();
        assert_eq!(
            old.dest
                .load_receipts_for_effect(SESSION, EFFECT)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn commit_decided_by_older_build_rolls_forward() {
        for version in SnapshotVersion::OUTDATED {
            check_outdated_commit_rolls_forward(version);
        }
    }

    fn check_outdated_commit_rolls_forward(version: SnapshotVersion) {
        let old = OldMove::prepared_on_source(version);
        old.stage_on_dest();
        old.coordinator
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE move_2pc_transactions SET decision = 'Commit', new_dest_writer = ?1",
                params![i64::try_from(DEST_WRITER.as_u64()).unwrap()],
            )
            .unwrap();

        let outcome = recover_two_phase_session_move(
            &old.coordinator,
            &old.source,
            &old.dest,
            TX_ID,
            SOURCE_WRITER,
        )
        .unwrap();

        assert!(matches!(
            outcome,
            MoveRecoveryOutcome::RolledForwardCommit(_)
        ));
        assert_eq!(old.source.move_state(SESSION).unwrap(), MoveState::MovedOut);
        assert_eq!(old.dest.move_state(SESSION).unwrap(), MoveState::Active);
    }

    #[test]
    fn foreign_coordinator_cannot_hijack_or_abort_inflight_tx_with_same_number() {
        let source = SqliteSessionStore::open_in_memory().unwrap();
        let dest = SqliteSessionStore::open_in_memory().unwrap();
        let coord1 = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        let coord2 = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        assert_ne!(coord1.coordinator_id(), coord2.coordinator_id());

        create_session(&source);
        let tx_1 = coord1
            .reserve_next_move_tx(SESSION, SOURCE_NODE, DEST_NODE)
            .unwrap();
        assert_eq!(tx_1, MoveTxId::new(1));
        let prep_src = freeze_source(
            &source,
            tx_1,
            SESSION,
            SOURCE_NODE,
            DEST_NODE,
            None,
            Some(coord1.coordinator_id()),
        )
        .unwrap();
        coord1.register_pending_move(&prep_src).unwrap();
        prepare_dest_move_in_checked(&coord1, &dest, tx_1, &prep_src.bundle).unwrap();

        // Coordinator 2 also allocates tx_id = 1, but must not be able to commit, finalize,
        // execute, or abort Coordinator 1's in-flight move.
        let foreign_tx_1 = coord2
            .reserve_next_move_tx(SESSION, SOURCE_NODE, DEST_NODE)
            .unwrap();
        assert_eq!(foreign_tx_1, MoveTxId::new(1));

        assert!(matches!(
            coord2.record_commit_decision(&source, &dest, foreign_tx_1, SESSION, DEST_WRITER),
            Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch))
        ));
        assert!(matches!(
            execute_two_phase_session_move(
                &coord2,
                &source,
                &dest,
                foreign_tx_1,
                SESSION,
                SOURCE_NODE,
                DEST_NODE,
                DEST_WRITER,
            ),
            Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch))
        ));
        // Aborting Coordinator 2's unused Reserved tx_1 must leave Coordinator 1's prepared nodes
        // untouched, and a third coordinator without a row cannot find Coordinator 1's active tx.
        abort_two_phase_move(&coord2, &source, &dest, foreign_tx_1, SOURCE_WRITER).unwrap();
        let coord3 = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        assert!(matches!(
            abort_two_phase_move(&coord3, &source, &dest, tx_1, SOURCE_WRITER),
            Err(SessionMoveError::TransactionNotFound(1))
        ));
        assert_eq!(
            source.move_state(SESSION).unwrap(),
            MoveState::PreparingMove
        );
        assert_eq!(
            dest.move_state(SESSION).unwrap(),
            MoveState::PreparedInbound
        );

        // Coordinator 1 completes its own in-flight tx_1 cleanly.
        execute_two_phase_session_move(
            &coord1,
            &source,
            &dest,
            tx_1,
            SESSION,
            SOURCE_NODE,
            DEST_NODE,
            DEST_WRITER,
        )
        .expect("owning coordinator 1 must still finish its in-flight tx_1");
        assert_eq!(source.move_state(SESSION).unwrap(), MoveState::MovedOut);
        assert_eq!(dest.move_state(SESSION).unwrap(), MoveState::Active);
    }
}
