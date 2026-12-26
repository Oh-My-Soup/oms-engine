//! Comprehensive integration & crash-recovery tests for Distributed Two-Phase Session Moves (`2PC`)
//! in `oms-storage-sqlite` wired onto `oms-move-kernel` (RFC-0001 v5 §3.2, §4.4 Slot 4, §7 Phase 3).

#![allow(
    clippy::expect_used,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_contracts::{
    ArtifactDigest, BranchId, CanonicalMessage, ContentBlock, ContentDigest, DeliveryState,
    EffectId, EffectLifecycleState, EngineId, ExecutionContextScope, IdempotencyKey,
    InjectionReceipt, JournalEntry, LeaseEpoch, LogicalCallId, MessageRole, ModuleId, PromptRegion,
    RetentionRecord, RetentionStatus, SessionHeader, SessionId, StorageFence, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    CoordinatorDecision, MoveKernelError, MoveRecoveryOutcome, MoveState, MoveTxId, NodeId,
    SessionMoveError, SqliteSessionStore, TwoPhaseMoveCoordinator, UNSCOPED_BLOB_SCOPE,
    abort_two_phase_move, blob_ref_for_digest, commit_dest_move_in, context_blob_scope,
    execute_two_phase_session_move, finalize_source_moved_out, prepare_dest_move_in,
    prepare_source_move_out, recover_two_phase_session_move, session_blob_scope,
};
use semver::Version;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct Temp2pcCluster {
    dir: PathBuf,
    source_path: PathBuf,
    dest_path: PathBuf,
    third_path: PathBuf,
    coord_path: PathBuf,
}

impl Temp2pcCluster {
    fn new(prefix: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oms_2pc_sqlite_{prefix}_{}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp cluster dir");
        Self {
            source_path: dir.join("source.sqlite"),
            dest_path: dir.join("dest.sqlite"),
            third_path: dir.join("node3.sqlite"),
            coord_path: dir.join("coordinator.sqlite"),
            dir,
        }
    }
}

impl Drop for Temp2pcCluster {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn sample_header(
    session_id: SessionId,
    branch_id: BranchId,
    writer: EngineId,
    epoch: LeaseEpoch,
) -> SessionHeader {
    SessionHeader {
        session_id,
        active_branch_id: branch_id,
        revision: 0,
        lease_holder: writer,
        lease_epoch: epoch,
        context_scope: ExecutionContextScope::Session {
            session_id,
            branch_id,
        },
        schema_version: Version::new(0, 1, 0),
        created_at_unix_ms: 1_700_100_000_000,
        updated_at_unix_ms: 1_700_100_000_000,
    }
}

fn sample_journal_entry(
    session_id: SessionId,
    branch_id: BranchId,
    seq: u64,
    effect_id: Option<EffectId>,
    logical_call_id: Option<LogicalCallId>,
    state: EffectLifecycleState,
) -> JournalEntry {
    let payload = serde_json::json!({ "op": "exec_tool", "seq": seq });
    let digest = ContentDigest::sha256_of(payload.to_string().as_bytes());
    JournalEntry {
        journal_seq: seq,
        session_id,
        branch_id,
        turn_id: TurnId::new(seq),
        effect_id,
        logical_call_id,
        state,
        payload_digest: digest,
        payload_json: payload,
        recorded_at_unix_ms: 1_700_100_000_100 + seq,
    }
}

fn sample_text_message(
    entry_id: u64,
    parent_entry_id: Option<u64>,
    role: MessageRole,
    text: &str,
    extra_blocks: Vec<ContentBlock>,
    receipts: Vec<InjectionReceipt>,
) -> CanonicalMessage {
    let mut content = vec![ContentBlock::Text {
        text: text.to_owned(),
    }];
    content.extend(extra_blocks);
    CanonicalMessage {
        entry_id,
        parent_entry_id,
        turn_id: TurnId::new(entry_id),
        role,
        content,
        created_at_unix_ms: 1_700_100_001_000 + entry_id,
        injection_receipts: receipts,
    }
}

fn sample_receipt(
    injection_id: &str,
    bytes: &[u8],
    scope: ExecutionContextScope,
    state: DeliveryState,
    delivered_at: Option<u64>,
) -> InjectionReceipt {
    let digest = ContentDigest::sha256_of(bytes);
    let blob_ref = blob_ref_for_digest(&digest).expect("valid blob ref");
    InjectionReceipt {
        injection_id: injection_id.to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"oms-memory-local-v0.1.0"),
        config_digest: ContentDigest::sha256_of(b"2pc-config-v1"),
        renderer_version: Version::new(0, 1, 0),
        placement: PromptRegion::SessionStartMemory,
        ordering_key: format!("02:2147483647:oms-memory-local:{injection_id}"),
        rendered_content_ref: blob_ref,
        rendered_content_digest: digest,
        visibility_scope: scope,
        delivery_state: state,
        delivered_at_unix_ms: delivered_at,
    }
}

struct SeededSessionArtifacts {
    artifact_bytes: Vec<u8>,
    artifact_blob_ref: oms_contracts::BlobRef,
    adopted_receipt_bytes: Vec<u8>,
    submitted_receipt_bytes: Vec<u8>,
    retention_acked_key: IdempotencyKey,
    retention_pending_key: IdempotencyKey,
    retention_payload_ref: oms_contracts::BlobRef,
    retention_payload_bytes: Vec<u8>,
    final_source_revision: u64,
}

/// Populate `source` with a comprehensive multi-table session covering title, canonical transcript
/// DAG, execution journal, scoped & unscoped blobs, injection receipts (`CanonicallyAdopted` +
/// `Submitted`), and retention outbox records (`BackendAcknowledged` + `RetentionRequested`).
async fn seed_rich_session(
    source: &SqliteSessionStore,
    sid: SessionId,
    bid: BranchId,
    writer: EngineId,
    epoch: LeaseEpoch,
) -> SeededSessionArtifacts {
    source
        .create_session(sample_header(sid, bid, writer, epoch), writer, epoch)
        .expect("create session on source");

    let fence = |rev: u64| StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer,
        expected_rev: rev,
        expected_lease_epoch: epoch,
    };

    let rev = source
        .update_title(&fence(0), "Distributed 2PC Research Session")
        .expect("set session title");

    // Scoped artifact blob referenced from canonical transcript entry 1.
    let artifact_bytes = b"verified-binary-artifact-payload-v1".to_vec();
    let artifact_digest = ContentDigest::sha256_of(&artifact_bytes);
    let artifact_blob_ref = source
        .store_blob_scoped(&session_blob_scope(sid), &artifact_digest, &artifact_bytes)
        .expect("store scoped artifact blob");

    // Receipt 1: Frozen -> Submitted -> Acknowledged -> adopted in commit_exchange_atomic.
    let scope = ExecutionContextScope::Session {
        session_id: sid,
        branch_id: bid,
    };
    let adopted_id = format!("inj-2pc-adopted-{}", sid.as_u64());
    let submitted_id = format!("inj-2pc-submitted-{}", sid.as_u64());

    let adopted_receipt_bytes = b"<memory>Prefer Verus-verified state machines</memory>".to_vec();
    let frozen_r1 = sample_receipt(
        &adopted_id,
        &adopted_receipt_bytes,
        scope.clone(),
        DeliveryState::Frozen,
        None,
    );
    let rev = source
        .store_frozen_receipt(&fence(rev), &frozen_r1, &adopted_receipt_bytes)
        .expect("store frozen receipt 1");
    let (rev, _) = source
        .transition_injection_receipt(&fence(rev), &adopted_id, DeliveryState::Submitted, None)
        .expect("receipt 1 -> Submitted");
    let (rev, acked_r1) = source
        .transition_injection_receipt(
            &fence(rev),
            &adopted_id,
            DeliveryState::Acknowledged,
            Some(1_700_100_000_777),
        )
        .expect("receipt 1 -> Acknowledged");

    // Receipt 2: Frozen -> Submitted (not yet acknowledged; must also survive 2PC move!).
    let submitted_receipt_bytes = b"<memory>In-flight submitted memory block</memory>".to_vec();
    let frozen_r2 = sample_receipt(
        &submitted_id,
        &submitted_receipt_bytes,
        scope,
        DeliveryState::Frozen,
        None,
    );
    let rev = source
        .store_frozen_receipt(&fence(rev), &frozen_r2, &submitted_receipt_bytes)
        .expect("store frozen receipt 2");
    let (rev, _) = source
        .transition_injection_receipt(&fence(rev), &submitted_id, DeliveryState::Submitted, None)
        .expect("receipt 2 -> Submitted");

    // Unscoped blob referenced by retention outbox records.
    let retention_payload_bytes = b"retention-outbox-summary-payload".to_vec();
    let retention_digest = ContentDigest::sha256_of(&retention_payload_bytes);
    let retention_payload_ref = source
        .store_blob(&retention_digest, &retention_payload_bytes)
        .await
        .expect("store retention payload blob");

    let retention_acked_key =
        IdempotencyKey::new(format!("exchange:1:{}:oms-memory-local", sid.as_u64())).unwrap();
    let retention_pending_key =
        IdempotencyKey::new(format!("exchange:2:{}:oms-memory-local", sid.as_u64())).unwrap();

    let ret1 = RetentionRecord {
        idempotency_key: retention_acked_key.clone(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: retention_payload_ref.clone(),
        created_at_unix_ms: 1_700_100_001_100,
        acknowledged_at_unix_ms: None,
    };

    // Exchange 1 (User/Assistant root entry_id = 1 with ArtifactRef + adopted receipt + ret1).
    let rev = source
        .commit_exchange_atomic(
            &fence(rev),
            sample_text_message(
                1,
                None,
                MessageRole::User,
                "Analyze distributed 2PC split-brain invariants",
                vec![ContentBlock::ArtifactRef {
                    blob_ref: artifact_blob_ref.clone(),
                    media_type: "text/plain".to_owned(),
                    label: Some("proof-spec.txt".to_owned()),
                }],
                vec![acked_r1],
            ),
            sample_journal_entry(
                sid,
                bid,
                1,
                Some(EffectId::new(1)),
                Some(LogicalCallId::new(10)),
                EffectLifecycleState::Recorded,
            ),
            vec![ret1],
        )
        .await
        .expect("commit exchange 1");

    assert!(
        source
            .ack_retention_at(&fence(rev), &retention_acked_key, 1_700_100_001_500)
            .expect("ack retention 1")
    );

    // Exchange 2 (child entry_id = 2, parent_entry_id = Some(1), plus pending ret2).
    let ret2 = RetentionRecord {
        idempotency_key: retention_pending_key.clone(),
        exchange_entry_id: 2,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: retention_payload_ref.clone(),
        created_at_unix_ms: 1_700_100_002_100,
        acknowledged_at_unix_ms: None,
    };

    let rev = source
        .commit_exchange_atomic(
            &fence(rev),
            sample_text_message(
                2,
                Some(1),
                MessageRole::Assistant,
                "Theorem 1 proves mutual exclusion across source and destination.",
                vec![],
                vec![],
            ),
            sample_journal_entry(
                sid,
                bid,
                2,
                Some(EffectId::new(2)),
                Some(LogicalCallId::new(20)),
                EffectLifecycleState::Recorded,
            ),
            vec![ret2],
        )
        .await
        .expect("commit exchange 2");

    SeededSessionArtifacts {
        artifact_bytes,
        artifact_blob_ref,
        adopted_receipt_bytes,
        submitted_receipt_bytes,
        retention_acked_key,
        retention_pending_key,
        retention_payload_ref,
        retention_payload_bytes,
        final_source_revision: rev,
    }
}

/// Test 1: End-to-end distributed 2PC move from `source.sqlite` to `dest.sqlite` (including
/// transcript entries, blobs, injection receipts, and retention outbox): verifies lossless state
/// on `dest` (`Active`, bumped `lease_epoch`, new writer can append next turn!) and permanent
/// `MovedOut` fence on `source`.
#[tokio::test]
async fn test_1_end_to_end_distributed_2pc_move_lossless_state_and_next_turn_append() {
    let cluster = Temp2pcCluster::new("e2e_move");
    let sid = SessionId::new(101);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);

    let source = SqliteSessionStore::open(&cluster.source_path).expect("open source.sqlite");
    let dest = SqliteSessionStore::open(&cluster.dest_path).expect("open dest.sqlite");
    let coordinator =
        TwoPhaseMoveCoordinator::open(&cluster.coord_path).expect("open coordinator.sqlite");

    let seeded = seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;

    let report = execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        MoveTxId::new(1001),
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_dst,
    )
    .expect("execute end-to-end 2PC session move");

    assert_eq!(report.tx_id, 1001);
    assert_eq!(report.session_id, sid);
    assert_eq!(report.committed_revision, seeded.final_source_revision);
    assert_eq!(report.coordinator_decision, CoordinatorDecision::Commit);
    assert_eq!(report.source_final_epoch, LeaseEpoch::new(2));
    assert_eq!(report.staged_dest_prepare_epoch, LeaseEpoch::new(1));
    assert_eq!(report.dest_active_epoch, LeaseEpoch::new(2));
    assert_eq!(report.dest_lease_holder, writer_dst);

    // Source is permanently fenced in `MovedOut`.
    assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);

    // Destination is `Active` with lossless state across ALL tables.
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(
        dest.get_title(sid).unwrap().as_deref(),
        Some("Distributed 2PC Research Session")
    );

    let dst_arena = dest.load_transcript_arena(sid).unwrap();
    let src_arena = source.load_transcript_arena(sid).unwrap();
    assert_eq!(dst_arena.len(), 2);
    assert_eq!(dst_arena, src_arena);
    assert!(dst_arena[1].parent_seq.unwrap() < dst_arena[1].seq);

    let dst_journal = dest.load_journal(sid).await.unwrap();
    let src_journal = source.load_journal(sid).await.unwrap();
    assert_eq!(dst_journal.len(), 2);
    assert_eq!(dst_journal, src_journal);

    // Both CanonicallyAdopted and Submitted injection receipts + frozen content blobs survived!
    let adopted = dest.load_adopted_receipts(sid, bid).unwrap();
    assert_eq!(adopted.len(), 1);
    assert_eq!(adopted[0].injection_id, "inj-2pc-adopted-101");
    assert_eq!(
        dest.load_receipt_content("inj-2pc-adopted-101", sid)
            .unwrap(),
        seeded.adopted_receipt_bytes
    );

    let submitted = dest
        .load_injection_receipt("inj-2pc-submitted-101")
        .unwrap()
        .expect("submitted receipt preserved");
    assert_eq!(submitted.delivery_state, DeliveryState::Submitted);
    assert_eq!(
        dest.load_receipt_content("inj-2pc-submitted-101", sid)
            .unwrap(),
        seeded.submitted_receipt_bytes
    );

    // Scoped & unscoped blobs survived with exact scope isolation!
    assert_eq!(
        dest.load_blob_scoped(&seeded.artifact_blob_ref, &session_blob_scope(sid))
            .unwrap(),
        seeded.artifact_bytes
    );
    assert!(matches!(
        dest.load_blob_scoped(
            &seeded.artifact_blob_ref,
            &session_blob_scope(SessionId::new(999))
        ),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert_eq!(
        dest.load_blob(&seeded.retention_payload_ref).await.unwrap(),
        seeded.retention_payload_bytes
    );

    // Retention outbox preserved both Acknowledged and Pending records!
    let pending_ret = dest.load_pending_retention(sid).unwrap();
    assert_eq!(pending_ret.len(), 1);
    assert_eq!(pending_ret[0].idempotency_key, seeded.retention_pending_key);
    let all_ret = dest.load_all_retention(sid).unwrap();
    assert_eq!(all_ret.len(), 2);
    assert!(all_ret.iter().any(|record| {
        record.idempotency_key == seeded.retention_acked_key
            && record.status == RetentionStatus::BackendAcknowledged
    }));

    // New writer on `dest` appends Turn 3 (`entry_id = 3`, `parent_entry_id = Some(2)`) cleanly!
    let dest_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_dst,
        expected_rev: report.committed_revision,
        expected_lease_epoch: report.dest_active_epoch,
    };
    let next_rev = dest
        .commit_exchange_atomic(
            &dest_fence,
            sample_text_message(
                3,
                Some(2),
                MessageRole::User,
                "Appended directly on destination node after 2PC commit!",
                vec![],
                vec![],
            ),
            sample_journal_entry(
                sid,
                bid,
                3,
                Some(EffectId::new(3)),
                Some(LogicalCallId::new(30)),
                EffectLifecycleState::Recorded,
            ),
            vec![],
        )
        .await
        .expect("new writer on dest appends turn 3");
    assert_eq!(next_rev, report.committed_revision + 1);

    // Reopen all 3 SQLite WAL databases from disk and confirm durability!
    drop(source);
    drop(dest);
    drop(coordinator);

    let reopened_src = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let reopened_dst = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let reopened_coord = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();
    assert_eq!(reopened_src.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(reopened_dst.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(
        reopened_dst.load_transcript(sid, bid).await.unwrap().len(),
        3
    );
    assert_eq!(
        reopened_coord
            .load_transaction(MoveTxId::new(1001))
            .unwrap()
            .unwrap()
            .decision,
        CoordinatorDecision::Commit
    );
}

/// Test 2: Split-Brain & Stale Writer Fencing — during `PreparingMove`, writes to BOTH `source`
/// and `dest` (`PreparedInbound`) fail closed (`SessionMoveBlocksMutation` / `StaleLeaseFence`);
/// after commit, stale writer on `source` fails closed forever while `dest` accepts fenced writes.
#[tokio::test]
async fn test_2_split_brain_and_stale_writer_fencing_across_all_phases() {
    let cluster = Temp2pcCluster::new("split_brain");
    let sid = SessionId::new(202);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(100);
    let writer_dst = EngineId::new(200);
    let tx_id = MoveTxId::new(2002);

    let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    let seeded = seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;

    // Phase 1a + Phase 1b: source -> `PreparingMove`, dest -> `PreparedInbound`.
    let prep_src =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep_src).unwrap();
    let prep_dst = prepare_dest_move_in(&dest, tx_id, &prep_src.bundle).unwrap();

    assert_eq!(source.move_state(sid).unwrap(), MoveState::PreparingMove);
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::PreparedInbound);

    // 1. Both `source` and `dest` reject mutations with `SessionMoveBlocksMutation`!
    let src_old_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_src,
        expected_rev: seeded.final_source_revision,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    let src_bumped_fence = StorageFence {
        expected_lease_epoch: prep_src.source_lease_epoch,
        ..src_old_fence.clone()
    };
    let dst_staged_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_dst,
        expected_rev: seeded.final_source_revision,
        expected_lease_epoch: prep_dst.dest_lease_epoch,
    };

    assert!(matches!(
        source.validate_fenced_mutation(&src_old_fence),
        Err(SessionMoveError::SessionMoveBlocksMutation {
            session_id,
            move_state: MoveState::PreparingMove
        }) if session_id == sid
    ));
    assert!(matches!(
        source.validate_fenced_mutation(&src_bumped_fence),
        Err(SessionMoveError::SessionMoveBlocksMutation {
            session_id,
            move_state: MoveState::PreparingMove
        }) if session_id == sid
    ));
    assert!(matches!(
        dest.validate_fenced_mutation(&dst_staged_fence),
        Err(SessionMoveError::SessionMoveBlocksMutation {
            session_id,
            move_state: MoveState::PreparedInbound
        }) if session_id == sid
    ));

    // Direct `SqliteSessionStore` mutations on BOTH `source` and `dest` fail closed!
    assert!(
        source
            .append_journal_entry(
                &src_old_fence,
                sample_journal_entry(sid, bid, 99, None, None, EffectLifecycleState::Prepared),
            )
            .await
            .is_err()
    );
    assert!(
        source
            .update_title(&src_bumped_fence, "illegal write during PreparingMove")
            .is_err()
    );
    assert!(
        source
            .replace_lease(sid, writer_src, LeaseEpoch::new(99))
            .is_err()
    );
    assert!(
        source
            .set_move_state(sid, &src_bumped_fence, false)
            .is_err()
    );

    assert!(
        dest.append_journal_entry(
            &dst_staged_fence,
            sample_journal_entry(sid, bid, 99, None, None, EffectLifecycleState::Prepared),
        )
        .await
        .is_err()
    );
    assert!(
        dest.update_title(&dst_staged_fence, "illegal write during PreparedInbound")
            .is_err()
    );
    assert!(
        dest.replace_lease(sid, writer_dst, LeaseEpoch::new(99))
            .is_err()
    );
    assert!(dest.set_move_state(sid, &dst_staged_fence, false).is_err());

    // Out-of-order commit_dest before coordinator Commit decision fails closed!
    assert!(matches!(
        commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_dst),
        Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition
        ))
    ));

    // 2. Decide Commit -> Commit Dest -> Finalize Source MovedOut.
    coordinator
        .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
        .unwrap();
    let dst_header = commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_dst).unwrap();
    finalize_source_moved_out(&coordinator, &source, &dest, tx_id, sid).unwrap();

    // 3. Stale writer on `source` fails closed FOREVER (`MovedOut`)!
    assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
    assert!(matches!(
        source.validate_fenced_mutation(&src_old_fence),
        Err(SessionMoveError::SessionMoveBlocksMutation {
            session_id,
            move_state: MoveState::MovedOut
        }) if session_id == sid
    ));
    assert!(
        source
            .commit_exchange_atomic(
                &src_old_fence,
                sample_text_message(
                    3,
                    Some(2),
                    MessageRole::User,
                    "split-brain attempt",
                    vec![],
                    vec![]
                ),
                sample_journal_entry(sid, bid, 3, None, None, EffectLifecycleState::Recorded),
                vec![],
            )
            .await
            .is_err()
    );
    assert!(
        source
            .replace_lease(sid, writer_src, LeaseEpoch::new(500))
            .is_err()
    );

    // 4. Stale epoch on `dest` fails with `StaleLeaseFence` / `StaleEpoch`, while active epoch succeeds!
    assert!(matches!(
        dest.validate_fenced_mutation(&dst_staged_fence),
        Err(SessionMoveError::StaleLeaseFence { session_id, .. }) if session_id == sid
    ));

    let dst_valid_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_dst,
        expected_rev: dst_header.revision,
        expected_lease_epoch: dst_header.lease_epoch,
    };
    assert_eq!(
        dest.validate_fenced_mutation(&dst_valid_fence).unwrap(),
        dst_header.revision + 1
    );
    let new_rev = dest
        .update_title(&dst_valid_fence, "Committed & Active on Destination")
        .expect("fenced write on Active destination succeeds");
    assert_eq!(new_rev, dst_header.revision + 1);
}

/// Test 3: Crash Recovery — Post-Commit Roll-Forward: simulate coordinator crashing right after
/// recording `Commit` (both before `commit_dest` AND after `commit_dest` before
/// `finalize_source_moved_out`); calling `recover_two_phase_session_move` idempotently completes
/// `dest -> Active` and `source -> MovedOut` with zero duplicate rows!
#[tokio::test]
async fn test_3_crash_recovery_post_commit_roll_forward_zero_duplicates() {
    // Subcase 3A: Crash right after `record_commit_decision` (before `commit_dest_move_in`).
    let cluster_a = Temp2pcCluster::new("crash_post_commit_a");
    let sid_a = SessionId::new(301);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);
    let tx_a = MoveTxId::new(3001);

    let expected_rev_a = {
        let source = SqliteSessionStore::open(&cluster_a.source_path).unwrap();
        let dest = SqliteSessionStore::open(&cluster_a.dest_path).unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open(&cluster_a.coord_path).unwrap();

        let seeded = seed_rich_session(&source, sid_a, bid, writer_src, LeaseEpoch::new(1)).await;
        let prep_src =
            prepare_source_move_out(&source, tx_a, sid_a, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep_src).unwrap();
        prepare_dest_move_in(&dest, tx_a, &prep_src.bundle).unwrap();
        coordinator
            .record_commit_decision(&source, &dest, tx_a, sid_a, writer_dst)
            .unwrap();

        // Simulate abrupt process crash here before `commit_dest_move_in` or `finalize_source`!
        assert_eq!(dest.move_state(sid_a).unwrap(), MoveState::PreparedInbound);
        assert_eq!(source.move_state(sid_a).unwrap(), MoveState::PreparingMove);
        seeded.final_source_revision
    };

    {
        let source = SqliteSessionStore::open(&cluster_a.source_path).unwrap();
        let dest = SqliteSessionStore::open(&cluster_a.dest_path).unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open(&cluster_a.coord_path).unwrap();

        let outcome =
            recover_two_phase_session_move(&coordinator, &source, &dest, tx_a, writer_src)
                .expect("recover post-commit crash A");
        let MoveRecoveryOutcome::RolledForwardCommit(report) = outcome else {
            panic!("expected RolledForwardCommit, got {outcome:?}");
        };
        assert_eq!(report.committed_revision, expected_rev_a);
        assert_eq!(report.dest_lease_holder, writer_dst);
        assert_eq!(dest.move_state(sid_a).unwrap(), MoveState::Active);
        assert_eq!(source.move_state(sid_a).unwrap(), MoveState::MovedOut);

        // Zero duplicate rows across transcript, journal, receipts, or retention!
        assert_eq!(dest.load_transcript(sid_a, bid).await.unwrap().len(), 2);
        assert_eq!(dest.load_journal(sid_a).await.unwrap().len(), 2);
        assert_eq!(dest.load_adopted_receipts(sid_a, bid).unwrap().len(), 1);
        assert_eq!(dest.load_all_retention(sid_a).unwrap().len(), 2);
    }

    // Subcase 3B: Crash AFTER `commit_dest_move_in`, BEFORE `finalize_source_moved_out`.
    let cluster_b = Temp2pcCluster::new("crash_post_commit_b");
    let sid_b = SessionId::new(302);
    let tx_b = MoveTxId::new(3002);

    let dest_epoch_before_crash = {
        let source = SqliteSessionStore::open(&cluster_b.source_path).unwrap();
        let dest = SqliteSessionStore::open(&cluster_b.dest_path).unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open(&cluster_b.coord_path).unwrap();

        seed_rich_session(&source, sid_b, bid, writer_src, LeaseEpoch::new(1)).await;
        let prep_src =
            prepare_source_move_out(&source, tx_b, sid_b, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep_src).unwrap();
        prepare_dest_move_in(&dest, tx_b, &prep_src.bundle).unwrap();
        coordinator
            .record_commit_decision(&source, &dest, tx_b, sid_b, writer_dst)
            .unwrap();
        let dst_hdr = commit_dest_move_in(&coordinator, &dest, tx_b, sid_b, writer_dst).unwrap();

        // Simulate crash before `finalize_source_moved_out`!
        assert_eq!(dest.move_state(sid_b).unwrap(), MoveState::Active);
        assert_eq!(source.move_state(sid_b).unwrap(), MoveState::PreparingMove);
        dst_hdr.lease_epoch
    };

    {
        let source = SqliteSessionStore::open(&cluster_b.source_path).unwrap();
        let dest = SqliteSessionStore::open(&cluster_b.dest_path).unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open(&cluster_b.coord_path).unwrap();

        let outcome =
            recover_two_phase_session_move(&coordinator, &source, &dest, tx_b, writer_src)
                .expect("recover post-commit crash B");
        let MoveRecoveryOutcome::RolledForwardCommit(report) = outcome else {
            panic!("expected RolledForwardCommit, got {outcome:?}");
        };
        // Idempotent roll-forward must NOT double-bump `dest_active_epoch` or duplicate rows!
        assert_eq!(report.dest_active_epoch, dest_epoch_before_crash);
        assert_eq!(dest.move_state(sid_b).unwrap(), MoveState::Active);
        assert_eq!(source.move_state(sid_b).unwrap(), MoveState::MovedOut);
        assert_eq!(dest.load_transcript(sid_b, bid).await.unwrap().len(), 2);
        assert_eq!(dest.load_journal(sid_b).await.unwrap().len(), 2);
    }
}

/// Test 4: Crash Recovery — Pre-Commit Conservative Abort: simulate crash after `prepare_source` +
/// `prepare_dest` while coordinator decision is still `Pending`; calling
/// `recover_two_phase_session_move` aborts inbound staging on `dest` (`dest` cannot mutate),
/// restores `source -> Active` with a strictly higher `lease_epoch` (fencing pre-move writers!),
/// and refuses to abort once `Commit` is decided!
#[tokio::test]
async fn test_4_crash_recovery_pre_commit_conservative_abort_and_refusal_after_commit() {
    let cluster = Temp2pcCluster::new("crash_pre_commit");
    let sid = SessionId::new(401);
    let bid = BranchId::new(1);
    let writer_old = EngineId::new(11);
    let writer_restored = EngineId::new(33);
    let tx_id = MoveTxId::new(4001);

    let (frozen_rev, prep_src_epoch, prep_dst_epoch) = {
        let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
        let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

        let seeded = seed_rich_session(&source, sid, bid, writer_old, LeaseEpoch::new(1)).await;
        let prep_src =
            prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep_src).unwrap();
        let prep_dst = prepare_dest_move_in(&dest, tx_id, &prep_src.bundle).unwrap();

        assert_eq!(
            coordinator
                .load_transaction(tx_id)
                .unwrap()
                .unwrap()
                .decision,
            CoordinatorDecision::Pending
        );
        // Simulate crash before `record_commit_decision`!
        (
            seeded.final_source_revision,
            prep_src.source_lease_epoch,
            prep_dst.dest_lease_epoch,
        )
    };

    // Reopen from disk and run conservative pre-commit recovery.
    let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    let outcome =
        recover_two_phase_session_move(&coordinator, &source, &dest, tx_id, writer_restored)
            .expect("recover pre-commit crash via conservative abort");

    let MoveRecoveryOutcome::AbortedBackToSource {
        tx_id: recovered_tx,
        session_id: recovered_sid,
        restored_source_header,
        dest_move_state,
    } = outcome
    else {
        panic!("expected AbortedBackToSource, got {outcome:?}");
    };

    assert_eq!(recovered_tx, 4001);
    assert_eq!(recovered_sid, sid);
    assert_eq!(dest_move_state, Some(MoveState::AbortedInbound));
    assert_eq!(
        coordinator
            .load_transaction(tx_id)
            .unwrap()
            .unwrap()
            .decision,
        CoordinatorDecision::Abort
    );

    // 1. Destination is `AbortedInbound`, staged child rows were purged, and mutations fail closed!
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::AbortedInbound);
    assert_eq!(
        dest.load_transcript(sid, bid).await.unwrap(),
        [] as [CanonicalMessage; 0]
    );
    assert_eq!(
        dest.load_journal(sid).await.unwrap(),
        [] as [JournalEntry; 0]
    );
    assert_eq!(
        dest.load_adopted_receipts(sid, bid).unwrap(),
        [] as [InjectionReceipt; 0]
    );
    assert_eq!(
        dest.load_all_retention(sid).unwrap(),
        [] as [RetentionRecord; 0]
    );

    let dst_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_restored,
        expected_rev: frozen_rev,
        expected_lease_epoch: prep_dst_epoch,
    };
    assert!(matches!(
        dest.validate_fenced_mutation(&dst_fence),
        Err(SessionMoveError::SessionMoveBlocksMutation {
            move_state: MoveState::AbortedInbound,
            ..
        })
    ));
    assert!(
        dest.update_title(&dst_fence, "blocked on AbortedInbound")
            .is_err()
    );

    // 2. Source is restored to `Active` with a strictly higher `lease_epoch` (epoch 3 > 2 > 1)!
    assert_eq!(source.move_state(sid).unwrap(), MoveState::Active);
    assert!(restored_source_header.lease_epoch > prep_src_epoch);
    assert_eq!(restored_source_header.lease_epoch, LeaseEpoch::new(3));
    assert_eq!(restored_source_header.lease_holder, writer_restored);

    // Pre-move writer at epoch 1 AND mid-prepare epoch 2 are BOTH fenced out on `source`!
    let stale_ep1_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_old,
        expected_rev: frozen_rev,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    let stale_ep2_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_restored,
        expected_rev: frozen_rev,
        expected_lease_epoch: prep_src_epoch,
    };
    assert!(matches!(
        source.validate_fenced_mutation(&stale_ep1_fence),
        Err(SessionMoveError::StaleLeaseFence { .. })
    ));
    assert!(matches!(
        source.validate_fenced_mutation(&stale_ep2_fence),
        Err(SessionMoveError::StaleLeaseFence { .. })
    ));
    assert!(matches!(
        source.update_title(&stale_ep1_fence, "stale pre-move writer"),
        Err(SdkError::StaleEpoch(_))
    ));

    // Restored writer at epoch 3 succeeds on `source`!
    let restored_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_restored,
        expected_rev: frozen_rev,
        expected_lease_epoch: restored_source_header.lease_epoch,
    };
    let bumped_rev = source
        .update_title(&restored_fence, "Resumed Safely on Source After Abort")
        .expect("restored writer mutates source");
    assert_eq!(bumped_rev, frozen_rev + 1);

    // 3. Refusal to abort once `Commit` is decided (even on the same pair of nodes with a new tx_id)!
    let tx_commit = MoveTxId::new(4002);
    let writer_dst = EngineId::new(44);
    let prep_src_2 =
        prepare_source_move_out(&source, tx_commit, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep_src_2).unwrap();
    prepare_dest_move_in(&dest, tx_commit, &prep_src_2.bundle).unwrap();
    coordinator
        .record_commit_decision(&source, &dest, tx_commit, sid, writer_dst)
        .unwrap();

    let refused = abort_two_phase_move(&coordinator, &source, &dest, tx_commit, writer_restored)
        .expect_err("abort MUST be refused after coordinator decides Commit");
    assert!(matches!(
        refused,
        SessionMoveError::CommitAlreadyDecided { tx_id: 4002 }
    ));
}

/// Test 5: Idempotent Retry Safety — invoking `prepare_source_move_out`, `prepare_dest_move_in`,
/// `record_commit_decision`, `commit_dest_move_in`, and `finalize_source_moved_out` (plus
/// `abort_two_phase_move` on an aborted move) twice with identical `(tx_id, snapshot)` succeeds
/// idempotently without double-bumping epochs or duplicating rows.
#[tokio::test]
async fn test_5_idempotent_retry_safety_across_every_phase() {
    let cluster = Temp2pcCluster::new("idempotency");
    let sid = SessionId::new(501);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);
    let tx_id = MoveTxId::new(5001);

    let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;

    // 1. `prepare_source_move_out` x2
    let p_src_1 =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    let p_src_2 =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    assert_eq!(p_src_1.source_lease_epoch, p_src_2.source_lease_epoch);
    assert_eq!(p_src_1.snapshot_digest_hex, p_src_2.snapshot_digest_hex);
    assert_eq!(p_src_1.bundle, p_src_2.bundle);

    // 2. `register_pending_move` x2
    let reg_1 = coordinator.register_pending_move(&p_src_1).unwrap();
    let reg_2 = coordinator.register_pending_move(&p_src_2).unwrap();
    assert_eq!(reg_1, reg_2);

    // 3. `prepare_dest_move_in` x2
    let p_dst_1 = prepare_dest_move_in(&dest, tx_id, &p_src_1.bundle).unwrap();
    let p_dst_2 = prepare_dest_move_in(&dest, tx_id, &p_src_2.bundle).unwrap();
    assert_eq!(p_dst_1, p_dst_2);
    assert_eq!(dest.load_transcript(sid, bid).await.unwrap().len(), 2);
    assert_eq!(dest.load_journal(sid).await.unwrap().len(), 2);

    // 4. `record_commit_decision` x2
    let dec_1 = coordinator
        .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
        .unwrap();
    let dec_2 = coordinator
        .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
        .unwrap();
    assert_eq!(dec_1, dec_2);

    // 5. `commit_dest_move_in` x2
    let c_dst_1 = commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_dst).unwrap();
    let c_dst_2 = commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_dst).unwrap();
    assert_eq!(c_dst_1.lease_epoch, c_dst_2.lease_epoch);
    assert_eq!(c_dst_1.revision, c_dst_2.revision);
    assert_eq!(c_dst_1.lease_holder, c_dst_2.lease_holder);

    // 6. `finalize_source_moved_out` x2
    finalize_source_moved_out(&coordinator, &source, &dest, tx_id, sid).unwrap();
    finalize_source_moved_out(&coordinator, &source, &dest, tx_id, sid).unwrap();
    assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);

    // 7. Also verify `abort_two_phase_move` x2 idempotency on a second session!
    let sid_abort = SessionId::new(502);
    let tx_abort = MoveTxId::new(5002);
    seed_rich_session(&source, sid_abort, bid, writer_src, LeaseEpoch::new(1)).await;
    let p_abort_src =
        prepare_source_move_out(&source, tx_abort, sid_abort, NodeId::new(1), NodeId::new(2))
            .unwrap();
    prepare_dest_move_in(&dest, tx_abort, &p_abort_src.bundle).unwrap();

    let ab_1 = abort_two_phase_move(&coordinator, &source, &dest, tx_abort, writer_src).unwrap();
    let ab_2 = abort_two_phase_move(&coordinator, &source, &dest, tx_abort, writer_src).unwrap();
    assert_eq!(ab_1.lease_epoch, ab_2.lease_epoch);
    assert_eq!(ab_1.revision, ab_2.revision);
}

/// Test 6: Tampered Bundle Digest Rejection — modifying 1 byte of a transcript payload or blob
/// between `prepare_source_move_out` and `prepare_dest_move_in` fails closed with
/// `SessionMoveError::DigestMismatch` and rolls back destination completely before activation!
#[tokio::test]
async fn test_6_tampered_bundle_digest_rejection_fails_closed_before_activation() {
    let cluster = Temp2pcCluster::new("tamper_digest");
    let sid = SessionId::new(601);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);
    let tx_id = MoveTxId::new(6001);

    let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    let seeded = seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;
    let prep_src =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep_src).unwrap();

    // Tamper A: Modify 1 byte of a canonical transcript message payload!
    let mut bad_transcript_bundle = prep_src.bundle.clone();
    if let ContentBlock::Text { text } =
        &mut bad_transcript_bundle.transcript_arena[0].message.content[0]
    {
        let mut bytes = text.clone().into_bytes();
        bytes[0] ^= 0x01;
        *text = String::from_utf8(bytes).expect("valid utf8 1-byte flip");
    } else {
        panic!("expected Text block in transcript_arena[0]");
    }

    let err_transcript = prepare_dest_move_in(&dest, tx_id, &bad_transcript_bundle)
        .expect_err("1-byte transcript tamper must fail closed");
    assert!(
        matches!(err_transcript, SessionMoveError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err_transcript:?}"
    );
    // Destination rolled back 100%: zero session row, zero transcript rows, zero leaked blobs!
    assert!(matches!(dest.move_state(sid), Err(SdkError::NotFound(_))));
    assert_eq!(
        dest.load_transcript(sid, bid).await.unwrap(),
        [] as [CanonicalMessage; 0]
    );
    assert!(matches!(
        dest.load_blob_scoped(&seeded.artifact_blob_ref, &session_blob_scope(sid)),
        Err(SdkError::NotFound(_))
    ));

    // Tamper B: Modify 1 byte of a scoped blob's raw bytes!
    let mut bad_blob_bundle = prep_src.bundle.clone();
    bad_blob_bundle.blobs[0].bytes[0] ^= 0xFF;

    let err_blob = prepare_dest_move_in(&dest, tx_id, &bad_blob_bundle)
        .expect_err("1-byte blob tamper must fail closed");
    assert!(
        matches!(err_blob, SessionMoveError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err_blob:?}"
    );
    assert!(matches!(dest.move_state(sid), Err(SdkError::NotFound(_))));
    assert!(matches!(
        dest.load_blob_scoped(&seeded.artifact_blob_ref, &session_blob_scope(sid)),
        Err(SdkError::NotFound(_))
    ));

    // Tamper C: Attacker tampers transcript AND recomputes `bundle.snapshot_digest` to match the
    // tampered payload; `coordinator.record_commit_decision` catches the mismatch against `source`
    // BEFORE deciding `Commit` or activating `dest`!
    let mut spoofed_digest_bundle = bad_transcript_bundle;
    let forged_digest = spoofed_digest_bundle.compute_canonical_digest().unwrap();
    spoofed_digest_bundle.snapshot_digest_bytes = *forged_digest.as_bytes();
    spoofed_digest_bundle.snapshot_digest_hex = hex::encode(forged_digest.as_bytes());

    prepare_dest_move_in(&dest, tx_id, &spoofed_digest_bundle)
        .expect("dest stages under forged bundle digest but stays locked in PreparedInbound");
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::PreparedInbound);

    let err_coord = coordinator
        .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
        .expect_err("coordinator must reject forged dest digest against frozen source");
    assert!(
        matches!(err_coord, SessionMoveError::DigestMismatch { .. }),
        "expected DigestMismatch at coordinator, got {err_coord:?}"
    );

    // Destination was NEVER activated; conservative abort cleanly rolls back to `source`!
    let restored = abort_two_phase_move(&coordinator, &source, &dest, tx_id, writer_src)
        .expect("conservative abort after rejected tamper");
    assert_eq!(source.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::AbortedInbound);
    assert_eq!(restored.revision, seeded.final_source_revision);
}

/// A receipt stays bound to its provider call after a move, and the snapshot digest covers that
/// binding.
#[test]
fn move_keeps_the_provider_effect_of_injection_receipts() {
    let sid = SessionId::new(651);
    let bid = BranchId::new(1);
    let writer = EngineId::new(11);
    let epoch = LeaseEpoch::new(1);
    let effect = EffectId::new(10);
    let tx_id = MoveTxId::new(6501);

    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();

    source
        .create_session(sample_header(sid, bid, writer, epoch), writer, epoch)
        .unwrap();
    let content = b"<memory>bound to effect 10</memory>";
    let receipt = sample_receipt(
        "inj-effect-10",
        content,
        ExecutionContextScope::Session {
            session_id: sid,
            branch_id: bid,
        },
        DeliveryState::Frozen,
        None,
    );
    source
        .store_frozen_receipt_for_effect(
            &StorageFence {
                session_id: sid,
                branch_id: bid,
                writer_id: writer,
                expected_rev: 0,
                expected_lease_epoch: epoch,
            },
            &receipt,
            content,
            Some(effect),
        )
        .unwrap();

    let mut stripped_bundle =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2))
            .unwrap()
            .bundle;
    stripped_bundle.injection_receipts[0].provider_effect_id = None;
    assert!(matches!(
        prepare_dest_move_in(&dest, tx_id, &stripped_bundle),
        Err(SessionMoveError::DigestMismatch { .. })
    ));

    execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        tx_id,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        EngineId::new(22),
    )
    .unwrap();
    assert_eq!(
        dest.load_receipts_for_effect(sid, effect).unwrap(),
        [receipt]
    );
}

/// Test 7: Multi-Hop Chained 2PC Moves (`Node 1 -> Node 2 -> Node 3 -> Node 1`) exercising
/// `DestNodeState::into_active_source()` promotion and `MovedOut` tombstone replacement under
/// strictly increasing transaction IDs and lease epochs.
#[tokio::test]
async fn test_7_multi_hop_2pc_chaining_node1_to_node2_to_node3_and_back() {
    let cluster = Temp2pcCluster::new("multi_hop");
    let sid = SessionId::new(701);
    let bid = BranchId::new(1);
    let writer_1 = EngineId::new(1);
    let writer_2 = EngineId::new(2);
    let writer_3 = EngineId::new(3);

    let node1 = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let node2 = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let node3 = SqliteSessionStore::open(&cluster.third_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    seed_rich_session(&node1, sid, bid, writer_1, LeaseEpoch::new(1)).await;

    // Hop 1: Node 1 -> Node 2 (`tx_id = 7001`).
    let hop1 = execute_two_phase_session_move(
        &coordinator,
        &node1,
        &node2,
        MoveTxId::new(7001),
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_2,
    )
    .expect("hop 1: node1 -> node2");
    assert_eq!(node1.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node2.move_state(sid).unwrap(), MoveState::Active);

    // Append a new turn on Node 2 before migrating to Node 3!
    let rev_on_node2 = node2
        .commit_exchange_atomic(
            &StorageFence {
                session_id: sid,
                branch_id: bid,
                writer_id: writer_2,
                expected_rev: hop1.committed_revision,
                expected_lease_epoch: hop1.dest_active_epoch,
            },
            sample_text_message(
                3,
                Some(2),
                MessageRole::User,
                "Turn on Node 2",
                vec![],
                vec![],
            ),
            sample_journal_entry(sid, bid, 3, None, None, EffectLifecycleState::Recorded),
            vec![],
        )
        .await
        .expect("append turn 3 on node2");

    // Hop 2: Node 2 -> Node 3 (`tx_id = 7002`).
    let hop2 = execute_two_phase_session_move(
        &coordinator,
        &node2,
        &node3,
        MoveTxId::new(7002),
        sid,
        NodeId::new(2),
        NodeId::new(3),
        writer_3,
    )
    .expect("hop 2: node2 -> node3");
    assert_eq!(hop2.committed_revision, rev_on_node2);
    assert_eq!(node2.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node3.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(node3.load_transcript(sid, bid).await.unwrap().len(), 3);

    // Hop 3: Node 3 -> Node 1 (`tx_id = 7003`, returning to Node 1 with higher monotonic epoch!).
    let hop3 = execute_two_phase_session_move(
        &coordinator,
        &node3,
        &node1,
        MoveTxId::new(7003),
        sid,
        NodeId::new(3),
        NodeId::new(1),
        writer_1,
    )
    .expect("hop 3: node3 -> node1");
    assert_eq!(node3.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node1.move_state(sid).unwrap(), MoveState::Active);
    assert!(hop3.dest_active_epoch > LeaseEpoch::new(2));
    assert_eq!(node1.load_transcript(sid, bid).await.unwrap().len(), 3);
}

/// Stale aborted move recovery for `tx_1` MUST be rejected (`TxMismatch`) when `source` has
/// moved on to a newer prepared move `tx_2`, NEVER clobbering `tx_2`'s `PreparingMove` state or
/// rewinding `lease_epoch`!
#[tokio::test]
async fn stale_aborted_recovery_rejected_against_newer_prepared_move() {
    let cluster = Temp2pcCluster::new("stale_abort_vs_newer");
    let sid = SessionId::new(801);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);

    let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;

    // Move 1 (`tx_1`): prepare source & dest, then conservatively abort back to source (epoch 3).
    let tx_1 = MoveTxId::new(8001);
    let prep1 =
        prepare_source_move_out(&source, tx_1, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep1).unwrap();
    prepare_dest_move_in(&dest, tx_1, &prep1.bundle).unwrap();

    let restored_after_tx1 =
        abort_two_phase_move(&coordinator, &source, &dest, tx_1, writer_src).unwrap();
    assert_eq!(source.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(restored_after_tx1.lease_epoch, LeaseEpoch::new(3));

    // Move 2 (`tx_2`): prepare source (epoch 4, move_tx_id = 8002) and dest (`PreparedInbound`).
    let tx_2 = MoveTxId::new(8002);
    let prep2 =
        prepare_source_move_out(&source, tx_2, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep2).unwrap();
    prepare_dest_move_in(&dest, tx_2, &prep2.bundle).unwrap();

    assert_eq!(source.move_state(sid).unwrap(), MoveState::PreparingMove);
    assert_eq!(prep2.source_lease_epoch, LeaseEpoch::new(4));
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::PreparedInbound);

    // Delayed/stale recovery attempt for `tx_1` MUST fail with `TxMismatch`!
    let stale_err = recover_two_phase_session_move(&coordinator, &source, &dest, tx_1, writer_src)
        .expect_err("stale recovery for tx_1 must NOT clobber newer prepared move tx_2");
    assert!(
        matches!(
            stale_err,
            SessionMoveError::Kernel(MoveKernelError::TxMismatch)
        ),
        "expected TxMismatch, got {stale_err:?}"
    );

    // Source is STILL `PreparingMove` at epoch 4 and dest is STILL `PreparedInbound` for `tx_2`!
    assert_eq!(source.move_state(sid).unwrap(), MoveState::PreparingMove);
    assert_eq!(
        source.load_header(sid).await.unwrap().unwrap().lease_epoch,
        LeaseEpoch::new(4)
    );
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::PreparedInbound);

    // Newer move `tx_2` commits cleanly with zero corruption or split-brain!
    coordinator
        .record_commit_decision(&source, &dest, tx_2, sid, writer_dst)
        .expect("commit tx_2");
    commit_dest_move_in(&coordinator, &dest, tx_2, sid, writer_dst).expect("activate dest tx_2");
    finalize_source_moved_out(&coordinator, &source, &dest, tx_2, sid)
        .expect("finalize source tx_2");
    assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
}

/// `ack_retention_at` MUST fail closed with `SdkError::FenceConflict` while session `move_state`
/// is `PreparingMove` or `MovedOut`, preventing mutation of frozen 2PC snapshots behind the
/// snapshot digest's back.
#[tokio::test]
async fn ack_retention_refused_during_preparing_move_and_moved_out() {
    let cluster = Temp2pcCluster::new("retention_ack_fenced");
    let sid = SessionId::new(802);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);
    let tx_id = MoveTxId::new(8101);

    let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    let seeded = seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;

    let prep_src =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep_src).unwrap();
    prepare_dest_move_in(&dest, tx_id, &prep_src.bundle).unwrap();

    // During `PreparingMove` on source AND `PreparedInbound` on dest, retention ack fails closed!
    let source_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_src,
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    let err_src_prep = source
        .ack_retention_at(
            &source_fence,
            &seeded.retention_pending_key,
            1_700_100_009_000,
        )
        .expect_err("retention ack must fail during PreparingMove");
    assert!(matches!(err_src_prep, SdkError::FenceConflict(_)));

    let err_dst_prep = dest
        .ack_retention_at(
            &source_fence,
            &seeded.retention_pending_key,
            1_700_100_009_000,
        )
        .expect_err("retention ack must fail during PreparedInbound");
    assert!(matches!(err_dst_prep, SdkError::FenceConflict(_)));

    // Commit proceeds cleanly because frozen snapshot digest remained intact!
    coordinator
        .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
        .expect("snapshot digest intact; commit succeeds");
    commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_dst).unwrap();
    finalize_source_moved_out(&coordinator, &source, &dest, tx_id, sid).unwrap();

    // On `MovedOut` source, retention ack remains permanently refused!
    let err_src_moved = source
        .ack_retention_at(
            &source_fence,
            &seeded.retention_pending_key,
            1_700_100_009_500,
        )
        .expect_err("retention ack must fail on MovedOut source");
    assert!(matches!(err_src_moved, SdkError::FenceConflict(_)));

    // On `Active` destination, retention ack succeeds!
    let dest_header = dest.load_header(sid).await.unwrap().unwrap();
    let dest_fence = StorageFence {
        writer_id: dest_header.lease_holder,
        expected_lease_epoch: dest_header.lease_epoch,
        ..source_fence
    };
    assert!(
        dest.ack_retention_at(
            &dest_fence,
            &seeded.retention_pending_key,
            1_700_100_009_999
        )
        .expect("retention ack succeeds on Active dest")
    );
}

/// `TwoPhaseMoveCoordinator::reserve_next_move_tx` atomically allocates strictly increasing
/// transaction IDs inside `BEGIN IMMEDIATE` and inserts `Reserved` rows that upgrade cleanly on
/// `register_pending_move` AND abort cleanly during crash recovery (both before and after
/// `prepare_source_move_out`).
#[tokio::test]
async fn atomic_reserve_next_move_tx_and_reserved_crash_recovery() {
    let cluster = Temp2pcCluster::new("reserve_move_tx");
    let sid = SessionId::new(803);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);

    let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;

    // 1. Atomic monotonic allocation of `Reserved` move transactions.
    let tx1 = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .expect("reserve tx 1");
    let tx2 = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .expect("reserve tx 2");
    let tx3 = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .expect("reserve tx 3");
    assert_eq!(tx1, MoveTxId::new(1));
    assert_eq!(tx2, MoveTxId::new(2));
    assert_eq!(tx3, MoveTxId::new(3));
    assert!(coordinator.is_reserved(tx1).unwrap());
    assert!(coordinator.is_reserved(tx2).unwrap());
    assert!(coordinator.is_reserved(tx3).unwrap());

    // 2. Crash recovery on `tx1` BEFORE `prepare_source_move_out` trivially aborts reservation
    //    without mutating or clobbering `source`!
    let rec1 = recover_two_phase_session_move(&coordinator, &source, &dest, tx1, writer_src)
        .expect("recover unstarted Reserved tx1");
    assert!(matches!(
        rec1,
        MoveRecoveryOutcome::AbortedBackToSource {
            tx_id: 1,
            dest_move_state: None,
            ..
        }
    ));
    assert!(!coordinator.is_reserved(tx1).unwrap());
    assert_eq!(
        coordinator.load_transaction(tx1).unwrap().unwrap().decision,
        CoordinatorDecision::Abort
    );
    assert_eq!(source.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(
        source.load_header(sid).await.unwrap().unwrap().lease_epoch,
        LeaseEpoch::new(1)
    );

    // 3. Crash recovery on `tx2` AFTER `prepare_source_move_out` (before `register_pending_move`)
    //    restores source cleanly with a bumped epoch and real snapshot digest!
    let _prep2 =
        prepare_source_move_out(&source, tx2, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    assert!(coordinator.is_reserved(tx2).unwrap());
    let rec2 = recover_two_phase_session_move(&coordinator, &source, &dest, tx2, writer_src)
        .expect("recover post-prepare Reserved tx2");
    let MoveRecoveryOutcome::AbortedBackToSource {
        restored_source_header,
        ..
    } = rec2
    else {
        panic!("expected AbortedBackToSource for tx2");
    };
    assert_eq!(source.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(restored_source_header.lease_epoch, LeaseEpoch::new(3));

    // 4. Full 2PC move using reserved `tx3` upgrades `Reserved -> Pending -> Commit` cleanly!
    let report = execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        tx3,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_dst,
    )
    .expect("execute full 2PC move using reserved tx3");
    assert_eq!(report.tx_id, 3);
    assert!(!coordinator.is_reserved(tx3).unwrap());
    assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
}

/// Canonical message blobs persisted by `commit_grouped_exchange_atomic` survive end-to-end 2PC
/// move AND JSONL v4 export/import cleanly, and missing mandatory retention blobs surface explicit
/// errors rather than being silently dropped.
#[tokio::test]
async fn grouped_retention_blobs_survive_2pc_and_missing_blob_fails_closed() {
    use oms_storage_sqlite::GroupedExchangeCommit;

    let cluster = Temp2pcCluster::new("retention_blobs");
    let sid = SessionId::new(804);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);

    let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    source
        .create_session(
            sample_header(sid, bid, writer_src, LeaseEpoch::new(1)),
            writer_src,
            LeaseEpoch::new(1),
        )
        .unwrap();

    let msg = sample_text_message(
        1,
        None,
        MessageRole::Assistant,
        "Retained exchange",
        vec![],
        vec![],
    );
    let msg_bytes = serde_json::to_vec(&msg).unwrap();
    let msg_ref = blob_ref_for_digest(&ContentDigest::sha256_of(&msg_bytes)).unwrap();
    let ret = RetentionRecord {
        idempotency_key: IdempotencyKey::new("ret:804:1:1:oms-memory-local").unwrap(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: msg_ref.clone(),
        created_at_unix_ms: 1_700_100_005_000,
        acknowledged_at_unix_ms: None,
    };

    source
        .commit_grouped_exchange_atomic(GroupedExchangeCommit {
            fence: StorageFence {
                session_id: sid,
                branch_id: bid,
                writer_id: writer_src,
                expected_rev: 0,
                expected_lease_epoch: LeaseEpoch::new(1),
            },
            terminal_journal_entries: vec![sample_journal_entry(
                sid,
                bid,
                1,
                None,
                None,
                EffectLifecycleState::Recorded,
            )],
            canonical_messages: vec![msg],
            adopted_injection_ids: vec![],
            retention_records: vec![ret],
            continuation_update: None,
            id_counters: None,
            replay_attachments: vec![],
        })
        .expect("grouped commit persists retention payload blob automatically");

    // 1. JSONL v4 roundtrip carries the retention payload blob!
    let v4 = source
        .export_jsonl_v4(sid)
        .expect("export v4 with retention blob");
    let v4_import_store = SqliteSessionStore::open_in_memory().unwrap();
    v4_import_store
        .import_jsonl_v4(&v4, writer_dst, LeaseEpoch::new(1))
        .expect("import v4 with retention blob");
    assert_eq!(
        v4_import_store
            .load_blob_scoped(&msg_ref, &session_blob_scope(sid))
            .unwrap(),
        msg_bytes
    );

    // 2. 2PC move carries the retention payload blob losslessly!
    let tx_id = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        tx_id,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_dst,
    )
    .expect("2PC move succeeds with real retention payload blob");
    assert_eq!(
        dest.load_blob_scoped(&msg_ref, &session_blob_scope(sid))
            .unwrap(),
        msg_bytes
    );

    // 3. Simulate missing retention payload blob on disk -> both `export_jsonl_v4` and
    //    `prepare_source_move_out` fail closed with explicit error instead of silently dropping!
    {
        let raw = rusqlite::Connection::open(&cluster.dest_path).unwrap();
        raw.execute(
            "DELETE FROM blobs WHERE blob_ref = ?1",
            rusqlite::params![msg_ref.as_str()],
        )
        .unwrap();
    }
    assert!(matches!(
        dest.export_jsonl_v4(sid),
        Err(SdkError::NotFound(_))
    ));
    let tx_bad = coordinator
        .reserve_next_move_tx(sid, NodeId::new(2), NodeId::new(3))
        .unwrap();
    assert!(matches!(
        prepare_source_move_out(&dest, tx_bad, sid, NodeId::new(2), NodeId::new(3)),
        Err(SessionMoveError::InvalidBundle(_))
    ));
}

/// Recovery can run while a move is between two of its steps. The abort is then recorded before the
/// source is frozen, and a second recovery must still be able to unfreeze it.
#[tokio::test]
async fn a_source_frozen_after_the_recorded_abort_can_be_recovered() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(901);
    let writer = EngineId::new(11);
    let (node_1, node_2) = (NodeId::new(1), NodeId::new(2));
    seed_rich_session(&source, sid, BranchId::new(1), writer, LeaseEpoch::new(1)).await;

    let tx_id = coordinator
        .reserve_next_move_tx(sid, node_1, node_2)
        .unwrap();
    recover_two_phase_session_move(&coordinator, &source, &dest, tx_id, writer).unwrap();
    let prepared = prepare_source_move_out(&source, tx_id, sid, node_1, node_2).unwrap();
    assert!(matches!(
        coordinator.register_pending_move(&prepared),
        Err(SessionMoveError::AbortAlreadyDecided { .. })
    ));

    recover_two_phase_session_move(&coordinator, &source, &dest, tx_id, writer).unwrap();
    assert_eq!(source.move_state(sid).unwrap(), MoveState::Active);
    let header = source.load_header(sid).await.unwrap().unwrap();
    assert!(header.lease_epoch > prepared.source_lease_epoch);

    // Repeating the recovery changes nothing, and the session can move again.
    recover_two_phase_session_move(&coordinator, &source, &dest, tx_id, writer).unwrap();
    assert_eq!(source.load_header(sid).await.unwrap().unwrap(), header);
    let next_tx = coordinator
        .reserve_next_move_tx(sid, node_1, node_2)
        .unwrap();
    execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        next_tx,
        sid,
        node_1,
        node_2,
        EngineId::new(22),
    )
    .unwrap();
}

/// Recovery finds a session through the transaction ID. A move under the ID of another move would
/// freeze a session that no recovery finds.
#[tokio::test]
async fn a_move_under_a_used_transaction_id_does_not_freeze_the_session() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let writer = EngineId::new(11);
    let moved = SessionId::new(902);
    let other = SessionId::new(903);
    let aborted_tx = MoveTxId::new(7);
    let committed_tx = MoveTxId::new(8);
    let create = |sid: SessionId| {
        let epoch = LeaseEpoch::new(1);
        let header = sample_header(sid, BranchId::new(1), writer, epoch);
        source.create_session(header, writer, epoch).unwrap();
    };
    create(moved);
    create(other);
    let execute = |tx_id, sid| {
        execute_two_phase_session_move(
            &coordinator,
            &source,
            &dest,
            tx_id,
            sid,
            NodeId::new(1),
            NodeId::new(2),
            EngineId::new(22),
        )
    };

    prepare_source_move_out(&source, aborted_tx, moved, NodeId::new(1), NodeId::new(2)).unwrap();
    abort_two_phase_move(&coordinator, &source, &dest, aborted_tx, writer).unwrap();
    assert!(matches!(
        execute(aborted_tx, moved),
        Err(SessionMoveError::AbortAlreadyDecided { tx_id: 7 })
    ));
    assert_eq!(source.move_state(moved).unwrap(), MoveState::Active);

    execute(committed_tx, moved).unwrap();
    for used_tx in [aborted_tx, committed_tx] {
        assert!(matches!(
            execute(used_tx, other),
            Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch))
        ));
        assert_eq!(source.move_state(other).unwrap(), MoveState::Active);
    }
}

/// The recorded commit of a finished move forbids an abort, so a session that a second move under
/// the same ID froze could never be used again.
#[tokio::test]
async fn a_finished_move_cannot_be_repeated_after_the_session_came_back() {
    let node_1 = SqliteSessionStore::open_in_memory().unwrap();
    let node_2 = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(905);
    let writer = EngineId::new(11);
    seed_rich_session(&node_1, sid, BranchId::new(1), writer, LeaseEpoch::new(1)).await;
    let execute = |tx_id, to_node_2: bool| {
        let (source, dest, source_id, dest_id) = if to_node_2 {
            (&node_1, &node_2, 1, 2)
        } else {
            (&node_2, &node_1, 2, 1)
        };
        execute_two_phase_session_move(
            &coordinator,
            source,
            dest,
            MoveTxId::new(tx_id),
            sid,
            NodeId::new(source_id),
            NodeId::new(dest_id),
            writer,
        )
    };
    execute(1, true).unwrap();
    let header = execute(2, false).unwrap().dest_header;
    let fence = StorageFence {
        session_id: sid,
        branch_id: header.active_branch_id,
        writer_id: header.lease_holder,
        expected_rev: header.revision,
        expected_lease_epoch: header.lease_epoch,
    };
    node_1.update_title(&fence, "changed").unwrap();

    assert!(matches!(
        execute(1, true),
        Err(SessionMoveError::CommitAlreadyDecided { tx_id: 1 })
    ));
    assert_eq!(node_1.move_state(sid).unwrap(), MoveState::Active);
    execute(3, true).unwrap();
}

/// A coordinator with a committed move of `sid` from node 1 to node 2 that crashed before the
/// destination was activated.
async fn interrupted_commit(
    sid: SessionId,
) -> (
    TwoPhaseMoveCoordinator,
    SqliteSessionStore,
    SqliteSessionStore,
    MoveTxId,
) {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let writer = EngineId::new(11);
    seed_rich_session(&source, sid, BranchId::new(1), writer, LeaseEpoch::new(1)).await;

    let tx_id = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    let prepared =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prepared).unwrap();
    prepare_dest_move_in(&dest, tx_id, &prepared.bundle).unwrap();
    coordinator
        .record_commit_decision(&source, &dest, tx_id, sid, EngineId::new(22))
        .unwrap();
    (coordinator, source, dest, tx_id)
}

/// Move another session that has the ID `sid` between two databases of its own.
async fn move_unrelated_session(
    coordinator: &TwoPhaseMoveCoordinator,
    sid: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
) {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let writer = EngineId::new(33);
    seed_rich_session(&source, sid, BranchId::new(1), writer, LeaseEpoch::new(1)).await;
    let tx_id = coordinator
        .reserve_next_move_tx(sid, source_node_id, dest_node_id)
        .unwrap();
    execute_two_phase_session_move(
        coordinator,
        &source,
        &dest,
        tx_id,
        sid,
        source_node_id,
        dest_node_id,
        EngineId::new(44),
    )
    .unwrap();
}

/// Session IDs are local to each database. Neither copy of a committed move can be written until
/// the move ends, so a later move of another session with the same ID must not block it. The
/// second pair of nodes is the default of `session move`, whatever databases it is given.
#[tokio::test]
async fn a_later_move_of_an_unrelated_session_does_not_block_a_committed_move() {
    let sid = SessionId::new(906);
    for (source_id, dest_id) in [(3, 4), (1, 2)] {
        for should_recover in [true, false] {
            let (coordinator, source, dest, tx_id) = interrupted_commit(sid).await;
            move_unrelated_session(
                &coordinator,
                sid,
                NodeId::new(source_id),
                NodeId::new(dest_id),
            )
            .await;

            if should_recover {
                let outcome = recover_two_phase_session_move(
                    &coordinator,
                    &source,
                    &dest,
                    tx_id,
                    EngineId::new(11),
                )
                .unwrap();
                assert!(matches!(
                    outcome,
                    MoveRecoveryOutcome::RolledForwardCommit(_)
                ));
            } else {
                execute_two_phase_session_move(
                    &coordinator,
                    &source,
                    &dest,
                    tx_id,
                    sid,
                    NodeId::new(1),
                    NodeId::new(2),
                    EngineId::new(22),
                )
                .unwrap();
            }
            assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
            assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
        }
    }
}

#[tokio::test]
async fn a_later_move_between_other_nodes_does_not_block_a_reserved_move() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(907);
    let writer = EngineId::new(11);
    seed_rich_session(&source, sid, BranchId::new(1), writer, LeaseEpoch::new(1)).await;
    let tx_id = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    move_unrelated_session(&coordinator, sid, NodeId::new(3), NodeId::new(4)).await;

    execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        tx_id,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        EngineId::new(22),
    )
    .unwrap();
    assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
}

#[tokio::test]
async fn a_committed_move_is_refused_after_the_session_left_its_destination() {
    let sid = SessionId::new(908);
    let writer = EngineId::new(11);
    for returns_to_source in [true, false] {
        let (coordinator, node_1, node_2, tx_1) = interrupted_commit(sid).await;
        let node_3 = SqliteSessionStore::open_in_memory().unwrap();
        commit_dest_move_in(&coordinator, &node_2, tx_1, sid, EngineId::new(22)).unwrap();
        let (next_node, next_id) = if returns_to_source {
            finalize_source_moved_out(&coordinator, &node_1, &node_2, tx_1, sid).unwrap();
            (&node_1, NodeId::new(1))
        } else {
            (&node_3, NodeId::new(3))
        };
        let tx_2 = coordinator
            .reserve_next_move_tx(sid, NodeId::new(2), next_id)
            .unwrap();
        execute_two_phase_session_move(
            &coordinator,
            &node_2,
            next_node,
            tx_2,
            sid,
            NodeId::new(2),
            next_id,
            writer,
        )
        .unwrap();

        let refusals = [
            recover_two_phase_session_move(&coordinator, &node_1, &node_2, tx_1, writer).err(),
            commit_dest_move_in(&coordinator, &node_2, tx_1, sid, EngineId::new(22)).err(),
            finalize_source_moved_out(&coordinator, &node_1, &node_2, tx_1, sid).err(),
        ];
        for refusal in refusals {
            assert!(
                matches!(
                    refusal,
                    Some(SessionMoveError::CommitAlreadyDecided { tx_id: 1 })
                ),
                "{refusal:?}"
            );
        }
        assert_eq!(node_2.move_state(sid).unwrap(), MoveState::MovedOut);
        assert_eq!(next_node.move_state(sid).unwrap(), MoveState::Active);
    }
}

/// If a move could take a session on under a lower ID than the one it arrived with, the move that
/// brought it would not look superseded.
#[tokio::test]
async fn a_session_cannot_leave_under_a_lower_id_than_it_arrived_with() {
    let node_1 = SqliteSessionStore::open_in_memory().unwrap();
    let node_2 = SqliteSessionStore::open_in_memory().unwrap();
    let node_3 = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(909);
    let writer = EngineId::new(11);
    seed_rich_session(&node_1, sid, BranchId::new(1), writer, LeaseEpoch::new(1)).await;
    let onward = coordinator
        .reserve_next_move_tx(sid, NodeId::new(2), NodeId::new(3))
        .unwrap();
    let arrival = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    execute_two_phase_session_move(
        &coordinator,
        &node_1,
        &node_2,
        arrival,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer,
    )
    .unwrap();

    let refused = execute_two_phase_session_move(
        &coordinator,
        &node_2,
        &node_3,
        onward,
        sid,
        NodeId::new(2),
        NodeId::new(3),
        writer,
    );
    assert!(
        matches!(
            refused,
            Err(SessionMoveError::CommitAlreadyDecided { tx_id: 1 })
        ),
        "{refused:?}"
    );
    assert_eq!(node_2.move_state(sid).unwrap(), MoveState::Active);
}

/// The coordinator must not decide for nodes that it does not have on record: the decision could
/// not be carried out, and it would also forbid the abort.
#[tokio::test]
async fn a_commit_for_other_nodes_is_refused_and_can_still_be_aborted() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(904);
    let writer = EngineId::new(11);
    seed_rich_session(&source, sid, BranchId::new(1), writer, LeaseEpoch::new(1)).await;

    let tx_id = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    let prepared =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(3)).unwrap();
    prepare_dest_move_in(&dest, tx_id, &prepared.bundle).unwrap();
    assert!(matches!(
        coordinator.record_commit_decision(&source, &dest, tx_id, sid, EngineId::new(22)),
        Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch))
    ));

    abort_two_phase_move(&coordinator, &source, &dest, tx_id, writer).unwrap();
    assert_eq!(source.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::AbortedInbound);
}

#[tokio::test]
async fn replaying_aborted_move_never_rewinds_epoch_or_resurrects_invalidated_lease() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(910);
    let bid = BranchId::new(1);
    let writer_1 = EngineId::new(11);
    let writer_2 = EngineId::new(22);

    seed_rich_session(&source, sid, bid, writer_1, LeaseEpoch::new(1)).await;

    // Start tx_1 (epoch 1 -> PreparingMove epoch 2), then abort -> Active(writer_1, epoch 3).
    let tx_1 = MoveTxId::new(9101);
    let prep = prepare_source_move_out(&source, tx_1, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep).unwrap();
    let restored = abort_two_phase_move(&coordinator, &source, &dest, tx_1, writer_1).unwrap();
    assert_eq!(restored.lease_epoch, LeaseEpoch::new(3));
    assert_eq!(restored.lease_holder, writer_1);

    // Promote writer_2 at epoch 10, then revoke the lease via invalidate_lease().
    source
        .replace_lease(sid, writer_2, LeaseEpoch::new(10))
        .unwrap();
    source.invalidate_lease(sid).unwrap();

    // Replay abort/recovery for the older aborted tx_1: MUST fail closed without rewinding
    // lease_epoch to 3 or resurrecting lease_valid = 1 for fenced-out writer_1.
    let err = abort_two_phase_move(&coordinator, &source, &dest, tx_1, writer_1)
        .expect_err("replaying abort on invalidated lease must fail closed");
    assert!(
        matches!(err, SessionMoveError::StaleLeaseFence { .. }),
        "expected StaleLeaseFence, got {err:?}"
    );
    let rec_err = recover_two_phase_session_move(&coordinator, &source, &dest, tx_1, writer_1)
        .expect_err("replaying recovery on invalidated lease must fail closed");
    assert!(
        matches!(rec_err, SessionMoveError::StaleLeaseFence { .. }),
        "expected StaleLeaseFence, got {rec_err:?}"
    );

    let after = source.load_header(sid).await.unwrap().unwrap();
    assert_eq!(after.lease_epoch, LeaseEpoch::new(10));
    assert_eq!(after.lease_holder, writer_2);

    // Fenced-out writer_1 MUST NOT be able to write at epoch 3, and invalidated epoch 10 stays fenced!
    let stale_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_1,
        expected_rev: after.revision,
        expected_lease_epoch: LeaseEpoch::new(3),
    };
    assert!(source.update_title(&stale_fence, "resurrected").is_err());
    let revoked_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_2,
        expected_rev: after.revision,
        expected_lease_epoch: LeaseEpoch::new(10),
    };
    assert!(source.update_title(&revoked_fence, "revoked").is_err());
}

#[tokio::test]
async fn cross_session_blob_scope_writes_do_not_brick_committed_move_and_ctx_scope_purges() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(920);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);

    let seeded = seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;
    let artifact_bytes = source
        .load_blob_scoped(&seeded.artifact_blob_ref, &session_blob_scope(sid))
        .unwrap();
    let artifact_digest = ContentDigest::sha256_of(&artifact_bytes);

    // 1. Prepare and abort tx_1 when a blob is stored under the session's `ctx_scope`:
    //    abort must purge `scope:session:<id>:branch:<bid>` so it never leaks on dest.
    let ctx_scope = context_blob_scope(&ExecutionContextScope::Session {
        session_id: sid,
        branch_id: bid,
    });
    let ctx_only_bytes = b"session context-scoped blob payload";
    let ctx_only_digest = ContentDigest::sha256_of(ctx_only_bytes);
    let ctx_only_ref = source
        .store_blob_scoped(&ctx_scope, &ctx_only_digest, ctx_only_bytes)
        .unwrap();

    let tx_abort = MoveTxId::new(9201);
    let prep_abort =
        prepare_source_move_out(&source, tx_abort, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep_abort).unwrap();
    prepare_dest_move_in(&dest, tx_abort, &prep_abort.bundle).unwrap();

    // While frozen / staged, external writes into this session's scopes must fail closed.
    let rogue_bytes = b"rogue write during move";
    let rogue_digest = ContentDigest::sha256_of(rogue_bytes);
    assert!(matches!(
        source.store_blob_scoped(&session_blob_scope(sid), &rogue_digest, rogue_bytes),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        dest.store_blob_scoped(&session_blob_scope(sid), &rogue_digest, rogue_bytes),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        dest.store_blob_scoped(&ctx_scope, &rogue_digest, rogue_bytes),
        Err(SdkError::FenceConflict(_))
    ));

    abort_two_phase_move(&coordinator, &source, &dest, tx_abort, writer_src).unwrap();
    assert!(
        dest.load_blob_scoped(&ctx_only_ref, &ctx_scope).is_err(),
        "abort must purge session-owned ctx_scope blob_scopes rows on dest"
    );

    // 2. Prepare and durably Commit tx_2, then have an unrelated session on dest write
    //    identical bytes under `"unscoped"` and a shared context scope before commit_dest_move_in.
    let tx_commit = MoveTxId::new(9202);
    let prep =
        prepare_source_move_out(&source, tx_commit, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep).unwrap();
    prepare_dest_move_in(&dest, tx_commit, &prep.bundle).unwrap();
    coordinator
        .record_commit_decision(&source, &dest, tx_commit, sid, writer_dst)
        .unwrap();

    // Unrelated session on dest stores identical bytes via SessionStore::store_blob ("unscoped")
    // and under UserGlobal context scope!
    dest.store_blob(&artifact_digest, &artifact_bytes)
        .await
        .unwrap();
    let global_scope = context_blob_scope(&ExecutionContextScope::UserGlobal);
    dest.store_blob_scoped(&global_scope, &artifact_digest, &artifact_bytes)
        .unwrap();

    // Post-commit roll-forward MUST succeed without DigestMismatch!
    commit_dest_move_in(&coordinator, &dest, tx_commit, sid, writer_dst)
        .expect("cross-session blob_scopes additions must not brick committed move");
    finalize_source_moved_out(&coordinator, &source, &dest, tx_commit, sid).unwrap();
    assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
}

#[tokio::test]
async fn delayed_replayed_prepare_dest_cannot_resurrect_dual_active_split_brain() {
    let node1 = SqliteSessionStore::open_in_memory().unwrap();
    let node2 = SqliteSessionStore::open_in_memory().unwrap();
    let node3 = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(930);
    let bid = BranchId::new(1);
    let writer_1 = EngineId::new(11);
    let writer_2 = EngineId::new(22);
    let writer_3 = EngineId::new(33);

    seed_rich_session(&node1, sid, bid, writer_1, LeaseEpoch::new(1)).await;

    // 1. Process A starts Move 1 (node1 -> node2, tx_1) and pauses right before prepare_dest_move_in.
    let tx_1 = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    let stale_prep =
        prepare_source_move_out(&node1, tx_1, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&stale_prep).unwrap();

    // 2. Process B retries tx_1 and finishes Move 1 (node1=MovedOut, node2=Active).
    let hop1 = execute_two_phase_session_move(
        &coordinator,
        &node1,
        &node2,
        tx_1,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_2,
    )
    .unwrap();
    assert_eq!(node1.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node2.move_state(sid).unwrap(), MoveState::Active);

    // 3. Advance session on node2, then complete Move 2 (node2 -> node3, tx_2).
    let node2_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_2,
        expected_rev: hop1.committed_revision,
        expected_lease_epoch: hop1.dest_active_epoch,
    };
    node2
        .update_title(&node2_fence, "advanced on node2")
        .unwrap();

    let tx_2 = coordinator
        .reserve_next_move_tx(sid, NodeId::new(2), NodeId::new(3))
        .unwrap();
    let hop2 = execute_two_phase_session_move(
        &coordinator,
        &node2,
        &node3,
        tx_2,
        sid,
        NodeId::new(2),
        NodeId::new(3),
        writer_3,
    )
    .unwrap();
    assert_eq!(node2.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node3.move_state(sid).unwrap(), MoveState::Active);

    // 4. Process A resumes with stale_prep (tx_1): every step MUST fail closed, never
    //    resurrecting node2 as Active alongside node3!
    let prep_err = prepare_dest_move_in(&node2, tx_1, &stale_prep.bundle)
        .expect_err("delayed prepare_dest_move_in for superseded tx_1 must fail closed");
    assert!(
        matches!(
            prep_err,
            SessionMoveError::CommitAlreadyDecided { .. }
                | SessionMoveError::Kernel(MoveKernelError::TxMismatch)
        ),
        "expected CommitAlreadyDecided or TxMismatch, got {prep_err:?}"
    );
    assert_eq!(
        node2.move_state(sid).unwrap(),
        MoveState::MovedOut,
        "node2 MovedOut tombstone must not be overwritten by stale tx_1"
    );

    let coord_err = coordinator
        .record_commit_decision(&node1, &node2, tx_1, sid, writer_2)
        .expect_err("record_commit_decision for superseded tx_1 must fail closed");
    assert!(
        matches!(
            coord_err,
            SessionMoveError::CommitAlreadyDecided { .. }
                | SessionMoveError::Kernel(MoveKernelError::TxMismatch)
        ),
        "expected CommitAlreadyDecided or TxMismatch, got {coord_err:?}"
    );

    let commit_err = commit_dest_move_in(&coordinator, &node2, tx_1, sid, writer_2)
        .expect_err("commit_dest_move_in for superseded tx_1 must fail closed");
    assert!(
        matches!(
            commit_err,
            SessionMoveError::CommitAlreadyDecided { .. }
                | SessionMoveError::Kernel(MoveKernelError::TxMismatch)
        ),
        "expected CommitAlreadyDecided or TxMismatch, got {commit_err:?}"
    );

    // Sole active owner remains node3 at the advanced revision.
    assert_eq!(node1.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node2.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node3.move_state(sid).unwrap(), MoveState::Active);
    let node3_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_3,
        expected_rev: hop2.committed_revision,
        expected_lease_epoch: hop2.dest_active_epoch,
    };
    node3
        .update_title(&node3_fence, "sole active owner")
        .unwrap();
}

#[tokio::test]
async fn execute_two_phase_session_move_rolls_forward_unfinished_commit() {
    let bid = BranchId::new(1);
    let writer_1 = EngineId::new(11);
    let writer_2 = EngineId::new(22);
    let writer_3 = EngineId::new(33);

    // Case A: crash after `record_commit_decision`, before `commit_dest_move_in` (`dest` is still
    // `PreparedInbound`, `source` is still `PreparingMove`).
    {
        let source = SqliteSessionStore::open_in_memory().unwrap();
        let dest = SqliteSessionStore::open_in_memory().unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        let sid = SessionId::new(931);
        seed_rich_session(&source, sid, bid, writer_1, LeaseEpoch::new(1)).await;

        let tx_id = coordinator
            .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
            .unwrap();
        let prep_src =
            prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep_src).unwrap();
        let prep_dst = prepare_dest_move_in(&dest, tx_id, &prep_src.bundle).unwrap();
        coordinator
            .record_commit_decision(&source, &dest, tx_id, sid, writer_2)
            .unwrap();

        let report = execute_two_phase_session_move(
            &coordinator,
            &source,
            &dest,
            tx_id,
            sid,
            NodeId::new(1),
            NodeId::new(2),
            writer_2,
        )
        .expect("retrying unfinished Commit before commit_dest_move_in must roll forward");
        assert_eq!(report.staged_dest_prepare_epoch, prep_dst.dest_lease_epoch);
        assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
        assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
    }

    // Case B: crash after `commit_dest_move_in`, before `finalize_source_moved_out` (`dest` is
    // already `Active`, `source` is still `PreparingMove`).
    {
        let source = SqliteSessionStore::open_in_memory().unwrap();
        let dest = SqliteSessionStore::open_in_memory().unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        let sid = SessionId::new(932);
        seed_rich_session(&source, sid, bid, writer_1, LeaseEpoch::new(1)).await;

        let tx_id = coordinator
            .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
            .unwrap();
        let prep_src =
            prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep_src).unwrap();
        prepare_dest_move_in(&dest, tx_id, &prep_src.bundle).unwrap();
        coordinator
            .record_commit_decision(&source, &dest, tx_id, sid, writer_2)
            .unwrap();
        commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_2).unwrap();

        let report = execute_two_phase_session_move(
            &coordinator,
            &source,
            &dest,
            tx_id,
            sid,
            NodeId::new(1),
            NodeId::new(2),
            writer_2,
        )
        .expect("retrying unfinished Commit after commit_dest_move_in must finalize source");
        assert_eq!(report.dest_lease_holder, writer_2);
        assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
        assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
    }

    // Case C: if `dest` committed `tx_1` and then moved onward to `node3` via `tx_2` while `node1`
    // remained stuck in `PreparingMove`, retrying superseded `tx_1` MUST still fail closed.
    {
        let node1 = SqliteSessionStore::open_in_memory().unwrap();
        let node2 = SqliteSessionStore::open_in_memory().unwrap();
        let node3 = SqliteSessionStore::open_in_memory().unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        let sid = SessionId::new(933);
        seed_rich_session(&node1, sid, bid, writer_1, LeaseEpoch::new(1)).await;

        let tx_1 = coordinator
            .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
            .unwrap();
        let prep_src =
            prepare_source_move_out(&node1, tx_1, sid, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep_src).unwrap();
        prepare_dest_move_in(&node2, tx_1, &prep_src.bundle).unwrap();
        coordinator
            .record_commit_decision(&node1, &node2, tx_1, sid, writer_2)
            .unwrap();
        commit_dest_move_in(&coordinator, &node2, tx_1, sid, writer_2).unwrap();
        // Deliberately skip `finalize_source_moved_out` on `node1`, then move `node2 -> node3`.
        let tx_2 = coordinator
            .reserve_next_move_tx(sid, NodeId::new(2), NodeId::new(3))
            .unwrap();
        execute_two_phase_session_move(
            &coordinator,
            &node2,
            &node3,
            tx_2,
            sid,
            NodeId::new(2),
            NodeId::new(3),
            writer_3,
        )
        .unwrap();

        let err = execute_two_phase_session_move(
            &coordinator,
            &node1,
            &node2,
            tx_1,
            sid,
            NodeId::new(1),
            NodeId::new(2),
            writer_2,
        )
        .expect_err("superseded tx_1 must fail closed even if node1 remained PreparingMove");
        assert!(
            matches!(err, SessionMoveError::CommitAlreadyDecided { tx_id } if tx_id == tx_1.as_u64()),
            "expected CommitAlreadyDecided for tx_1, got {err:?}"
        );
        assert_eq!(node2.move_state(sid).unwrap(), MoveState::MovedOut);
        assert_eq!(node3.move_state(sid).unwrap(), MoveState::Active);
    }
}

#[tokio::test]
async fn mutated_bundle_blob_scopes_are_rejected_by_digest_and_prepare() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let sid = SessionId::new(940);
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);

    let seeded = seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;
    let sess_scope = session_blob_scope(sid);
    let ctx_scope = context_blob_scope(&ExecutionContextScope::Session {
        session_id: sid,
        branch_id: bid,
    });
    let ctx_only_bytes = b"session-context-only-payload";
    let ctx_only_digest = ContentDigest::sha256_of(ctx_only_bytes);
    let ctx_only_ref = source
        .store_blob_scoped(&ctx_scope, &ctx_only_digest, ctx_only_bytes)
        .unwrap();

    let tx_id = MoveTxId::new(9401);
    let prep =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coordinator.register_pending_move(&prep).unwrap();

    // Case 1: Adding `unscoped` to a session-scoped blob must invalidate the digest and fail
    // closed before staging or persisting any escalated `unscoped` grant.
    let mut added_unscoped = prep.bundle.clone();
    let artifact_blob = added_unscoped
        .blobs
        .iter_mut()
        .find(|blob| blob.blob_ref == seeded.artifact_blob_ref)
        .expect("artifact blob present in bundle");
    assert_eq!(artifact_blob.scopes, vec![sess_scope.clone()]);
    artifact_blob.scopes.push(UNSCOPED_BLOB_SCOPE.to_owned());
    assert_ne!(
        added_unscoped.compute_canonical_digest().unwrap(),
        prep.snapshot_digest(),
        "adding unscoped to a blob must change the canonical snapshot digest"
    );
    let err = prepare_dest_move_in(&dest, tx_id, &added_unscoped)
        .expect_err("adding unscoped to prepared bundle must be rejected");
    assert!(
        matches!(err, SessionMoveError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err:?}"
    );
    assert!(matches!(dest.move_state(sid), Err(SdkError::NotFound(_))));
    assert!(matches!(
        dest.load_blob(&seeded.artifact_blob_ref).await,
        Err(SdkError::NotFound(_))
    ));

    // Case 2: Swapping a session-scoped blob to `unscoped` or `ctx_scope` must be rejected.
    for swapped_scope in [UNSCOPED_BLOB_SCOPE, ctx_scope.as_str()] {
        let mut swapped_bundle = prep.bundle.clone();
        let target = swapped_bundle
            .blobs
            .iter_mut()
            .find(|blob| blob.blob_ref == seeded.artifact_blob_ref)
            .expect("artifact blob present");
        target.scopes = vec![swapped_scope.to_owned()];
        assert_ne!(
            swapped_bundle.compute_canonical_digest().unwrap(),
            prep.snapshot_digest(),
            "swapping artifact blob scope to `{swapped_scope}` must change the canonical digest"
        );
        let swap_err = prepare_dest_move_in(&dest, tx_id, &swapped_bundle)
            .expect_err("swapping blob scope must be rejected");
        assert!(
            matches!(swap_err, SessionMoveError::DigestMismatch { .. }),
            "expected DigestMismatch for swap to `{swapped_scope}`, got {swap_err:?}"
        );
        assert!(matches!(dest.move_state(sid), Err(SdkError::NotFound(_))));
    }

    // Case 3: Swapping a `ctx_scope`-only blob to `sess_scope`, or an `unscoped` retention blob
    // to `sess_scope`, must likewise change the digest and fail closed.
    let mut swapped_ctx = prep.bundle.clone();
    swapped_ctx
        .blobs
        .iter_mut()
        .find(|blob| blob.blob_ref == ctx_only_ref)
        .expect("ctx_only blob present")
        .scopes = vec![sess_scope.clone()];
    assert_ne!(
        swapped_ctx.compute_canonical_digest().unwrap(),
        prep.snapshot_digest()
    );
    assert!(matches!(
        prepare_dest_move_in(&dest, tx_id, &swapped_ctx),
        Err(SessionMoveError::DigestMismatch { .. })
    ));

    let mut swapped_unscoped = prep.bundle.clone();
    swapped_unscoped
        .blobs
        .iter_mut()
        .find(|blob| blob.blob_ref == seeded.retention_payload_ref)
        .expect("retention payload blob present")
        .scopes = vec![sess_scope.clone()];
    assert_ne!(
        swapped_unscoped.compute_canonical_digest().unwrap(),
        prep.snapshot_digest()
    );
    assert!(matches!(
        prepare_dest_move_in(&dest, tx_id, &swapped_unscoped),
        Err(SessionMoveError::DigestMismatch { .. })
    ));

    // Case 4: Duplicating a blob entry in `bundle.blobs` to sneak in `unscoped` must be rejected.
    let mut duplicated_blob = prep.bundle.clone();
    let mut extra_copy = duplicated_blob
        .blobs
        .iter()
        .find(|blob| blob.blob_ref == seeded.artifact_blob_ref)
        .expect("artifact blob present")
        .clone();
    extra_copy.scopes = vec![UNSCOPED_BLOB_SCOPE.to_owned()];
    duplicated_blob.blobs.push(extra_copy);
    assert!(matches!(
        prepare_dest_move_in(&dest, tx_id, &duplicated_blob),
        Err(SessionMoveError::InvalidBundle(_))
    ));
    assert!(matches!(dest.move_state(sid), Err(SdkError::NotFound(_))));

    // Case 5: Even if an attacker also forges `bundle.snapshot_digest` after adding `unscoped`,
    // `coordinator.record_commit_decision` rejects the forged destination against the source.
    let mut forged_unscoped = added_unscoped.clone();
    let forged_digest = forged_unscoped.compute_canonical_digest().unwrap();
    forged_unscoped.snapshot_digest_bytes = *forged_digest.as_bytes();
    forged_unscoped.snapshot_digest_hex = hex::encode(forged_digest.as_bytes());
    let forged_dest = SqliteSessionStore::open_in_memory().unwrap();
    prepare_dest_move_in(&forged_dest, tx_id, &forged_unscoped)
        .expect("forged self-consistent bundle stages only as locked PreparedInbound");
    let coord_err = coordinator
        .record_commit_decision(&source, &forged_dest, tx_id, sid, writer_dst)
        .expect_err("coordinator must reject forged scope escalation against frozen source");
    assert!(
        matches!(coord_err, SessionMoveError::DigestMismatch { .. }),
        "expected DigestMismatch at coordinator, got {coord_err:?}"
    );

    // Case 6: Staging the authentic bundle succeeds, retrying with mutated scopes fails closed,
    // and after commit the session-scoped artifact blob remains inaccessible via `load_blob`.
    prepare_dest_move_in(&dest, tx_id, &prep.bundle).unwrap();
    let retry_err = prepare_dest_move_in(&dest, tx_id, &added_unscoped)
        .expect_err("idempotent prepare_dest retry with mutated scopes must fail closed");
    assert!(
        matches!(retry_err, SessionMoveError::DigestMismatch { .. }),
        "expected DigestMismatch on retry, got {retry_err:?}"
    );
    coordinator
        .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
        .unwrap();
    commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_dst).unwrap();
    finalize_source_moved_out(&coordinator, &source, &dest, tx_id, sid).unwrap();
    assert_eq!(
        dest.load_blob_scoped(&seeded.artifact_blob_ref, &sess_scope)
            .unwrap(),
        seeded.artifact_bytes
    );
    assert!(matches!(
        dest.load_blob(&seeded.artifact_blob_ref).await,
        Err(SdkError::CapabilityDenied(_))
    ));
}

#[tokio::test]
async fn ambient_destination_and_source_blob_scopes_are_excluded_during_move_recomputation() {
    let bid = BranchId::new(1);
    let writer_src = EngineId::new(11);
    let writer_dst = EngineId::new(22);

    // Scenario A: Destination already holds identical bytes under `unscoped` BEFORE
    // `prepare_dest_move_in` runs for a strictly session-scoped source blob.
    {
        let source = SqliteSessionStore::open_in_memory().unwrap();
        let dest = SqliteSessionStore::open_in_memory().unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        let sid = SessionId::new(950);
        let seeded = seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;
        let artifact_digest = ContentDigest::sha256_of(&seeded.artifact_bytes);

        // Pre-existing unrelated session on dest wrote identical bytes under `unscoped`.
        dest.store_blob(&artifact_digest, &seeded.artifact_bytes)
            .await
            .unwrap();

        let tx_id = MoveTxId::new(9501);
        let prep =
            prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep).unwrap();
        prepare_dest_move_in(&dest, tx_id, &prep.bundle)
            .expect("pre-existing ambient unscoped blob on dest must not break staging");
        prepare_dest_move_in(&dest, tx_id, &prep.bundle)
            .expect("idempotent prepare_dest retry must remain unaffected by ambient unscoped");
        coordinator
            .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
            .expect("coordinator check must exclude ambient destination-only unscoped");
        commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_dst)
            .expect("commit_dest must exclude ambient destination-only unscoped");
        finalize_source_moved_out(&coordinator, &source, &dest, tx_id, sid).unwrap();
        assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
        assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
    }

    // Scenario B: Session uses a shared `UserGlobal` context scope while storing its own blob
    // exclusively in `session:<sid>`. Ambient writes to `scope:user_global` and `unscoped` on
    // BOTH source (post-freeze) and dest (pre-prepare and post-commit-decision) must not break
    // the move, while mutating the bundle to add `scope:user_global` is still rejected.
    {
        let source = SqliteSessionStore::open_in_memory().unwrap();
        let dest = SqliteSessionStore::open_in_memory().unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
        let sid = SessionId::new(951);
        let global_scope = context_blob_scope(&ExecutionContextScope::UserGlobal);

        let mut header = sample_header(sid, bid, writer_src, LeaseEpoch::new(1));
        header.context_scope = ExecutionContextScope::UserGlobal;
        source
            .create_session(header, writer_src, LeaseEpoch::new(1))
            .unwrap();

        let private_bytes = b"session-private-blob-under-global-context";
        let private_digest = ContentDigest::sha256_of(private_bytes);
        let private_ref = source
            .store_blob_scoped(&session_blob_scope(sid), &private_digest, private_bytes)
            .unwrap();

        let tx_id = MoveTxId::new(9502);
        let prep =
            prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep).unwrap();

        // Ambient writes on frozen source by unrelated sessions must not alter idempotent retry
        // or source live digest recomputation.
        source
            .store_blob_scoped(&global_scope, &private_digest, private_bytes)
            .unwrap();
        source
            .store_blob(&private_digest, private_bytes)
            .await
            .unwrap();
        let retried_src =
            prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2))
                .expect("ambient source writes after freeze must not break idempotent retry");
        assert_eq!(retried_src.snapshot_digest(), prep.snapshot_digest());

        // Mutating the prepared bundle to grant the shared `scope:user_global` MUST still fail!
        let mut escalated = prep.bundle.clone();
        escalated
            .blobs
            .iter_mut()
            .find(|blob| blob.blob_ref == private_ref)
            .expect("private blob present")
            .scopes
            .push(global_scope.clone());
        assert!(matches!(
            prepare_dest_move_in(&dest, tx_id, &escalated),
            Err(SessionMoveError::DigestMismatch { .. })
        ));

        // Pre-existing ambient `scope:user_global` on dest must be excluded during staging.
        dest.store_blob_scoped(&global_scope, &private_digest, private_bytes)
            .unwrap();
        prepare_dest_move_in(&dest, tx_id, &prep.bundle)
            .expect("ambient shared context scope on dest must not break prepare_dest");
        coordinator
            .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
            .expect("coordinator commit decision must ignore ambient source and dest scopes");

        // Post-commit-decision ambient `unscoped` write on dest must not brick roll-forward.
        dest.store_blob(&private_digest, private_bytes)
            .await
            .unwrap();
        commit_dest_move_in(&coordinator, &dest, tx_id, sid, writer_dst)
            .expect("commit_dest must roll forward despite ambient unscoped write");
        finalize_source_moved_out(&coordinator, &source, &dest, tx_id, sid).unwrap();
        assert_eq!(dest.move_state(sid).unwrap(), MoveState::Active);
        assert_eq!(source.move_state(sid).unwrap(), MoveState::MovedOut);
    }

    // Scenario C: Deleting a staged session-owned scope row on dest while an ambient `unscoped`
    // row exists for the same bytes must still be detected as a DigestMismatch at commit.
    {
        let cluster = Temp2pcCluster::new("tamper_dest_scope_delete");
        let source = SqliteSessionStore::open(&cluster.source_path).unwrap();
        let dest = SqliteSessionStore::open(&cluster.dest_path).unwrap();
        let coordinator = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();
        let sid = SessionId::new(952);

        let seeded = seed_rich_session(&source, sid, bid, writer_src, LeaseEpoch::new(1)).await;
        let artifact_digest = ContentDigest::sha256_of(&seeded.artifact_bytes);

        let tx_id = MoveTxId::new(9503);
        let prep =
            prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
        coordinator.register_pending_move(&prep).unwrap();
        prepare_dest_move_in(&dest, tx_id, &prep.bundle).unwrap();

        // Add ambient `unscoped` row, then tamper with dest by removing the session-owned grant.
        dest.store_blob(&artifact_digest, &seeded.artifact_bytes)
            .await
            .unwrap();
        {
            let raw = rusqlite::Connection::open(&cluster.dest_path).unwrap();
            raw.execute(
                "DELETE FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2",
                rusqlite::params![seeded.artifact_blob_ref.as_str(), session_blob_scope(sid)],
            )
            .unwrap();
        }

        let err = coordinator
            .record_commit_decision(&source, &dest, tx_id, sid, writer_dst)
            .expect_err("deleting a staged session scope must fail closed even if unscoped exists");
        assert!(
            matches!(err, SessionMoveError::DigestMismatch { .. }),
            "expected DigestMismatch, got {err:?}"
        );
    }
}

#[tokio::test]
async fn fresh_coordinator_database_moves_session_back_at_tx_one_without_freezing_source() {
    let cluster = Temp2pcCluster::new("multi_coordinator_roundtrip");
    let coord2_path = cluster.dir.join("coordinator2.sqlite");
    let node_a = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let node_b = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coord1 = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    let sid = SessionId::new(960);
    let other_sid = SessionId::new(969);
    let bid = BranchId::new(1);
    let writer_a = EngineId::new(11);
    let writer_b = EngineId::new(22);

    seed_rich_session(&node_a, sid, bid, writer_a, LeaseEpoch::new(1)).await;

    // Advance coordinator 1's transaction counter so the session move A -> B uses tx_id = 5.
    for expected in 1..=4 {
        let reserved = coord1
            .reserve_next_move_tx(other_sid, NodeId::new(1), NodeId::new(2))
            .unwrap();
        assert_eq!(reserved, MoveTxId::new(expected));
    }
    let tx_5 = coord1
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    assert_eq!(tx_5, MoveTxId::new(5));

    let hop1 = execute_two_phase_session_move(
        &coord1,
        &node_a,
        &node_b,
        tx_5,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_b,
    )
    .expect("initial move A -> B with coordinator 1 at tx 5 must succeed");
    assert_eq!(node_a.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::Active);

    // Advance state on node_b before moving back with a brand-new coordinator database.
    let dest_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_b,
        expected_rev: hop1.committed_revision,
        expected_lease_epoch: hop1.dest_active_epoch,
    };
    node_b
        .update_title(&dest_fence, "updated on node B")
        .unwrap();

    // Open a fresh coordinator database (starts at tx_id = 1) and move B -> A immediately.
    let coord2 = TwoPhaseMoveCoordinator::open(&coord2_path).unwrap();
    let coord2_tx_1 = coord2
        .reserve_next_move_tx(sid, NodeId::new(2), NodeId::new(1))
        .unwrap();
    assert_eq!(coord2_tx_1, MoveTxId::new(1));

    let hop2 = execute_two_phase_session_move(
        &coord2,
        &node_b,
        &node_a,
        coord2_tx_1,
        sid,
        NodeId::new(2),
        NodeId::new(1),
        writer_a,
    )
    .expect("first move B -> A with fresh coordinator 2 at tx 1 must succeed");
    assert_eq!(node_a.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::MovedOut);

    let return_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_a,
        expected_rev: hop2.committed_revision,
        expected_lease_epoch: hop2.dest_active_epoch,
    };
    node_a
        .update_title(&return_fence, "returned to node A")
        .unwrap();

    // Reopen coordinator 1 from disk: its persistent coordinator_id still rejects stale tx <= 5
    // without freezing node_a, while allocating tx 6 moves A -> B cleanly.
    drop(coord1);
    let coord1_reopened = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();
    for stale_tx in [MoveTxId::new(3), MoveTxId::new(5)] {
        let err = execute_two_phase_session_move(
            &coord1_reopened,
            &node_a,
            &node_b,
            stale_tx,
            sid,
            NodeId::new(1),
            NodeId::new(2),
            writer_b,
        )
        .expect_err("reopened coordinator 1 must still reject its own superseded tx_id");
        assert!(
            matches!(err, SessionMoveError::CommitAlreadyDecided { .. }),
            "expected CommitAlreadyDecided, got {err:?}"
        );
        assert_eq!(
            node_a.move_state(sid).unwrap(),
            MoveState::Active,
            "rejecting stale tx must leave source Active"
        );
    }

    let coord1_tx_6 = coord1_reopened
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    assert_eq!(coord1_tx_6, MoveTxId::new(6));
    execute_two_phase_session_move(
        &coord1_reopened,
        &node_a,
        &node_b,
        coord1_tx_6,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_b,
    )
    .expect("reopened coordinator 1 move A -> B at tx 6 must succeed");
    assert_eq!(node_a.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::Active);

    // Coordinator 2 still rejects replaying its own completed tx_id = 1.
    let replay_err = execute_two_phase_session_move(
        &coord2,
        &node_b,
        &node_a,
        coord2_tx_1,
        sid,
        NodeId::new(2),
        NodeId::new(1),
        writer_a,
    )
    .expect_err("coordinator 2 must reject replaying its own tx 1");
    assert!(
        matches!(replay_err, SessionMoveError::CommitAlreadyDecided { .. }),
        "expected CommitAlreadyDecided, got {replay_err:?}"
    );
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::Active);
}

#[tokio::test]
async fn aborted_tx_on_first_coordinator_does_not_block_tx_one_on_fresh_coordinator() {
    let node_a = SqliteSessionStore::open_in_memory().unwrap();
    let node_b = SqliteSessionStore::open_in_memory().unwrap();
    let coord1 = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let coord2 = TwoPhaseMoveCoordinator::open_in_memory().unwrap();

    let sid = SessionId::new(961);
    let bid = BranchId::new(1);
    let writer_a = EngineId::new(11);
    let writer_b = EngineId::new(22);

    seed_rich_session(&node_a, sid, bid, writer_a, LeaseEpoch::new(1)).await;

    // Coordinator 1 prepares both participants at tx 1 and then aborts.
    let tx_1 = coord1
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    assert_eq!(tx_1, MoveTxId::new(1));
    let prep = prepare_source_move_out(&node_a, tx_1, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    coord1.register_pending_move(&prep).unwrap();
    prepare_dest_move_in(&node_b, tx_1, &prep.bundle).unwrap();
    abort_two_phase_move(&coord1, &node_a, &node_b, tx_1, writer_a).unwrap();
    assert_eq!(node_a.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::AbortedInbound);

    // Coordinator 1 still rejects retrying its aborted tx 1.
    let retry_err = execute_two_phase_session_move(
        &coord1,
        &node_a,
        &node_b,
        tx_1,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_b,
    )
    .expect_err("coordinator 1 must reject retrying aborted tx 1");
    assert!(
        matches!(retry_err, SessionMoveError::AbortAlreadyDecided { .. }),
        "expected AbortAlreadyDecided, got {retry_err:?}"
    );
    assert_eq!(node_a.move_state(sid).unwrap(), MoveState::Active);

    // Fresh coordinator 2 starts at tx 1 and succeeds cleanly without leaving node_a frozen.
    let coord2_tx_1 = coord2
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    assert_eq!(coord2_tx_1, MoveTxId::new(1));
    execute_two_phase_session_move(
        &coord2,
        &node_a,
        &node_b,
        coord2_tx_1,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        writer_b,
    )
    .expect("fresh coordinator 2 must succeed at tx 1 despite coordinator 1's aborted tx 1");
    assert_eq!(node_a.move_state(sid).unwrap(), MoveState::MovedOut);
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::Active);
}

#[tokio::test]
async fn legacy_tx_history_without_coordinator_id_migrates_and_preserves_replay_fence() {
    let cluster = Temp2pcCluster::new("legacy_tx_history_migration");
    let sid = SessionId::new(962);
    let bid = BranchId::new(1);
    let writer_a = EngineId::new(11);
    let writer_b = EngineId::new(22);

    // Seed a session on node_a and move it to node_b at tx 5, then downgrade node_a's tables to
    // the legacy schema without `coordinator_id` columns.
    {
        let node_a = SqliteSessionStore::open(&cluster.source_path).unwrap();
        let node_b = SqliteSessionStore::open(&cluster.dest_path).unwrap();
        let coord1 = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();
        seed_rich_session(&node_a, sid, bid, writer_a, LeaseEpoch::new(1)).await;
        execute_two_phase_session_move(
            &coord1,
            &node_a,
            &node_b,
            MoveTxId::new(5),
            sid,
            NodeId::new(1),
            NodeId::new(2),
            writer_b,
        )
        .unwrap();
    }

    {
        let raw = rusqlite::Connection::open(&cluster.source_path).unwrap();
        raw.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE session_move_tx_history_legacy (
                 session_id      INTEGER NOT NULL CHECK (session_id >= 1),
                 tx_id           INTEGER NOT NULL CHECK (tx_id >= 1),
                 outcome         TEXT NOT NULL CHECK (outcome IN ('Committed', 'Aborted', 'MovedOut')),
                 recorded_at     INTEGER NOT NULL,
                 PRIMARY KEY (session_id, tx_id)
             );
             INSERT INTO session_move_tx_history_legacy (session_id, tx_id, outcome, recorded_at)
                 SELECT session_id, tx_id, outcome, recorded_at FROM session_move_tx_history;
             DROP TABLE session_move_tx_history;
             ALTER TABLE session_move_tx_history_legacy RENAME TO session_move_tx_history;

             CREATE TABLE session_move_node_state_legacy (
                 session_id          INTEGER PRIMARY KEY,
                 local_node_id       INTEGER NOT NULL CHECK (local_node_id >= 1),
                 role                TEXT NOT NULL CHECK (role IN ('Source', 'Destination')),
                 active_tx_id        INTEGER CHECK (active_tx_id IS NULL OR active_tx_id >= 1),
                 peer_node_id        INTEGER CHECK (peer_node_id IS NULL OR peer_node_id >= 1),
                 snapshot_revision   INTEGER NOT NULL CHECK (snapshot_revision >= 0),
                 snapshot_digest_hex TEXT NOT NULL CHECK (length(snapshot_digest_hex) = 64),
                 updated_at          INTEGER NOT NULL,
                 blob_scopes_json    TEXT
             );
             INSERT INTO session_move_node_state_legacy
                 SELECT session_id, local_node_id, role, active_tx_id, peer_node_id,
                        snapshot_revision, snapshot_digest_hex, updated_at, blob_scopes_json
                 FROM session_move_node_state;
             DROP TABLE session_move_node_state;
             ALTER TABLE session_move_node_state_legacy RENAME TO session_move_node_state;
             COMMIT;",
        )
        .unwrap();
    }

    // Reopen migrated node_a + node_b: a stale tx_id <= 5 is blocked conservatively by the
    // migrated legacy row (coordinator_id = ''), while tx_id = 6 succeeds cleanly.
    let node_a = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let node_b = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let coord = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();

    let prep_stale = prepare_source_move_out(
        &node_b,
        MoveTxId::new(3),
        sid,
        NodeId::new(2),
        NodeId::new(1),
    )
    .unwrap();
    let stale_err = prepare_dest_move_in(&node_a, MoveTxId::new(3), &prep_stale.bundle)
        .expect_err("legacy history row must continue to reject tx_id <= 5");
    assert!(
        matches!(
            stale_err,
            SessionMoveError::CommitAlreadyDecided { tx_id: 3 }
        ),
        "expected CommitAlreadyDecided(3), got {stale_err:?}"
    );
    abort_two_phase_move(&coord, &node_b, &node_a, MoveTxId::new(3), writer_b).unwrap();

    let tx_6 = coord
        .reserve_next_move_tx(sid, NodeId::new(2), NodeId::new(1))
        .unwrap();
    assert_eq!(tx_6, MoveTxId::new(6));
    execute_two_phase_session_move(
        &coord,
        &node_b,
        &node_a,
        tx_6,
        sid,
        NodeId::new(2),
        NodeId::new(1),
        writer_a,
    )
    .expect("higher tx_id = 6 after legacy migration must succeed");
    assert_eq!(node_a.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::MovedOut);
}

#[tokio::test]
async fn delete_session_and_fork_refuse_all_non_active_move_states_and_preserve_tx_history() {
    let node_a = SqliteSessionStore::open_in_memory().unwrap();
    let node_b = SqliteSessionStore::open_in_memory().unwrap();
    let coord = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let bid = BranchId::new(1);
    let writer_a = EngineId::new(11);
    let writer_b = EngineId::new(22);

    // 1. Frozen session: both delete_session and fork_* must fail with FenceConflict.
    let sid_frozen = SessionId::new(970);
    seed_rich_session(&node_a, sid_frozen, bid, writer_a, LeaseEpoch::new(1)).await;
    let frozen_hdr = node_a.load_header(sid_frozen).await.unwrap().unwrap();
    let freeze_fence = StorageFence {
        session_id: sid_frozen,
        branch_id: bid,
        writer_id: writer_a,
        expected_rev: frozen_hdr.revision,
        expected_lease_epoch: frozen_hdr.lease_epoch,
    };
    node_a
        .set_move_state(sid_frozen, &freeze_fence, true)
        .unwrap();
    assert_eq!(node_a.move_state(sid_frozen).unwrap(), MoveState::Frozen);
    assert!(matches!(
        node_a.delete_session(&sid_frozen),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        node_a.fork_session(sid_frozen, bid, SessionId::new(9701), None),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        node_a.fork_from_entry(sid_frozen, bid, 1, SessionId::new(9702), None, None),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        node_a.fork_session_during_turn(sid_frozen, bid, SessionId::new(9703), None),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(
        node_a
            .load_header(SessionId::new(9701))
            .await
            .unwrap()
            .is_none()
    );

    // 2. PreparingMove (source) and PreparedInbound (dest): both delete_session and fork_* fail.
    let sid_staged = SessionId::new(971);
    seed_rich_session(&node_a, sid_staged, bid, writer_a, LeaseEpoch::new(1)).await;
    let tx_stage = coord
        .reserve_next_move_tx(sid_staged, NodeId::new(1), NodeId::new(2))
        .unwrap();
    let prep = prepare_source_move_out(
        &node_a,
        tx_stage,
        sid_staged,
        NodeId::new(1),
        NodeId::new(2),
    )
    .unwrap();
    coord.register_pending_move(&prep).unwrap();
    prepare_dest_move_in(&node_b, tx_stage, &prep.bundle).unwrap();
    assert_eq!(
        node_a.move_state(sid_staged).unwrap(),
        MoveState::PreparingMove
    );
    assert_eq!(
        node_b.move_state(sid_staged).unwrap(),
        MoveState::PreparedInbound
    );

    for (store, child_base) in [(&node_a, 9710u64), (&node_b, 9720u64)] {
        assert!(matches!(
            store.delete_session(&sid_staged),
            Err(SdkError::FenceConflict(_))
        ));
        assert!(matches!(
            store.fork_session(sid_staged, bid, SessionId::new(child_base), None),
            Err(SdkError::FenceConflict(_))
        ));
        assert!(matches!(
            store.fork_from_entry(
                sid_staged,
                bid,
                1,
                SessionId::new(child_base + 1),
                None,
                None
            ),
            Err(SdkError::FenceConflict(_))
        ));
        assert!(matches!(
            store.fork_session_during_turn(sid_staged, bid, SessionId::new(child_base + 2), None),
            Err(SdkError::FenceConflict(_))
        ));
        assert!(
            store
                .load_header(SessionId::new(child_base))
                .await
                .unwrap()
                .is_none()
        );
    }

    // 3. AbortedInbound on destination: delete_session and fork_* must fail and preserve tombstone.
    abort_two_phase_move(&coord, &node_a, &node_b, tx_stage, writer_a).unwrap();
    assert_eq!(
        node_b.move_state(sid_staged).unwrap(),
        MoveState::AbortedInbound
    );
    assert!(matches!(
        node_b.delete_session(&sid_staged),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        node_b.fork_session(sid_staged, bid, SessionId::new(9730), None),
        Err(SdkError::FenceConflict(_))
    ));
    assert_eq!(
        node_b.move_state(sid_staged).unwrap(),
        MoveState::AbortedInbound
    );

    // 4. MovedOut on source: fork_* must fail, and deleting the MovedOut stub records a
    //    `was_moved_out = 1` tombstone while preserving `session_move_tx_history` so neither
    //    local `create_session` nor replayed `prepare_dest_move_in` can resurrect the old move.
    let sid_moved = SessionId::new(972);
    seed_rich_session(&node_a, sid_moved, bid, writer_a, LeaseEpoch::new(1)).await;
    let tx_commit = coord
        .reserve_next_move_tx(sid_moved, NodeId::new(1), NodeId::new(2))
        .unwrap();
    let prep_commit = prepare_source_move_out(
        &node_a,
        tx_commit,
        sid_moved,
        NodeId::new(1),
        NodeId::new(2),
    )
    .unwrap();
    coord.register_pending_move(&prep_commit).unwrap();
    prepare_dest_move_in(&node_b, tx_commit, &prep_commit.bundle).unwrap();
    coord
        .record_commit_decision(&node_a, &node_b, tx_commit, sid_moved, writer_b)
        .unwrap();
    commit_dest_move_in(&coord, &node_b, tx_commit, sid_moved, writer_b).unwrap();
    finalize_source_moved_out(&coord, &node_a, &node_b, tx_commit, sid_moved).unwrap();
    assert_eq!(node_a.move_state(sid_moved).unwrap(), MoveState::MovedOut);

    assert!(matches!(
        node_a.fork_session(sid_moved, bid, SessionId::new(9740), None),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        node_a.fork_from_entry(sid_moved, bid, 1, SessionId::new(9741), None, None),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        node_a.fork_session_during_turn(sid_moved, bid, SessionId::new(9742), None),
        Err(SdkError::FenceConflict(_))
    ));

    // Tombstone and tx history remain intact even after cleaning up the MovedOut stub:
    // local create_session and replayed prepare_dest_move_in both fail closed!
    let moved_header = node_a.load_header(sid_moved).await.unwrap().unwrap();
    node_a.delete_session(&sid_moved).unwrap();
    assert!(matches!(
        node_a.create_session(moved_header, writer_a, LeaseEpoch::new(9)),
        Err(SdkError::FenceConflict(_))
    ));
    let replay_err = prepare_dest_move_in(&node_a, tx_commit, &prep_commit.bundle)
        .expect_err("replayed prepare_dest_move_in on MovedOut source must stay blocked");
    assert!(
        matches!(replay_err, SessionMoveError::CommitAlreadyDecided { .. }),
        "expected CommitAlreadyDecided, got {replay_err:?}"
    );
}

#[tokio::test]
async fn legacy_moved_out_row_without_coordinator_id_allows_return_under_new_coordinator() {
    let cluster = Temp2pcCluster::new("legacy_moved_out_new_coord");
    let sid = SessionId::new(963);
    let bid = BranchId::new(1);
    let writer_a = EngineId::new(11);
    let writer_b = EngineId::new(22);

    // Move session A -> B at tx 5, then rewrite node_a to match a `main` database where
    // `session_move_tx_history` did not exist and `session_move_node_state.coordinator_id` is NULL.
    {
        let node_a = SqliteSessionStore::open(&cluster.source_path).unwrap();
        let node_b = SqliteSessionStore::open(&cluster.dest_path).unwrap();
        let coord1 = TwoPhaseMoveCoordinator::open(&cluster.coord_path).unwrap();
        seed_rich_session(&node_a, sid, bid, writer_a, LeaseEpoch::new(1)).await;
        execute_two_phase_session_move(
            &coord1,
            &node_a,
            &node_b,
            MoveTxId::new(5),
            sid,
            NodeId::new(1),
            NodeId::new(2),
            writer_b,
        )
        .unwrap();
    }

    {
        let raw = rusqlite::Connection::open(&cluster.source_path).unwrap();
        raw.execute_batch(
            "BEGIN IMMEDIATE;
             DELETE FROM session_move_tx_history;
             UPDATE session_move_node_state SET coordinator_id = NULL WHERE session_id = 963;
             COMMIT;",
        )
        .unwrap();
    }

    let node_a = SqliteSessionStore::open(&cluster.source_path).unwrap();
    let node_b = SqliteSessionStore::open(&cluster.dest_path).unwrap();
    let replay_coord = TwoPhaseMoveCoordinator::open_in_memory().unwrap();

    // Same exact tx_id = 5 is still refused against the legacy MovedOut row.
    let replay_err = execute_two_phase_session_move(
        &replay_coord,
        &node_b,
        &node_a,
        MoveTxId::new(5),
        sid,
        NodeId::new(2),
        NodeId::new(1),
        writer_a,
    )
    .expect_err("replaying exact tx_id = 5 against legacy MovedOut row must fail closed");
    assert!(
        matches!(
            replay_err,
            SessionMoveError::CommitAlreadyDecided { tx_id: 5 }
        ),
        "expected CommitAlreadyDecided(5), got {replay_err:?}"
    );
    // Recover node_b back to Active after the refused tx 5.
    abort_two_phase_move(&replay_coord, &node_b, &node_a, MoveTxId::new(5), writer_b).unwrap();
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::Active);

    // Moving the session back B -> A under a brand-new coordinator starting at tx_id = 1 must
    // succeed cleanly instead of comparing tx_id = 1 against another coordinator's tx_id = 5.
    let new_coord = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let tx_1 = new_coord
        .reserve_next_move_tx(sid, NodeId::new(2), NodeId::new(1))
        .unwrap();
    assert_eq!(tx_1, MoveTxId::new(1));
    execute_two_phase_session_move(
        &new_coord,
        &node_b,
        &node_a,
        tx_1,
        sid,
        NodeId::new(2),
        NodeId::new(1),
        writer_a,
    )
    .expect("new coordinator starting at tx 1 must move legacy MovedOut session back");
    assert_eq!(node_a.move_state(sid).unwrap(), MoveState::Active);
    assert_eq!(node_b.move_state(sid).unwrap(), MoveState::MovedOut);
}
