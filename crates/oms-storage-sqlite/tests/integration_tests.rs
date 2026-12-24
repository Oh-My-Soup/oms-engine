//! Integration & acceptance tests for `oms-storage-sqlite` (RFC-0001 Scenarios 4 & 10, B1, R12, R14).

#![allow(
    clippy::expect_used,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{
    path::PathBuf,
    sync::{
        Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};

use oms_contracts::{
    ArtifactDigest, BlobRef, BranchId, CanonicalMessage, ConnectionEpoch, ContentBlock,
    ContentDigest, Continuation, ContractError, DeliveryState, EffectId, EffectLifecycleState,
    EngineId, ExecutionContextScope, IdempotencyKey, InjectionReceipt, JournalEntry, LeaseEpoch,
    LogicalCallId, MessageRole, ModuleId, PromptRegion, RetentionRecord, RetentionStatus,
    SessionHeader, SessionId, StorageFence, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    GroupedExchangeCommit, MoveState, SessionForkLineage, SessionIdCounters, SqliteSessionStore,
    blob_ref_for_digest, session_blob_scope,
};
use semver::Version;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDbPath {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TempDbPath {
    fn new(prefix: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oms_storage_sqlite_{prefix}_{}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("session.sqlite3");
        Self { dir, db_path }
    }
}

impl Drop for TempDbPath {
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
        created_at_unix_ms: 1_700_000_000_000,
        updated_at_unix_ms: 1_700_000_000_000,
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
    let payload = serde_json::json!({ "op": "write_file", "seq": seq });
    let digest = ContentDigest::sha256_of(payload.to_string().as_bytes());
    JournalEntry {
        journal_seq: seq,
        session_id,
        branch_id,
        turn_id: TurnId::new(1),
        effect_id,
        logical_call_id,
        state,
        payload_digest: digest,
        payload_json: payload,
        recorded_at_unix_ms: 1_700_000_000_100 + seq,
    }
}

fn sample_message(
    entry_id: u64,
    parent_entry_id: Option<u64>,
    text: &str,
    receipts: Vec<InjectionReceipt>,
) -> CanonicalMessage {
    CanonicalMessage {
        entry_id,
        parent_entry_id,
        turn_id: TurnId::new(1),
        role: MessageRole::Assistant,
        content: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        created_at_unix_ms: 1_700_000_001_000 + entry_id,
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
        config_digest: ContentDigest::sha256_of(b"planner-config-v1"),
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

/// RFC-0001 Scenario 10:
/// Replace lease -> old writer's `append_journal_entry` & `commit_exchange_atomic` (and other
/// fenced mutations) are rejected atomically by `lease_epoch`!
#[tokio::test]
async fn scenario_10_stale_writer_rejected_after_lease_replacement() {
    let store = SqliteSessionStore::open_in_memory().expect("open in-memory store");
    let sid = SessionId::new(10);
    let bid = BranchId::new(1);
    let writer_old = EngineId::new(100);
    let writer_new = EngineId::new(200);

    let header = store
        .create_session(
            sample_header(sid, bid, writer_old, LeaseEpoch::new(1)),
            writer_old,
            LeaseEpoch::new(1),
        )
        .expect("create session");
    assert_eq!(header.revision, 0);

    // Old writer succeeds while holding epoch 1.
    let old_fence_r0 = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_old,
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    let rev1 = store
        .append_journal_entry(
            &old_fence_r0,
            sample_journal_entry(
                sid,
                bid,
                1,
                Some(EffectId::new(1)),
                Some(LogicalCallId::new(1)),
                EffectLifecycleState::Prepared,
            ),
        )
        .await
        .expect("initial append by writer_old");
    assert_eq!(rev1, 1);

    // Lease is replaced by writer_new at epoch 2.
    let replaced_header = store
        .replace_lease(sid, writer_new, LeaseEpoch::new(2))
        .expect("replace lease");
    assert_eq!(replaced_header.lease_holder, writer_new);
    assert_eq!(replaced_header.lease_epoch, LeaseEpoch::new(2));
    assert_eq!(replaced_header.revision, 1);

    // Non-monotonic lease replacement (epoch <= 2) must be rejected.
    let non_monotonic = store.replace_lease(sid, writer_old, LeaseEpoch::new(2));
    assert!(matches!(non_monotonic, Err(SdkError::StaleEpoch(_))));

    // Old writer attempts `append_journal_entry` with stale epoch 1 -> rejected atomically!
    let old_fence_r1 = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_old,
        expected_rev: 1,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    let err_append = store
        .append_journal_entry(
            &old_fence_r1,
            sample_journal_entry(
                sid,
                bid,
                2,
                Some(EffectId::new(2)),
                Some(LogicalCallId::new(2)),
                EffectLifecycleState::DispatchCommitted,
            ),
        )
        .await
        .expect_err("stale writer append must fail");
    assert!(matches!(err_append, SdkError::StaleEpoch(_)));

    // Old writer attempts `commit_exchange_atomic` with stale epoch 1 -> rejected atomically!
    let err_commit = store
        .commit_exchange_atomic(
            &old_fence_r1,
            sample_message(1, None, "stale message", vec![]),
            sample_journal_entry(
                sid,
                bid,
                2,
                Some(EffectId::new(1)),
                Some(LogicalCallId::new(1)),
                EffectLifecycleState::Recorded,
            ),
            vec![],
        )
        .await
        .expect_err("stale writer commit must fail");
    assert!(matches!(err_commit, SdkError::StaleEpoch(_)));

    // Old writer even guessing epoch 2 with wrong writer_id is rejected by lease_holder!
    let spoofed_writer_fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_old,
        expected_rev: 1,
        expected_lease_epoch: LeaseEpoch::new(2),
    };
    let err_title = store
        .update_title(&spoofed_writer_fence, "hijacked title")
        .expect_err("wrong lease_holder must fail");
    assert!(matches!(err_title, SdkError::StaleEpoch(_)));

    // Zero side-effects leaked into journal or transcript from rejected calls!
    assert_eq!(store.load_journal(sid).await.unwrap().len(), 1);
    assert_eq!(
        store.load_transcript(sid, bid).await.unwrap(),
        [] as [CanonicalMessage; 0]
    );

    // New writer with epoch 2 & rev 1 succeeds!
    let new_fence_r1 = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer_new,
        expected_rev: 1,
        expected_lease_epoch: LeaseEpoch::new(2),
    };
    let rev2 = store
        .commit_exchange_atomic(
            &new_fence_r1,
            sample_message(1, None, "authoritative message", vec![]),
            sample_journal_entry(
                sid,
                bid,
                2,
                Some(EffectId::new(1)),
                Some(LogicalCallId::new(1)),
                EffectLifecycleState::Recorded,
            ),
            vec![],
        )
        .await
        .expect("new writer commit succeeds");
    assert_eq!(rev2, 2);

    // New writer reusing stale revision (rev 1 instead of rev 2) hits FenceConflict!
    let stale_rev_err = store
        .update_title(&new_fence_r1, "stale rev title")
        .expect_err("stale revision must fail");
    assert!(matches!(stale_rev_err, SdkError::FenceConflict(_)));

    // Freezing move_state blocks mutations until unfrozen!
    let new_fence_r2 = StorageFence {
        expected_rev: 2,
        ..new_fence_r1.clone()
    };
    let rev3 = store
        .set_move_state(sid, &new_fence_r2, true)
        .expect("freeze move state");
    assert_eq!(rev3, 3);
    assert_eq!(store.move_state(sid).unwrap(), MoveState::Frozen);

    let new_fence_r3 = StorageFence {
        expected_rev: 3,
        ..new_fence_r1.clone()
    };
    let frozen_err = store
        .update_title(&new_fence_r3, "blocked while frozen")
        .expect_err("frozen move_state blocks mutations");
    assert!(matches!(frozen_err, SdkError::FenceConflict(_)));

    // Unfreezing allows mutations again.
    let rev4 = store
        .set_move_state(sid, &new_fence_r3, false)
        .expect("unfreeze move state");
    assert_eq!(rev4, 4);
    let new_fence_r4 = StorageFence {
        expected_rev: 4,
        ..new_fence_r1
    };
    let rev5 = store
        .update_title(&new_fence_r4, "valid title")
        .expect("update title after unfreeze");
    assert_eq!(rev5, 5);
    assert_eq!(
        store.get_title(sid).unwrap().as_deref(),
        Some("valid title")
    );

    // Invalidating lease blocks even current writer_id + lease_epoch.
    store.invalidate_lease(sid).expect("invalidate lease");
    let new_fence_r5 = StorageFence {
        expected_rev: 5,
        ..new_fence_r4
    };
    let invalidated_err = store
        .update_title(&new_fence_r5, "blocked after invalidation")
        .expect_err("invalidated lease must block");
    assert!(matches!(invalidated_err, SdkError::StaleEpoch(_)));
}

/// RFC-0001 Scenario 4:
/// Insert `MayHaveDispatched` (`DispatchCommitted`) journal entry on disk, close DB cleanly
/// (simulating crash), reopen from disk -> `load_pending_dispatches` surfaces the exact pending
/// effect with zero canonical transcript row!
#[tokio::test]
async fn scenario_4_crash_recovery_surfaces_pending_may_have_dispatched() {
    let tmp = TempDbPath::new("scenario4");
    let sid = SessionId::new(4);
    let bid = BranchId::new(1);
    let writer = EngineId::new(1);
    let epoch = LeaseEpoch::new(1);

    // Phase 1: Durable writes before simulated crash.
    {
        let store = SqliteSessionStore::open(&tmp.db_path).expect("open WAL db on disk");
        store
            .create_session(sample_header(sid, bid, writer, epoch), writer, epoch)
            .expect("create session");

        // Effect 1: Only reached `Authorized` (did NOT cross MayHaveDispatched) -> must NOT surface.
        let mut rev = store
            .append_journal_entry(
                &StorageFence {
                    session_id: sid,
                    branch_id: bid,
                    writer_id: writer,
                    expected_rev: 0,
                    expected_lease_epoch: epoch,
                },
                sample_journal_entry(
                    sid,
                    bid,
                    1,
                    Some(EffectId::new(1)),
                    Some(LogicalCallId::new(101)),
                    EffectLifecycleState::Authorized,
                ),
            )
            .await
            .expect("append Authorized");

        // Effect 2: Reached `DispatchCommitted` AND completed (`Completed`) -> must NOT surface.
        rev = store
            .append_journal_entry(
                &StorageFence {
                    session_id: sid,
                    branch_id: bid,
                    writer_id: writer,
                    expected_rev: rev,
                    expected_lease_epoch: epoch,
                },
                sample_journal_entry(
                    sid,
                    bid,
                    2,
                    Some(EffectId::new(2)),
                    Some(LogicalCallId::new(102)),
                    EffectLifecycleState::DispatchCommitted,
                ),
            )
            .await
            .expect("append Effect 2 DispatchCommitted");
        rev = store
            .append_journal_entry(
                &StorageFence {
                    session_id: sid,
                    branch_id: bid,
                    writer_id: writer,
                    expected_rev: rev,
                    expected_lease_epoch: epoch,
                },
                sample_journal_entry(
                    sid,
                    bid,
                    3,
                    Some(EffectId::new(2)),
                    Some(LogicalCallId::new(102)),
                    EffectLifecycleState::Completed,
                ),
            )
            .await
            .expect("append Effect 2 Completed");

        // Effect 3: Irreversible op crosses `MayHaveDispatched` (`DispatchCommitted`), then CRASH!
        rev = store
            .append_journal_entry(
                &StorageFence {
                    session_id: sid,
                    branch_id: bid,
                    writer_id: writer,
                    expected_rev: rev,
                    expected_lease_epoch: epoch,
                },
                sample_journal_entry(
                    sid,
                    bid,
                    4,
                    Some(EffectId::new(3)),
                    Some(LogicalCallId::new(103)),
                    EffectLifecycleState::DispatchCommitted,
                ),
            )
            .await
            .expect("append Effect 3 DispatchCommitted");

        // Effect 4: Crossed `DispatchCommitted` -> `Dispatched`, then CRASH!
        rev = store
            .append_journal_entry(
                &StorageFence {
                    session_id: sid,
                    branch_id: bid,
                    writer_id: writer,
                    expected_rev: rev,
                    expected_lease_epoch: epoch,
                },
                sample_journal_entry(
                    sid,
                    bid,
                    5,
                    Some(EffectId::new(4)),
                    Some(LogicalCallId::new(104)),
                    EffectLifecycleState::DispatchCommitted,
                ),
            )
            .await
            .expect("append Effect 4 DispatchCommitted");
        let _rev = store
            .append_journal_entry(
                &StorageFence {
                    session_id: sid,
                    branch_id: bid,
                    writer_id: writer,
                    expected_rev: rev,
                    expected_lease_epoch: epoch,
                },
                sample_journal_entry(
                    sid,
                    bid,
                    6,
                    Some(EffectId::new(4)),
                    Some(LogicalCallId::new(104)),
                    EffectLifecycleState::Dispatched,
                ),
            )
            .await
            .expect("append Effect 4 Dispatched");
        // Drop store handle cleanly (simulating process crash after durable WAL commit).
    }

    // Phase 2: Reopen from disk and verify exact crash recovery state.
    let reopened = SqliteSessionStore::open(&tmp.db_path).expect("reopen WAL db from disk");
    let transcript = reopened
        .load_transcript(sid, bid)
        .await
        .expect("load transcript");
    assert!(
        transcript.is_empty(),
        "incomplete crash state must NEVER appear in Canonical Transcript"
    );

    let pending = reopened
        .load_pending_dispatches(sid)
        .expect("load pending dispatches");
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].effect_id, Some(EffectId::new(3)));
    assert_eq!(pending[0].logical_call_id, Some(LogicalCallId::new(103)));
    assert_eq!(pending[0].state, EffectLifecycleState::DispatchCommitted);
    assert_eq!(pending[1].effect_id, Some(EffectId::new(4)));
    assert_eq!(pending[1].logical_call_id, Some(LogicalCallId::new(104)));
    assert_eq!(pending[1].state, EffectLifecycleState::Dispatched);

    // Reconcile Effect 3 -> OutcomeUnknown, verify only Effect 4 remains pending.
    let hdr = reopened.load_header(sid).await.unwrap().unwrap();
    let new_rev = reopened
        .append_journal_entry(
            &StorageFence {
                session_id: sid,
                branch_id: bid,
                writer_id: writer,
                expected_rev: hdr.revision,
                expected_lease_epoch: hdr.lease_epoch,
            },
            sample_journal_entry(
                sid,
                bid,
                7,
                Some(EffectId::new(3)),
                Some(LogicalCallId::new(103)),
                EffectLifecycleState::OutcomeUnknown,
            ),
        )
        .await
        .expect("record OutcomeUnknown reconciliation");
    assert_eq!(new_rev, hdr.revision + 1);

    let still_pending = reopened.load_pending_dispatches(sid).unwrap();
    assert_eq!(still_pending.len(), 1);
    assert_eq!(still_pending[0].effect_id, Some(EffectId::new(4)));
}

#[tokio::test]
async fn atomic_exchange_retention_outbox_idempotency_and_receipt_adoption() {
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let sid = SessionId::new(20);
    let bid = BranchId::new(1);
    let writer = EngineId::new(7);
    let epoch = LeaseEpoch::new(1);

    store
        .create_session(sample_header(sid, bid, writer, epoch), writer, epoch)
        .expect("create session");

    let fence = |rev: u64| StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer,
        expected_rev: rev,
        expected_lease_epoch: epoch,
    };

    // Freeze -> Submit -> Acknowledge an InjectionReceipt prior to exchange adoption.
    let rendered = b"<memory_contribution>Remember zero-copy</memory_contribution>";
    let scope = ExecutionContextScope::Session {
        session_id: sid,
        branch_id: bid,
    };
    let frozen_receipt = sample_receipt(
        "inj-turn1",
        rendered,
        scope.clone(),
        DeliveryState::Frozen,
        None,
    );
    let rev = store
        .store_frozen_receipt(&fence(0), &frozen_receipt, rendered)
        .expect("store frozen receipt");
    let (rev, _) = store
        .transition_injection_receipt(&fence(rev), "inj-turn1", DeliveryState::Submitted, None)
        .expect("Frozen -> Submitted");
    let (rev, acked_receipt) = store
        .transition_injection_receipt(
            &fence(rev),
            "inj-turn1",
            DeliveryState::Acknowledged,
            Some(1_700_000_000_500),
        )
        .expect("Submitted -> Acknowledged");
    assert_eq!(acked_receipt.delivery_state, DeliveryState::Acknowledged);

    // Also store a second receipt that stays Submitted (not yet acknowledged) — must NOT be adopted!
    let other_bytes = b"<memory_contribution>Unacknowledged turn</memory_contribution>";
    let unacked_receipt = sample_receipt(
        "inj-unacked",
        other_bytes,
        scope,
        DeliveryState::Frozen,
        None,
    );
    let rev = store
        .store_frozen_receipt(&fence(rev), &unacked_receipt, other_bytes)
        .expect("store unacked frozen receipt");
    let (rev, _) = store
        .transition_injection_receipt(&fence(rev), "inj-unacked", DeliveryState::Submitted, None)
        .expect("unacked Frozen -> Submitted");

    // Atomic exchange commit with retention outbox + receipt adoption!
    let payload_digest = ContentDigest::sha256_of(b"exchange-1-payload");
    let payload_ref = store
        .store_blob(&payload_digest, b"exchange-1-payload")
        .await
        .expect("store payload blob");

    let key1 = IdempotencyKey::new("exchange:1:oms-memory-local").unwrap();
    let retention1 = RetentionRecord {
        idempotency_key: key1.clone(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: payload_ref.clone(),
        created_at_unix_ms: 1_700_000_001_000,
        acknowledged_at_unix_ms: None,
    };

    let rev = store
        .commit_exchange_atomic(
            &fence(rev),
            sample_message(1, None, "Hello world", vec![acked_receipt]),
            sample_journal_entry(
                sid,
                bid,
                1,
                Some(EffectId::new(1)),
                Some(LogicalCallId::new(1)),
                EffectLifecycleState::Recorded,
            ),
            vec![retention1.clone()],
        )
        .await
        .expect("atomic exchange commit");

    // Verify all 4 mutations happened atomically!
    let transcript = store.load_transcript(sid, bid).await.unwrap();
    assert_eq!(transcript.len(), 1);
    assert_eq!(
        transcript[0].injection_receipts[0].delivery_state,
        DeliveryState::CanonicallyAdopted
    );

    let adopted = store.load_adopted_receipts(sid, bid).unwrap();
    assert_eq!(adopted.len(), 1);
    assert_eq!(adopted[0].injection_id, "inj-turn1");
    assert_eq!(adopted[0].delivery_state, DeliveryState::CanonicallyAdopted);
    assert_eq!(adopted[0].delivered_at_unix_ms, Some(1_700_000_000_500));

    // The unacknowledged receipt remains Submitted with delivered_at == None!
    let still_submitted = store
        .load_injection_receipt("inj-unacked")
        .unwrap()
        .unwrap();
    assert_eq!(still_submitted.delivery_state, DeliveryState::Submitted);
    assert_eq!(still_submitted.delivered_at_unix_ms, None);

    // Retention outbox has 1 pending record; acking is idempotent!
    let pending_ret = store.load_pending_retention(sid).unwrap();
    assert_eq!(pending_ret.len(), 1);
    assert_eq!(pending_ret[0].idempotency_key, key1);

    assert!(
        store
            .ack_retention_at(&fence(rev), &key1, 1_700_000_002_000)
            .unwrap()
    );
    // Idempotent no-op!
    assert!(
        !store
            .ack_retention_at(&fence(rev), &key1, 1_700_000_009_000)
            .unwrap()
    );
    assert_eq!(
        store.load_pending_retention(sid).unwrap(),
        [] as [RetentionRecord; 0]
    );

    let all_ret = store.load_all_retention(sid).unwrap();
    assert_eq!(all_ret.len(), 1);
    assert_eq!(all_ret[0].status, RetentionStatus::BackendAcknowledged);
    assert_eq!(all_ret[0].acknowledged_at_unix_ms, Some(1_700_000_002_000));

    // Duplicate idempotency key on a second exchange commit is a no-op (keeps Acknowledged)!
    let _rev = store
        .commit_exchange_atomic(
            &fence(rev),
            sample_message(2, Some(1), "Follow-up", vec![]),
            sample_journal_entry(
                sid,
                bid,
                2,
                Some(EffectId::new(2)),
                Some(LogicalCallId::new(2)),
                EffectLifecycleState::Recorded,
            ),
            vec![retention1],
        )
        .await
        .expect("duplicate idempotency key is no-op");

    assert_eq!(
        store.load_pending_retention(sid).unwrap(),
        [] as [RetentionRecord; 0]
    );
    let all_ret_after = store.load_all_retention(sid).unwrap();
    assert_eq!(all_ret_after.len(), 1);
    assert_eq!(
        all_ret_after[0].status,
        RetentionStatus::BackendAcknowledged
    );

    // Canonical transcript DAG acyclicity: parent_entry_id >= entry_id must be rejected & rollback!
    let cur_rev = store.load_header(sid).await.unwrap().unwrap().revision;
    let bad_parent_err = store
        .commit_exchange_atomic(
            &fence(cur_rev),
            sample_message(3, Some(3), "cycle attempt", vec![]),
            sample_journal_entry(
                sid,
                bid,
                3,
                Some(EffectId::new(3)),
                None,
                EffectLifecycleState::Recorded,
            ),
            vec![],
        )
        .await
        .expect_err("parent_entry_id >= entry_id must fail");
    assert!(matches!(bad_parent_err, SdkError::InvalidArgument(_)));
    assert_eq!(
        store.load_header(sid).await.unwrap().unwrap().revision,
        cur_rev
    );
}

#[tokio::test]
async fn blob_digest_verification_and_scope_checked_load() {
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let bytes = b"secret session artifact payload";
    let right_digest = ContentDigest::sha256_of(bytes);
    let wrong_digest = ContentDigest::sha256_of(b"different bytes");

    // Digest mismatch rejected BEFORE persistence.
    let err = store
        .store_blob_scoped(&session_blob_scope(SessionId::new(1)), &wrong_digest, bytes)
        .expect_err("digest mismatch must fail");
    assert!(matches!(err, SdkError::InvalidArgument(_)));

    // Persist blob under session:1 scope.
    let scope1 = session_blob_scope(SessionId::new(1));
    let scope2 = session_blob_scope(SessionId::new(2));
    let blob_ref = store
        .store_blob_scoped(&scope1, &right_digest, bytes)
        .expect("store scoped blob");
    assert_eq!(
        blob_ref.as_str(),
        format!("blob:sha256:{}", right_digest.as_hex())
    );

    // Session 1 can read it.
    let loaded = store
        .load_blob_scoped(&blob_ref, &scope1)
        .expect("authorized scope reads blob");
    assert_eq!(loaded, bytes);

    // Session 2 CANNOT read it even though it possesses the exact digest / BlobRef!
    let denied_s2 = store
        .load_blob_scoped(&blob_ref, &scope2)
        .expect_err("wrong scope must be denied");
    assert!(matches!(denied_s2, SdkError::CapabilityDenied(_)));

    // Unscoped `SessionStore::load_blob` ALSO cannot bypass scoped authorization!
    let denied_unscoped = store
        .load_blob(&blob_ref)
        .await
        .expect_err("unscoped load must not bypass session scope");
    assert!(matches!(denied_unscoped, SdkError::CapabilityDenied(_)));

    // Unscoped `SessionStore::store_blob` + `load_blob` works for explicitly unscoped blobs.
    let pub_bytes = b"public unscoped content";
    let pub_digest = ContentDigest::sha256_of(pub_bytes);
    let pub_ref = store
        .store_blob(&pub_digest, pub_bytes)
        .await
        .expect("store unscoped blob");
    assert_eq!(store.load_blob(&pub_ref).await.unwrap(), pub_bytes);

    // Missing blob returns NotFound.
    let missing_ref = BlobRef::new(format!(
        "blob:sha256:{}",
        ContentDigest::sha256_of(b"missing").as_hex()
    ))
    .unwrap();
    assert!(matches!(
        store.load_blob_scoped(&missing_ref, &scope1),
        Err(SdkError::NotFound(_))
    ));
}

#[tokio::test]
async fn injection_receipt_delivery_invariants_and_erasure() {
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let sid = SessionId::new(30);
    let bid = BranchId::new(1);
    let writer = EngineId::new(1);
    let epoch = LeaseEpoch::new(1);

    store
        .create_session(sample_header(sid, bid, writer, epoch), writer, epoch)
        .expect("create session");

    let fence = |rev: u64| StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer,
        expected_rev: rev,
        expected_lease_epoch: epoch,
    };
    let scope = ExecutionContextScope::Session {
        session_id: sid,
        branch_id: bid,
    };

    // 1. Frozen receipt with non-null delivered_at rejected!
    let bytes1 = b"frozen-1";
    let bad_frozen = sample_receipt(
        "bad-frozen",
        bytes1,
        scope.clone(),
        DeliveryState::Frozen,
        Some(123),
    );
    let err = store
        .store_frozen_receipt(&fence(0), &bad_frozen, bytes1)
        .expect_err("Frozen with delivered_at must fail");
    assert!(matches!(
        err,
        SdkError::Contract(ContractError::InvalidDeliveryState(_))
    ));

    // 2. record_injection_receipt fails if referenced blob was NOT persisted first!
    let unpersisted = sample_receipt(
        "missing-blob",
        b"never-stored",
        scope.clone(),
        DeliveryState::Frozen,
        None,
    );
    let err = store
        .record_injection_receipt(&fence(0), &unpersisted)
        .expect_err("missing blob must fail before commit");
    assert!(matches!(err, SdkError::NotFound(_)));

    // 3. Valid Frozen -> Submitted -> reject NotDelivered & DeliveryUnknown with non-null delivered_at!
    let ok_frozen = sample_receipt(
        "r-not-delivered",
        bytes1,
        scope.clone(),
        DeliveryState::Frozen,
        None,
    );
    let rev = store
        .store_frozen_receipt(&fence(0), &ok_frozen, bytes1)
        .expect("store valid frozen");
    let (rev, _) = store
        .transition_injection_receipt(
            &fence(rev),
            "r-not-delivered",
            DeliveryState::Submitted,
            None,
        )
        .expect("Frozen -> Submitted");

    let bad_not_delivered = store.transition_injection_receipt(
        &fence(rev),
        "r-not-delivered",
        DeliveryState::NotDelivered,
        Some(999),
    );
    assert!(matches!(
        bad_not_delivered,
        Err(SdkError::Contract(ContractError::InvalidDeliveryState(_)))
    ));

    let bad_unknown = store.transition_injection_receipt(
        &fence(rev),
        "r-not-delivered",
        DeliveryState::DeliveryUnknown,
        Some(999),
    );
    assert!(matches!(
        bad_unknown,
        Err(SdkError::Contract(ContractError::InvalidDeliveryState(_)))
    ));

    // Acknowledged with None delivered_at also rejected!
    let bad_ack = store.transition_injection_receipt(
        &fence(rev),
        "r-not-delivered",
        DeliveryState::Acknowledged,
        None,
    );
    assert!(matches!(
        bad_ack,
        Err(SdkError::Contract(ContractError::InvalidDeliveryState(_)))
    ));

    // Valid transition to DeliveryUnknown with delivered_at = None succeeds!
    let (rev, unknown_rec) = store
        .transition_injection_receipt(
            &fence(rev),
            "r-not-delivered",
            DeliveryState::DeliveryUnknown,
            None,
        )
        .expect("Submitted -> DeliveryUnknown (delivered_at = None)");
    assert_eq!(unknown_rec.delivery_state, DeliveryState::DeliveryUnknown);
    assert_eq!(unknown_rec.delivered_at_unix_ms, None);

    // Frozen rendered bytes remain preserved independently of DeliveryUnknown!
    let preserved = store
        .load_receipt_content("r-not-delivered", sid)
        .expect("frozen bytes preserved even on DeliveryUnknown");
    assert_eq!(preserved, bytes1);

    // Illegal transition DeliveryUnknown -> Acknowledged rejected!
    let illegal = store.transition_injection_receipt(
        &fence(rev),
        "r-not-delivered",
        DeliveryState::Acknowledged,
        Some(1234),
    );
    assert!(matches!(
        illegal,
        Err(SdkError::Contract(ContractError::InvalidDeliveryState(_)))
    ));

    // Erasure physically purges blob and revokes content loading!
    store
        .erase_receipt_content(&fence(rev), "r-not-delivered")
        .expect("erase receipt content");
    assert!(matches!(
        store.load_receipt_content("r-not-delivered", sid),
        Err(SdkError::NotFound(_))
    ));
    assert!(matches!(
        store.load_blob_scoped(&ok_frozen.rendered_content_ref, &session_blob_scope(sid)),
        Err(SdkError::NotFound(_))
    ));
}

#[tokio::test]
async fn commit_exchange_atomic_rolls_back_completely_on_unacknowledged_receipt() {
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let sid = SessionId::new(50);
    let bid = BranchId::new(1);
    let writer = EngineId::new(1);
    let epoch = LeaseEpoch::new(1);
    let scope = ExecutionContextScope::Session {
        session_id: sid,
        branch_id: bid,
    };

    store
        .create_session(sample_header(sid, bid, writer, epoch), writer, epoch)
        .expect("create session");

    let fence = |rev: u64| StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer,
        expected_rev: rev,
        expected_lease_epoch: epoch,
    };

    // Store a receipt and move it only to Submitted (NOT Acknowledged!).
    let bytes = b"submitted-only";
    let frozen = sample_receipt("inj-sub", bytes, scope, DeliveryState::Frozen, None);
    let rev = store
        .store_frozen_receipt(&fence(0), &frozen, bytes)
        .unwrap();
    let (rev, submitted) = store
        .transition_injection_receipt(&fence(rev), "inj-sub", DeliveryState::Submitted, None)
        .unwrap();

    // Attempting to canonically adopt a Submitted receipt MUST fail and roll back everything!
    let ret = RetentionRecord {
        idempotency_key: IdempotencyKey::new("exchange:1:rollback-check").unwrap(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: BlobRef::new(format!(
            "blob:sha256:{}",
            ContentDigest::sha256_of(b"rollback").as_hex()
        ))
        .unwrap(),
        created_at_unix_ms: 1000,
        acknowledged_at_unix_ms: None,
    };

    let err = store
        .commit_exchange_atomic(
            &fence(rev),
            sample_message(1, None, "must rollback", vec![submitted]),
            sample_journal_entry(
                sid,
                bid,
                1,
                Some(EffectId::new(1)),
                None,
                EffectLifecycleState::Recorded,
            ),
            vec![ret],
        )
        .await
        .expect_err("adopting unacknowledged receipt must fail");
    assert!(matches!(
        err,
        SdkError::Contract(ContractError::InvalidDeliveryState(_))
    ));

    // Zero side-effects leaked across any table!
    assert_eq!(store.load_header(sid).await.unwrap().unwrap().revision, rev);
    assert_eq!(
        store.load_transcript(sid, bid).await.unwrap(),
        [] as [CanonicalMessage; 0]
    );
    assert_eq!(
        store.load_journal(sid).await.unwrap(),
        [] as [JournalEntry; 0]
    );
    assert_eq!(
        store.load_pending_retention(sid).unwrap(),
        [] as [RetentionRecord; 0]
    );
    assert_eq!(
        store
            .load_injection_receipt("inj-sub")
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Submitted
    );
}

#[cfg(unix)]
#[test]
fn sqlite_open_enforces_0700_private_parent_and_0600_db_file() {
    use std::{
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };

    use oms_storage_sqlite::TwoPhaseMoveCoordinator;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base_dir =
        std::env::temp_dir().join(format!("oms-sqlite-perms-{}-{nanos}", std::process::id()));
    let data_dir = base_dir.join("private-db-dir");
    let session_db = data_dir.join("sessions.sqlite");
    let coord_db = data_dir.join("coord.sqlite");

    let _store = SqliteSessionStore::open(&session_db).expect("open session store");
    let _coord = TwoPhaseMoveCoordinator::open(&coord_db).expect("open 2pc coordinator");

    let dir_mode = std::fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "private parent dir must have mode 0o700");

    for db in [&session_db, &coord_db] {
        let file_mode = std::fs::metadata(db).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            file_mode,
            0o600,
            "SQLite DB `{}` must have mode 0o600",
            db.display()
        );
    }

    // Symlinked SQLite path must fail closed!
    let sym_db = data_dir.join("sym.sqlite");
    std::os::unix::fs::symlink(&session_db, &sym_db).unwrap();
    assert!(
        SqliteSessionStore::open(&sym_db).is_err(),
        "symlinked SQLite DB path must fail closed"
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}

/// The database files are created with mode `0o600`, not changed to it later. A directory in place
/// of the WAL file makes SQLite fail right after it opened the database, which shows the mode that
/// the file was created with.
#[cfg(unix)]
#[test]
fn new_database_files_are_private_before_sqlite_sets_them_up() {
    use std::os::unix::fs::PermissionsExt;

    use oms_storage_sqlite::TwoPhaseMoveCoordinator;

    let tmp = TempDbPath::new("private_from_creation");
    let coord_path = tmp.dir.join("coordinator.sqlite3");
    std::fs::create_dir(tmp.dir.join("session.sqlite3-wal")).unwrap();
    std::fs::create_dir(tmp.dir.join("coordinator.sqlite3-wal")).unwrap();

    assert!(SqliteSessionStore::open(&tmp.db_path).is_err());
    assert!(TwoPhaseMoveCoordinator::open(&coord_path).is_err());

    for db in [&tmp.db_path, &coord_path] {
        let mode = std::fs::metadata(db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "`{}`", db.display());
    }
}

/// - `commit_grouped_exchange_atomic` commits multiple canonical messages + terminal journal
///   entries + continuation + counters atomically in one `BEGIN IMMEDIATE` transaction,
/// - persists real scoped blobs for every canonical message matching `retention_records.payload_ref`
///   (and rejects dangling retention payload refs),
/// - promotes ONLY the exact `adopted_injection_ids` (never blanket-promoting unrelated Acknowledged
///   receipts on the same branch!),
/// - `record_injection_receipt_for_effect` / `store_frozen_receipt_for_effect` / `load_receipts_for_effect`
///   bind receipts to `provider_effect_id`,
/// - `load_pending_provider_outcomes` recovers completed-but-unadopted provider turns cleanly.
#[tokio::test]
async fn grouped_exchange_commit_targeted_adoption_blobs_and_provider_outcomes() {
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let sid = SessionId::new(201);
    let bid = BranchId::new(1);
    let writer = EngineId::new(7);
    let epoch = LeaseEpoch::new(1);
    let scope = ExecutionContextScope::Session {
        session_id: sid,
        branch_id: bid,
    };

    store
        .create_session(sample_header(sid, bid, writer, epoch), writer, epoch)
        .expect("create session");

    let fence = |rev: u64| StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: writer,
        expected_rev: rev,
        expected_lease_epoch: epoch,
    };

    // Persist two separate Acknowledged receipts bound to distinct provider effects (10 and 20).
    let bytes_target = b"<memory>Targeted receipt for effect 10</memory>";
    let bytes_other = b"<memory>Unrelated acknowledged receipt for effect 20</memory>";
    let r_target = sample_receipt(
        "inj-target-10",
        bytes_target,
        scope.clone(),
        DeliveryState::Frozen,
        None,
    );
    let r_other = sample_receipt(
        "inj-other-20",
        bytes_other,
        scope.clone(),
        DeliveryState::Frozen,
        None,
    );

    let rev = store
        .store_frozen_receipt_for_effect(
            &fence(0),
            &r_target,
            bytes_target,
            Some(EffectId::new(10)),
        )
        .expect("store target frozen receipt");
    let (rev, _) = store
        .transition_injection_receipt_for_effect(
            &fence(rev),
            "inj-target-10",
            DeliveryState::Submitted,
            None,
            Some(EffectId::new(10)),
        )
        .unwrap();
    let (rev, _) = store
        .transition_injection_receipt_for_effect(
            &fence(rev),
            "inj-target-10",
            DeliveryState::Acknowledged,
            Some(1_700_000_000_100),
            Some(EffectId::new(10)),
        )
        .unwrap();

    // Also exercise `record_injection_receipt_for_effect` with pre-stored blob.
    let other_digest = ContentDigest::sha256_of(bytes_other);
    store
        .store_blob_scoped(&session_blob_scope(sid), &other_digest, bytes_other)
        .unwrap();
    let rev = store
        .record_injection_receipt_for_effect(&fence(rev), &r_other, Some(EffectId::new(20)))
        .expect("record other receipt for effect 20");
    let (rev, _) = store
        .transition_injection_receipt(&fence(rev), "inj-other-20", DeliveryState::Submitted, None)
        .unwrap();
    let (rev, _) = store
        .transition_injection_receipt(
            &fence(rev),
            "inj-other-20",
            DeliveryState::Acknowledged,
            Some(1_700_000_000_200),
        )
        .unwrap();

    assert_eq!(
        store
            .load_receipts_for_effect(sid, EffectId::new(10))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .load_receipts_for_effect(sid, EffectId::new(20))
            .unwrap()
            .len(),
        1
    );

    // A provider response completed (effect 10) BEFORE canonical adoption.
    let prov_resp_payload = serde_json::json!({
        "kind": "provider_response_received",
        "response_id": "resp-10",
        "text": "Calling tool and replying"
    });
    let prov_resp_entry = JournalEntry {
        journal_seq: 1,
        session_id: sid,
        branch_id: bid,
        turn_id: TurnId::new(1),
        effect_id: Some(EffectId::new(10)),
        logical_call_id: None,
        state: EffectLifecycleState::Completed,
        payload_digest: ContentDigest::sha256_of(prov_resp_payload.to_string().as_bytes()),
        payload_json: prov_resp_payload,
        recorded_at_unix_ms: 1_700_000_000_150,
    };
    let rev = store
        .append_journal_entry(&fence(rev), prov_resp_entry)
        .await
        .expect("append provider response");

    // Completed tool call (has logical_call_id = Some) must NOT appear as a pending provider outcome.
    let tool_done = sample_journal_entry(
        sid,
        bid,
        2,
        Some(EffectId::new(11)),
        Some(LogicalCallId::new(1)),
        EffectLifecycleState::Completed,
    );
    let rev = store
        .append_journal_entry(&fence(rev), tool_done)
        .await
        .unwrap();

    let pending_outcomes = store.load_pending_provider_outcomes(sid).unwrap();
    assert_eq!(pending_outcomes.len(), 1);
    assert_eq!(pending_outcomes[0].effect_id, Some(EffectId::new(10)));

    // Build two paired canonical messages (assistant tool call + tool result) + matching retention records
    // WITHOUT calling `store_blob` manually (persisted atomically in the grouped commit!).
    let msg1 = sample_message(1, None, "Assistant tool call", vec![]);
    let msg2 = sample_message(2, Some(1), "Tool result", vec![]);
    let msg1_bytes = serde_json::to_vec(&msg1).unwrap();
    let msg2_bytes = serde_json::to_vec(&msg2).unwrap();
    let msg1_ref = blob_ref_for_digest(&ContentDigest::sha256_of(&msg1_bytes)).unwrap();
    let msg2_ref = blob_ref_for_digest(&ContentDigest::sha256_of(&msg2_bytes)).unwrap();

    let ret1 = RetentionRecord {
        idempotency_key: IdempotencyKey::new("ret:201:1:1:oms-memory-local").unwrap(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: msg1_ref.clone(),
        created_at_unix_ms: 1_700_000_001_000,
        acknowledged_at_unix_ms: None,
    };
    let ret2 = RetentionRecord {
        idempotency_key: IdempotencyKey::new("ret:201:1:2:oms-memory-local").unwrap(),
        exchange_entry_id: 2,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: sid,
        branch_id: bid,
        status: RetentionStatus::RetentionRequested,
        payload_ref: msg2_ref.clone(),
        created_at_unix_ms: 1_700_000_001_001,
        acknowledged_at_unix_ms: None,
    };

    // First verify rollback on dangling retention payload_ref, which must fail closed.
    let dangling_ret = RetentionRecord {
        idempotency_key: IdempotencyKey::new("ret:201:dangling").unwrap(),
        payload_ref: blob_ref_for_digest(&ContentDigest::sha256_of(b"never-stored-bytes")).unwrap(),
        ..ret1.clone()
    };
    let err_dangling = store
        .commit_grouped_exchange_atomic(GroupedExchangeCommit {
            fence: fence(rev),
            terminal_journal_entries: vec![],
            canonical_messages: vec![msg1.clone()],
            adopted_injection_ids: vec!["inj-target-10".to_owned()],
            retention_records: vec![dangling_ret],
            continuation_update: None,
            id_counters: None,
            replay_attachments: vec![],
        })
        .expect_err("dangling retention payload_ref must fail closed");
    assert!(matches!(err_dangling, SdkError::NotFound(_)));
    assert_eq!(
        store.load_transcript(sid, bid).await.unwrap(),
        [] as [CanonicalMessage; 0]
    );
    assert_eq!(
        store
            .load_injection_receipt("inj-target-10")
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Acknowledged
    );

    // Verify rollback when requesting an unknown injection_id in `adopted_injection_ids`.
    let err_missing_inj = store
        .commit_grouped_exchange_atomic(GroupedExchangeCommit {
            fence: fence(rev),
            terminal_journal_entries: vec![],
            canonical_messages: vec![msg1.clone()],
            adopted_injection_ids: vec!["inj-does-not-exist".to_owned()],
            retention_records: vec![],
            continuation_update: None,
            id_counters: None,
            replay_attachments: vec![],
        })
        .expect_err("missing adopted_injection_id must fail closed");
    assert!(matches!(err_missing_inj, SdkError::NotFound(_)));
    assert_eq!(
        store.load_transcript(sid, bid).await.unwrap(),
        [] as [CanonicalMessage; 0]
    );

    // Now perform the real atomic grouped commit.
    let cont = Continuation {
        connection_epoch: ConnectionEpoch::new(1),
        remote_conversation_id: None,
        previous_response_id: Some("resp-10".to_owned()),
        acknowledged_input: vec![1, 2],
        projection_digest: ContentDigest::sha256_of(b"proj-1"),
        delivered_injection_ids: None,
        expires_at_unix_ms: Some(1_700_000_060_000),
    };
    let adopt_journal = JournalEntry {
        journal_seq: 3,
        session_id: sid,
        branch_id: bid,
        turn_id: TurnId::new(1),
        effect_id: Some(EffectId::new(10)),
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(b"adopted-10"),
        payload_json: serde_json::json!({
            "kind": "grouped_exchange_recorded",
            "provider_effect_id": 10
        }),
        recorded_at_unix_ms: 1_700_000_001_005,
    };

    let new_rev = store
        .commit_grouped_exchange_atomic(GroupedExchangeCommit {
            fence: fence(rev),
            terminal_journal_entries: vec![adopt_journal],
            canonical_messages: vec![msg1, msg2],
            adopted_injection_ids: vec!["inj-target-10".to_owned()],
            retention_records: vec![ret1, ret2],
            continuation_update: Some(Some(cont.clone())),
            id_counters: Some(SessionIdCounters {
                next_run_id: 2,
                next_attempt_id: 3,
                next_batch_id: 2,
                next_trajectory_seq: 5,
                next_turn_id: 4,
                next_effect_id: 30,
                next_logical_call_id: 6,
            }),
            replay_attachments: vec![],
        })
        .expect("grouped atomic exchange commit succeeds");
    assert_eq!(new_rev, rev + 1);

    // 1. Both paired messages committed atomically with parent_seq < seq!
    let arena = store.load_transcript_arena(sid).unwrap();
    assert_eq!(arena.len(), 2);
    assert_eq!(arena[0].entry_id, 1);
    assert_eq!(arena[1].entry_id, 2);
    assert_eq!(arena[1].parent_seq, Some(arena[0].seq));

    // 2. Real scoped canonical message blobs persisted matching retention payload_refs!
    assert_eq!(
        store
            .load_blob_scoped(&msg1_ref, &session_blob_scope(sid))
            .unwrap(),
        msg1_bytes
    );
    assert_eq!(
        store
            .load_blob_scoped(&msg2_ref, &session_blob_scope(sid))
            .unwrap(),
        msg2_bytes
    );
    assert_eq!(store.load_pending_retention(sid).unwrap().len(), 2);

    // 3. ONLY `inj-target-10` promoted to CanonicallyAdopted; `inj-other-20` stayed Acknowledged!
    assert_eq!(
        store
            .load_injection_receipt("inj-target-10")
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::CanonicallyAdopted
    );
    assert_eq!(
        store
            .load_injection_receipt("inj-other-20")
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Acknowledged
    );

    // 4. Pending provider outcome for effect 10 is now resolved!
    assert_eq!(
        store.load_pending_provider_outcomes(sid).unwrap(),
        [] as [JournalEntry; 0]
    );

    // 5. Continuation and ID counters persisted atomically!
    assert_eq!(store.load_continuation(sid).unwrap(), Some(cont));
    assert_eq!(
        store.load_session_id_counters(sid).unwrap(),
        SessionIdCounters {
            next_run_id: 2,
            next_attempt_id: 3,
            next_batch_id: 2,
            next_trajectory_seq: 5,
            next_turn_id: 4,
            next_effect_id: 30,
            next_logical_call_id: 6,
        }
    );

    // Clearing continuation via `Some(None)` works cleanly.
    let cleared_rev = store
        .commit_grouped_exchange_atomic(GroupedExchangeCommit {
            fence: fence(new_rev),
            terminal_journal_entries: vec![],
            canonical_messages: vec![],
            adopted_injection_ids: vec![],
            retention_records: vec![],
            continuation_update: Some(None),
            id_counters: None,
            replay_attachments: vec![],
        })
        .expect("clear continuation");
    assert_eq!(cleared_rev, new_rev + 1);
    assert_eq!(store.load_continuation(sid).unwrap(), None);
}

/// Durable monotonic high-water ID counters survive restart, never regress, validate `StorageFence`
/// without desyncing revision, and migrate cleanly on pre-existing legacy SQLite databases.
#[tokio::test]
async fn durable_session_id_counters_monotonic_and_legacy_migration() {
    let tmp = TempDbPath::new("legacy_counters");
    let sid = SessionId::new(909);
    let bid = BranchId::new(1);
    let writer = EngineId::new(1);
    let epoch = LeaseEpoch::new(1);

    // 1. Hand-create a legacy SQLite DB WITHOUT the new columns on `sessions` / `injection_receipts`.
    {
        let conn = rusqlite::Connection::open(&tmp.db_path).expect("open raw legacy sqlite");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE sessions (
                 session_id      INTEGER PRIMARY KEY,
                 header_json     TEXT NOT NULL,
                 title           TEXT,
                 revision        INTEGER NOT NULL,
                 lease_holder    INTEGER NOT NULL,
                 lease_epoch     INTEGER NOT NULL,
                 lease_valid     INTEGER NOT NULL,
                 move_state      TEXT NOT NULL
             );
             CREATE TABLE execution_journal (
                 seq             INTEGER PRIMARY KEY AUTOINCREMENT,
                 session_id      INTEGER NOT NULL,
                 branch_id       INTEGER NOT NULL,
                 journal_seq     INTEGER NOT NULL,
                 entry_json      TEXT NOT NULL,
                 effect_id       INTEGER,
                 logical_call_id INTEGER,
                 lifecycle_state TEXT NOT NULL,
                 created_at      INTEGER NOT NULL
             );
             CREATE TABLE injection_receipts (
                 injection_id    TEXT PRIMARY KEY,
                 session_id      INTEGER NOT NULL,
                 branch_id       INTEGER NOT NULL,
                 ordering_key    TEXT NOT NULL,
                 receipt_json    TEXT NOT NULL,
                 delivery_state  TEXT NOT NULL,
                 delivered_at    INTEGER,
                 erased          INTEGER NOT NULL DEFAULT 0,
                 erased_at       INTEGER
             );",
        )
        .expect("create legacy schema");

        let hdr = sample_header(sid, bid, writer, epoch);
        conn.execute(
            "INSERT INTO sessions VALUES (?1, ?2, NULL, 0, 1, 1, 1, 'Active')",
            rusqlite::params![
                i64::try_from(sid.as_u64()).unwrap(),
                serde_json::to_string(&hdr).unwrap()
            ],
        )
        .unwrap();

        let legacy_payload = serde_json::json!({
            "kind": "provider_turn",
            "run_id": 3,
            "attempt_id": 5,
            "batch_id": 2,
            "trajectory_seq": 9
        });
        let legacy_entry = JournalEntry {
            journal_seq: 1,
            session_id: sid,
            branch_id: bid,
            turn_id: TurnId::new(1),
            effect_id: Some(EffectId::new(1)),
            logical_call_id: None,
            state: EffectLifecycleState::Recorded,
            payload_digest: ContentDigest::sha256_of(legacy_payload.to_string().as_bytes()),
            payload_json: legacy_payload,
            recorded_at_unix_ms: 1000,
        };
        conn.execute(
            "INSERT INTO execution_journal (session_id, branch_id, journal_seq, entry_json, effect_id, logical_call_id, lifecycle_state, created_at)
             VALUES (?1, 1, 1, ?2, 1, NULL, 'recorded', 1000)",
            rusqlite::params![i64::try_from(sid.as_u64()).unwrap(), serde_json::to_string(&legacy_entry).unwrap()],
        )
        .unwrap();
    }

    // 2. Open with `SqliteSessionStore::open` -> idempotent ALTER TABLE migration runs!
    {
        let store = SqliteSessionStore::open(&tmp.db_path).expect("migrate legacy DB");
        let counters = store
            .load_session_id_counters(sid)
            .expect("load counters from migrated legacy DB");
        assert_eq!(
            counters,
            SessionIdCounters {
                next_run_id: 4,
                next_attempt_id: 6,
                next_batch_id: 3,
                next_trajectory_seq: 10,
                next_turn_id: 2,
                next_effect_id: 2,
                next_logical_call_id: 1,
            }
        );

        let fence = StorageFence {
            session_id: sid,
            branch_id: bid,
            writer_id: writer,
            expected_rev: 0,
            expected_lease_epoch: epoch,
        };

        // Advance monotonically to higher values.
        store
            .advance_session_id_counters(
                sid,
                &fence,
                SessionIdCounters {
                    next_run_id: 10,
                    next_attempt_id: 20,
                    next_batch_id: 30,
                    next_trajectory_seq: 40,
                    next_turn_id: 50,
                    next_effect_id: 60,
                    next_logical_call_id: 70,
                },
            )
            .expect("advance counters");

        // Attempting to regress counters is clamped monotonically (non-decreasing!).
        store
            .advance_session_id_counters(
                sid,
                &fence,
                SessionIdCounters {
                    next_run_id: 2,
                    next_attempt_id: 25,
                    next_batch_id: 5,
                    next_trajectory_seq: 1,
                    next_turn_id: 51,
                    next_effect_id: 2,
                    next_logical_call_id: 1,
                },
            )
            .expect("monotonic non-decreasing advance");

        // Revision remains 0 so caller fence stays in sync!
        assert_eq!(store.load_header(sid).await.unwrap().unwrap().revision, 0);

        // Stale epoch is rejected!
        let stale_fence = StorageFence {
            expected_lease_epoch: LeaseEpoch::new(99),
            ..fence
        };
        assert!(matches!(
            store.advance_session_id_counters(
                sid,
                &stale_fence,
                SessionIdCounters {
                    next_run_id: 99,
                    next_attempt_id: 99,
                    next_batch_id: 99,
                    next_trajectory_seq: 99,
                    ..SessionIdCounters::default()
                }
            ),
            Err(SdkError::StaleEpoch(_))
        ));
    }

    // 3. Reopen from disk -> durable high-water counters persist!
    let reopened = SqliteSessionStore::open(&tmp.db_path).expect("reopen migrated DB");
    assert_eq!(
        reopened.load_session_id_counters(sid).unwrap(),
        SessionIdCounters {
            next_run_id: 10,
            next_attempt_id: 25,
            next_batch_id: 30,
            next_trajectory_seq: 40,
            next_turn_id: 51,
            next_effect_id: 60,
            next_logical_call_id: 70,
        }
    );
}

/// `fork_session` atomically creates an independent child session inheriting ordered canonical
/// messages, scoped blobs, and adopted receipts with fresh child-scoped `injection_id`s.
#[tokio::test]
async fn fork_session_inherits_transcript_scoped_blobs_and_child_scoped_receipts() {
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let parent_sid = SessionId::new(301);
    let child_sid = SessionId::new(302);
    let bid1 = BranchId::new(1);
    let bid2 = BranchId::new(2);
    let writer = EngineId::new(5);
    let epoch = LeaseEpoch::new(1);
    let parent_scope = ExecutionContextScope::Session {
        session_id: parent_sid,
        branch_id: bid1,
    };

    store
        .create_session(
            sample_header(parent_sid, bid1, writer, epoch),
            writer,
            epoch,
        )
        .unwrap();

    let fence = |branch: BranchId, rev: u64| StorageFence {
        session_id: parent_sid,
        branch_id: branch,
        writer_id: writer,
        expected_rev: rev,
        expected_lease_epoch: epoch,
    };

    // Persist a scoped artifact blob + an adopted receipt + an unadopted receipt on branch 1.
    let artifact_bytes = b"parent-scoped-artifact-bytes";
    let artifact_ref = store
        .store_blob_scoped(
            &session_blob_scope(parent_sid),
            &ContentDigest::sha256_of(artifact_bytes),
            artifact_bytes,
        )
        .unwrap();

    let adopted_bytes = b"<memory>Parent adopted memory block</memory>";
    let r_adopted = sample_receipt(
        "inj-parent-adopted",
        adopted_bytes,
        parent_scope.clone(),
        DeliveryState::Frozen,
        None,
    );
    let rev = store
        .store_frozen_receipt(&fence(bid1, 0), &r_adopted, adopted_bytes)
        .unwrap();
    let (rev, _) = store
        .transition_injection_receipt(
            &fence(bid1, rev),
            "inj-parent-adopted",
            DeliveryState::Submitted,
            None,
        )
        .unwrap();
    let (rev, acked) = store
        .transition_injection_receipt(
            &fence(bid1, rev),
            "inj-parent-adopted",
            DeliveryState::Acknowledged,
            Some(1_700_000_000_500),
        )
        .unwrap();

    let sub_bytes = b"<memory>Unadopted submitted block</memory>";
    let r_sub = sample_receipt(
        "inj-parent-submitted",
        sub_bytes,
        parent_scope,
        DeliveryState::Frozen,
        None,
    );
    let rev = store
        .store_frozen_receipt(&fence(bid1, rev), &r_sub, sub_bytes)
        .unwrap();
    let (rev, _) = store
        .transition_injection_receipt(
            &fence(bid1, rev),
            "inj-parent-submitted",
            DeliveryState::Submitted,
            None,
        )
        .unwrap();

    let mut msg1 = sample_message(1, None, "Parent message 1", vec![acked]);
    msg1.content.push(ContentBlock::ArtifactRef {
        blob_ref: artifact_ref.clone(),
        media_type: "text/plain".to_owned(),
        label: Some("spec.txt".to_owned()),
    });
    let rev = store
        .commit_exchange_atomic(
            &fence(bid1, rev),
            msg1,
            sample_journal_entry(
                parent_sid,
                bid1,
                1,
                None,
                None,
                EffectLifecycleState::Recorded,
            ),
            vec![],
        )
        .await
        .unwrap();

    let rev = store
        .commit_exchange_atomic(
            &fence(bid1, rev),
            sample_message(2, Some(1), "Parent message 2", vec![]),
            sample_journal_entry(
                parent_sid,
                bid1,
                2,
                None,
                None,
                EffectLifecycleState::Recorded,
            ),
            vec![],
        )
        .await
        .unwrap();

    // Also add an unrelated message on branch 2 of parent.
    let rev = store
        .commit_exchange_atomic(
            &fence(bid2, rev),
            sample_message(1, None, "Other branch message", vec![]),
            sample_journal_entry(
                parent_sid,
                bid2,
                3,
                None,
                None,
                EffectLifecycleState::Recorded,
            ),
            vec![],
        )
        .await
        .unwrap();

    // Missing parent or missing branch fails with NotFound!
    assert!(matches!(
        store.fork_session(SessionId::new(9999), bid1, child_sid, None),
        Err(SdkError::NotFound(_))
    ));
    assert!(matches!(
        store.fork_session(parent_sid, BranchId::new(99), child_sid, None),
        Err(SdkError::NotFound(_))
    ));

    // Fork branch 1 into child_sid!
    let child_hdr = store
        .fork_session(parent_sid, bid1, child_sid, Some("forked-branch-1"))
        .expect("fork_session succeeds");

    assert_eq!(child_hdr.session_id, child_sid);
    assert_eq!(child_hdr.active_branch_id, BranchId::initial());
    assert_eq!(child_hdr.revision, 0);
    assert_eq!(child_hdr.lease_epoch, LeaseEpoch::initial());
    assert_eq!(
        store.get_title(child_sid).unwrap().as_deref(),
        Some("forked-branch-1")
    );
    assert_eq!(
        store.load_session_fork_lineage(child_sid).unwrap(),
        Some(SessionForkLineage {
            parent_session_id: parent_sid,
            from_branch_id: bid1,
            label: Some("forked-branch-1".to_owned()),
        })
    );

    // Child inherited exact branch 1 transcript (2 messages, NOT branch 2).
    let child_tx = store
        .load_transcript(child_sid, BranchId::initial())
        .await
        .unwrap();
    assert_eq!(child_tx.len(), 2);
    assert_eq!(child_tx[0].entry_id, 1);
    assert_eq!(child_tx[1].entry_id, 2);

    // Child inherited adopted receipts with FRESH child-scoped injection_id (no primary key collision).
    let child_adopted = store
        .load_adopted_receipts(child_sid, BranchId::initial())
        .unwrap();
    assert_eq!(child_adopted.len(), 1);
    assert_ne!(child_adopted[0].injection_id, "inj-parent-adopted");
    assert_eq!(
        child_tx[0].injection_receipts[0].injection_id,
        child_adopted[0].injection_id
    );
    assert_eq!(
        store
            .load_receipt_content(&child_adopted[0].injection_id, child_sid)
            .unwrap(),
        adopted_bytes
    );

    // Child can read copied scoped artifact blob.
    assert_eq!(
        store
            .load_blob_scoped(&artifact_ref, &session_blob_scope(child_sid))
            .unwrap(),
        artifact_bytes
    );

    // Erasing parent's receipt does NOT affect child's independent receipt blob!
    store
        .erase_receipt_content(&fence(bid1, rev), "inj-parent-adopted")
        .unwrap();
    assert!(matches!(
        store.load_receipt_content("inj-parent-adopted", parent_sid),
        Err(SdkError::NotFound(_))
    ));
    assert_eq!(
        store
            .load_receipt_content(&child_adopted[0].injection_id, child_sid)
            .unwrap(),
        adopted_bytes
    );

    // Child mutates independently without altering parent!
    let child_rev1 = store
        .commit_exchange_atomic(
            &StorageFence {
                session_id: child_sid,
                branch_id: BranchId::initial(),
                writer_id: child_hdr.lease_holder,
                expected_rev: 0,
                expected_lease_epoch: child_hdr.lease_epoch,
            },
            sample_message(3, Some(2), "Child-only message 3", vec![]),
            sample_journal_entry(
                child_sid,
                BranchId::initial(),
                1,
                None,
                None,
                EffectLifecycleState::Recorded,
            ),
            vec![],
        )
        .await
        .expect("child appends independently");
    assert_eq!(child_rev1, 1);
    assert_eq!(
        store
            .load_transcript(child_sid, BranchId::initial())
            .await
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        store.load_transcript(parent_sid, bid1).await.unwrap().len(),
        2
    );

    // Forking into an already existing session_id fails with FenceConflict.
    assert!(matches!(
        store.fork_session(parent_sid, bid1, child_sid, None),
        Err(SdkError::FenceConflict(_))
    ));
}

/// Paginated indexed `list_sessions(limit, offset)` works across sparse IDs (`> 10_000`, e.g.
/// `99_999`) with exact ascending ordering and aggregated `message_count`.
#[tokio::test]
async fn list_sessions_paginated_sparse_ids_and_accurate_message_counts() {
    let store = SqliteSessionStore::open_in_memory().expect("open store");
    let writer = EngineId::new(1);
    let epoch = LeaseEpoch::new(1);
    let bid = BranchId::new(1);

    let fixtures: &[(u64, usize)] = &[(99_999, 3), (42, 0), (10_500, 1), (1, 2)];

    for &(sid_raw, msg_count) in fixtures {
        let sid = SessionId::new(sid_raw);
        store
            .create_session(sample_header(sid, bid, writer, epoch), writer, epoch)
            .unwrap();
        let mut rev = 0u64;
        for idx in 1..=(msg_count as u64) {
            let parent = if idx == 1 { None } else { Some(idx - 1) };
            rev = store
                .commit_exchange_atomic(
                    &StorageFence {
                        session_id: sid,
                        branch_id: bid,
                        writer_id: writer,
                        expected_rev: rev,
                        expected_lease_epoch: epoch,
                    },
                    sample_message(idx, parent, &format!("msg {idx}"), vec![]),
                    sample_journal_entry(sid, bid, idx, None, None, EffectLifecycleState::Recorded),
                    vec![],
                )
                .await
                .unwrap();
        }
    }

    // Full listing ordered by `session_id ASC` including sparse ID 99_999!
    let all = store.list_sessions(10, 0).expect("list all sessions");
    assert_eq!(all.len(), 4);
    assert_eq!(
        all.iter()
            .map(|session| (
                session.session_id.as_u64(),
                session.message_count,
                session.revision,
                session.move_state.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![
            (1, 2, 2, "Active"),
            (42, 0, 0, "Active"),
            (10_500, 1, 1, "Active"),
            (99_999, 3, 3, "Active"),
        ]
    );

    // Pagination slices!
    let page1 = store.list_sessions(2, 0).unwrap();
    assert_eq!(
        page1
            .iter()
            .map(|session| session.session_id.as_u64())
            .collect::<Vec<_>>(),
        vec![1, 42]
    );
    let page2 = store.list_sessions(2, 2).unwrap();
    assert_eq!(
        page2
            .iter()
            .map(|session| session.session_id.as_u64())
            .collect::<Vec<_>>(),
        vec![10_500, 99_999]
    );
    assert_eq!(
        store.list_sessions(2, 4).unwrap(),
        [] as [oms_storage_sqlite::SessionListItem; 0]
    );
    assert_eq!(
        store.list_sessions(0, 0).unwrap(),
        [] as [oms_storage_sqlite::SessionListItem; 0]
    );
}

/// SQLite does not wait for other connections when it switches a new database to WAL mode.
#[test]
fn a_new_database_can_be_opened_many_times_at_once() {
    let tmp = TempDbPath::new("open_at_once");
    let start = Barrier::new(8);
    for round in 0..50 {
        let path = tmp.dir.join(format!("{round}.sqlite"));
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    SqliteSessionStore::open(&path).unwrap();
                });
            }
        });
    }
}
