//! Storage integration tests: entry-level branch/fork, branch with summary, session deletion
//! with tombstones and shared-blob safety, pinning, context-reset boundaries, entry bookmark
//! labels, dedicated checkpoints, exchange-cut validation, 2PC/JSONL v4 metadata preservation,
//! fail-closed session ref resolution, bounded prompt history, and forward migration.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, ContentDigest, EffectLifecycleState, EngineId,
    ExecutionContextScope, ExecutionOwner, JournalEntry, LeaseEpoch, LogicalCallId, MessageRole,
    SessionHeader, SessionId, StorageFence, ToolCallSpec, ToolOutcome, ToolOutput, ToolResultBlock,
    TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    MoveTxId, NodeId, SessionMoveBundle, SessionMoveError, SessionRefError, SqliteSessionStore,
    TwoPhaseMoveCoordinator, abort_two_phase_move, execute_two_phase_session_move,
    prepare_dest_move_in, prepare_source_move_out, session_blob_scope,
};
use rusqlite::Connection;
use semver::Version;
use serde_json::json;

const WRITER: EngineId = EngineId::new(11);
const MAIN_BRANCH: BranchId = BranchId::new(1);

fn create_test_session(store: &SqliteSessionStore, id: u64) -> SessionId {
    let session_id = SessionId::new(id);
    let header = SessionHeader {
        session_id,
        active_branch_id: MAIN_BRANCH,
        revision: 0,
        lease_holder: WRITER,
        lease_epoch: LeaseEpoch::new(1),
        context_scope: ExecutionContextScope::Session {
            session_id,
            branch_id: MAIN_BRANCH,
        },
        schema_version: Version::new(0, 1, 0),
        created_at_unix_ms: 10_000,
        updated_at_unix_ms: 10_000,
    };
    store
        .create_session(header, WRITER, LeaseEpoch::new(1))
        .unwrap();
    session_id
}

async fn current_fence(
    store: &SqliteSessionStore,
    session_id: SessionId,
    branch_id: BranchId,
) -> StorageFence {
    let header = store.load_header(session_id).await.unwrap().unwrap();
    StorageFence {
        session_id,
        branch_id,
        writer_id: header.lease_holder,
        expected_rev: header.revision,
        expected_lease_epoch: header.lease_epoch,
    }
}

async fn append_text_entry(
    store: &SqliteSessionStore,
    session_id: SessionId,
    branch_id: BranchId,
    entry_id: u64,
    role: MessageRole,
    text: &str,
) {
    let fence = current_fence(store, session_id, branch_id).await;
    let msg = CanonicalMessage {
        entry_id,
        parent_entry_id: entry_id.checked_sub(1).filter(|parent| *parent > 0),
        turn_id: TurnId::new(entry_id.div_ceil(2)),
        role,
        content: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        created_at_unix_ms: 20_000 + entry_id,
        injection_receipts: Vec::new(),
    };
    let payload_json = json!({ "kind": "test_entry", "entry_id": entry_id });
    let journal_entry = JournalEntry {
        journal_seq: 0,
        session_id,
        branch_id,
        turn_id: msg.turn_id,
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(payload_json.to_string().as_bytes()),
        payload_json,
        recorded_at_unix_ms: 20_000 + entry_id,
    };
    store
        .commit_exchange_atomic(&fence, msg, journal_entry, Vec::new())
        .await
        .unwrap();
}

#[tokio::test]
async fn branch_and_fork_from_historical_entry_preserve_exact_prefix_and_provenance() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&store, 1);
    append_text_entry(&store, sid, MAIN_BRANCH, 1, MessageRole::User, "first q").await;
    append_text_entry(
        &store,
        sid,
        MAIN_BRANCH,
        2,
        MessageRole::Assistant,
        "first a",
    )
    .await;
    append_text_entry(&store, sid, MAIN_BRANCH, 3, MessageRole::User, "second q").await;
    append_text_entry(
        &store,
        sid,
        MAIN_BRANCH,
        4,
        MessageRole::Assistant,
        "second a",
    )
    .await;

    // 1. Branch from historical entry 2 (not tip 4!).
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (hist_branch, _) = store
        .branch_from_entry(&fence, 2, Some("rewind_experiment"))
        .unwrap();
    let hist_msgs = store.load_transcript(sid, hist_branch).await.unwrap();
    assert_eq!(hist_msgs.len(), 2);
    assert_eq!(hist_msgs[1].entry_id, 2);

    let meta = store
        .load_branch_metadata(sid, hist_branch)
        .unwrap()
        .expect("branch metadata recorded");
    assert_eq!(meta.parent_branch_id, Some(MAIN_BRANCH));
    assert_eq!(meta.branch_of_entry_id, Some(2));
    assert_eq!(meta.fork_trigger.as_deref(), Some("rewind_experiment"));
    assert_eq!(meta.summary_text, None);

    // 2. Branch with summary from entry 2 appends synthetic Developer summary entry 3.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (sum_branch, _) = store
        .branch_with_summary(&fence, 2, "Summary of abandoned branch", Some("handoff"))
        .unwrap();
    let sum_msgs = store.load_transcript(sid, sum_branch).await.unwrap();
    assert_eq!(sum_msgs.len(), 3);
    assert_eq!(sum_msgs[2].entry_id, 3);
    assert_eq!(sum_msgs[2].parent_entry_id, Some(2));
    assert_eq!(sum_msgs[2].role, MessageRole::Developer);
    assert_eq!(
        sum_msgs[2].content,
        vec![ContentBlock::Text {
            text: "Summary of abandoned branch".to_owned()
        }]
    );
    let sum_meta = store
        .load_branch_metadata(sid, sum_branch)
        .unwrap()
        .unwrap();
    assert_eq!(sum_meta.branch_of_entry_id, Some(2));
    assert_eq!(sum_meta.fork_trigger.as_deref(), Some("handoff"));
    assert_eq!(
        sum_meta.summary_text.as_deref(),
        Some("Summary of abandoned branch")
    );

    // 3. Fork into a brand-new session from historical entry 2.
    let child_id = SessionId::new(2);
    store
        .fork_from_entry(
            sid,
            MAIN_BRANCH,
            2,
            child_id,
            Some("Fork at entry 2"),
            Some("user_fork"),
        )
        .unwrap();
    let child_msgs = store.load_transcript(child_id, MAIN_BRANCH).await.unwrap();
    assert_eq!(child_msgs.len(), 2);
    assert_eq!(child_msgs[1].entry_id, 2);

    let details = store
        .load_session_fork_details(child_id)
        .unwrap()
        .expect("fork details present");
    assert_eq!(details.parent_session_id, sid);
    assert_eq!(details.from_branch_id, MAIN_BRANCH);
    assert_eq!(details.from_entry_id, Some(2));
    assert_eq!(details.fork_trigger.as_deref(), Some("user_fork"));

    // Branching/forking from a non-existent entry fails closed.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    assert!(matches!(
        store.branch_from_entry(&fence, 99, None),
        Err(SdkError::NotFound(_))
    ));
    assert!(matches!(
        store.fork_from_entry(sid, MAIN_BRANCH, 99, SessionId::new(3), None, None),
        Err(SdkError::NotFound(_))
    ));
}

#[tokio::test]
async fn delete_session_removes_rows_and_unreferenced_blobs_while_keeping_shared_blobs() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid_one = create_test_session(&store, 1);
    let sid_two = create_test_session(&store, 2);
    append_text_entry(&store, sid_one, MAIN_BRANCH, 1, MessageRole::User, "hi").await;

    let exclusive_bytes = b"exclusive-session-one-payload";
    let exclusive_digest = ContentDigest::sha256_of(exclusive_bytes);
    let exclusive_ref = store
        .store_blob_scoped(
            &session_blob_scope(sid_one),
            &exclusive_digest,
            exclusive_bytes,
        )
        .unwrap();

    let shared_bytes = b"shared-between-sessions";
    let shared_digest = ContentDigest::sha256_of(shared_bytes);
    let shared_ref = store
        .store_blob_scoped(&session_blob_scope(sid_one), &shared_digest, shared_bytes)
        .unwrap();
    store
        .store_blob_scoped(&session_blob_scope(sid_two), &shared_digest, shared_bytes)
        .unwrap();

    let report = store.delete_session(&sid_one).unwrap();
    assert_eq!(report.session_id, sid_one);
    assert_eq!(report.removed_blobs, 1);
    assert_eq!(report.freed_bytes, exclusive_bytes.len() as u64);

    assert!(store.load_header(sid_one).await.unwrap().is_none());
    assert!(matches!(
        store.load_blob_scoped(&exclusive_ref, &session_blob_scope(sid_one)),
        Err(SdkError::NotFound(_))
    ));
    // Shared blob stays readable by session 2!
    assert_eq!(
        store
            .load_blob_scoped(&shared_ref, &session_blob_scope(sid_two))
            .unwrap(),
        shared_bytes
    );
    // Deleting again fails closed with NotFound.
    assert!(matches!(
        store.delete_session(&sid_one),
        Err(SdkError::NotFound(_))
    ));
}

#[tokio::test]
async fn pin_reset_boundary_and_entry_labels_preserve_audit_history() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid_a = create_test_session(&store, 1);
    let sid_b = create_test_session(&store, 2);
    append_text_entry(&store, sid_a, MAIN_BRANCH, 1, MessageRole::User, "old").await;
    append_text_entry(&store, sid_a, MAIN_BRANCH, 2, MessageRole::Assistant, "ans").await;
    append_text_entry(&store, sid_b, MAIN_BRANCH, 1, MessageRole::User, "newer").await;

    // Pin session A and verify summaries & listings expose `pinned` and prioritize it.
    assert!(!store.is_session_pinned(&sid_a).unwrap());
    store.set_session_pin(&sid_a, true).unwrap();
    assert!(store.is_session_pinned(&sid_a).unwrap());

    let recent = store.list_recent_sessions(10).unwrap();
    assert_eq!(recent[0].header.session_id, sid_a);
    assert!(recent[0].pinned);
    assert!(!recent[1].pinned);

    let listed = store.list_sessions(10, 0).unwrap();
    assert!(listed[0].pinned);
    assert!(!listed[1].pinned);

    // Entry bookmark labels: set, update, list, clear (all fenced under StorageFence CAS).
    let fence = current_fence(&store, sid_a, MAIN_BRANCH).await;
    let (lbl, _) = store.set_entry_label(&fence, 2, "good-state").unwrap();
    assert_eq!(lbl.label, "good-state");
    let fence = current_fence(&store, sid_a, MAIN_BRANCH).await;
    store
        .set_entry_label(&fence, 2, "verified-checkpoint")
        .unwrap();
    let labels = store.list_entry_labels(&sid_a, &MAIN_BRANCH).unwrap();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].label, "verified-checkpoint");
    let fence = current_fence(&store, sid_a, MAIN_BRANCH).await;
    assert!(store.clear_entry_label(&fence, 2).unwrap().0);
    let fence = current_fence(&store, sid_a, MAIN_BRANCH).await;
    assert!(!store.clear_entry_label(&fence, 2).unwrap().0);

    // Durable context-reset boundary (`/clear`) preserves full audit transcript while slicing active view!
    let fence = current_fence(&store, sid_a, MAIN_BRANCH).await;
    let (boundary, _) = store.insert_reset_boundary(&fence, "user /clear").unwrap();
    assert_eq!(boundary.after_entry_id, 2);
    assert_eq!(boundary.reason, "user /clear");

    append_text_entry(
        &store,
        sid_a,
        MAIN_BRANCH,
        3,
        MessageRole::User,
        "fresh topic after clear",
    )
    .await;

    // Full audit log still has all 3 entries!
    assert_eq!(
        store
            .load_transcript(sid_a, MAIN_BRANCH)
            .await
            .unwrap()
            .len(),
        3
    );
    // Active transcript since reset has ONLY entry 3!
    let active = store
        .load_active_transcript_since_reset(&sid_a, &MAIN_BRANCH)
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].entry_id, 3);
}

#[tokio::test]
async fn resolve_session_ref_handles_uuid_prefix_title_and_fails_closed_on_ambiguity() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid_1 = create_test_session(&store, 1);
    let sid_2 = create_test_session(&store, 2);
    let sid_3 = create_test_session(&store, 3);

    let uuid_1 = store
        .set_session_uuid(&sid_1, "aaaa1111-2222-4333-8444-555555555551")
        .unwrap();
    let _uuid_2 = store
        .set_session_uuid(&sid_2, "aaaa1111-9999-4333-8444-555555555552")
        .unwrap();
    let _uuid_3 = store
        .set_session_uuid(&sid_3, "bbbb0000-1111-4222-8333-444444444443")
        .unwrap();

    for (sid, title) in [
        (sid_1, "Refactor auth broker"),
        (sid_2, "Refactor compaction loop"),
        (sid_3, "Investigate SQLite WAL bug"),
    ] {
        let fence = current_fence(&store, sid, MAIN_BRANCH).await;
        store.update_title(&fence, title).unwrap();
    }

    // Exact UUID succeeds.
    assert_eq!(
        store.resolve_session_ref(&uuid_1).unwrap().session_id,
        sid_1
    );
    // Unique UUID prefix succeeds.
    assert_eq!(
        store.resolve_session_ref("bbbb0000").unwrap().session_id,
        sid_3
    );
    // Ambiguous UUID prefix fails closed listing both candidates!
    match store.resolve_session_ref("aaaa1111").unwrap_err() {
        SessionRefError::Ambiguous { candidates, .. } => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].session_id, sid_1);
            assert_eq!(candidates[1].session_id, sid_2);
        }
        other => panic!("expected Ambiguous error, got {other:?}"),
    }

    // Unique title prefix & substring succeed (case-insensitive).
    assert_eq!(
        store.resolve_session_ref("investigate").unwrap().session_id,
        sid_3
    );
    assert_eq!(
        store.resolve_session_ref("COMPACTION").unwrap().session_id,
        sid_2
    );

    // Ambiguous title prefix fails closed listing both candidates!
    match store.resolve_session_ref("refactor").unwrap_err() {
        SessionRefError::Ambiguous { candidates, .. } => {
            assert_eq!(candidates.len(), 2);
        }
        other => panic!("expected Ambiguous error, got {other:?}"),
    }

    assert!(matches!(
        store.resolve_session_ref("nonexistent-xyz"),
        Err(SessionRefError::NotFound { .. })
    ));
    assert_eq!(
        store.resolve_session_ref("   ").unwrap_err(),
        SessionRefError::EmptyQuery
    );
}

#[test]
fn prompt_history_persists_searches_and_enforces_row_bound() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid_1 = create_test_session(&store, 1);
    let sid_2 = create_test_session(&store, 2);

    store
        .record_prompt_history_bounded(Some(sid_1), "fix 100% cpu spike", 3)
        .unwrap();
    store
        .record_prompt_history_bounded(Some(sid_1), "audit auth_token handling", 3)
        .unwrap();
    store
        .record_prompt_history_bounded(Some(sid_2), "implement sqlite session storage", 3)
        .unwrap();
    // 4th insert prunes the oldest entry because max_rows = 3.
    store
        .record_prompt_history_bounded(Some(sid_2), "run full cargo clippy", 3)
        .unwrap();

    let all = store.list_prompt_history(10, 0).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].prompt_text, "run full cargo clippy");
    assert_eq!(all[2].prompt_text, "audit auth_token handling");

    // Search escapes LIKE wildcards (`_`) so `auth_token` matches literally!
    let hits = store.search_prompt_history("auth_token", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].prompt_text, "audit auth_token handling");

    // Deleting session 1 does NOT wipe cross-session prompt history!
    store.delete_session(&sid_1).unwrap();
    assert_eq!(store.list_prompt_history(10, 0).unwrap().len(), 3);
}

#[tokio::test]
async fn forward_schema_migration_upgrades_legacy_db_with_zero_data_loss() {
    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    let dir_path = std::env::temp_dir().join(format!(
        "oms_legacy_schema_migration_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir_path).unwrap();
    let _guard = TempDirGuard(dir_path.clone());
    let db_path = dir_path.join("legacy_sessions.sqlite3");

    // Simulate a legacy database lacking `pinned`, `session_uuid`, `fork_from_entry_id`,
    // `fork_trigger`, `branch_metadata`, `entry_labels`, `session_checkpoints`,
    // `context_reset_boundaries`, `prompt_history`, and `deleted_sessions`.
    let legacy_header = SessionHeader {
        session_id: SessionId::new(7),
        active_branch_id: MAIN_BRANCH,
        revision: 1,
        lease_holder: WRITER,
        lease_epoch: LeaseEpoch::new(1),
        context_scope: ExecutionContextScope::UserGlobal,
        schema_version: Version::new(0, 1, 0),
        created_at_unix_ms: 5_000,
        updated_at_unix_ms: 6_000,
    };
    let legacy_msg = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::new(1),
        role: MessageRole::User,
        content: vec![ContentBlock::Text {
            text: "surviving legacy message".to_owned(),
        }],
        created_at_unix_ms: 5_500,
        injection_receipts: Vec::new(),
    };
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE sessions (
                 session_id INTEGER PRIMARY KEY,
                 header_json TEXT NOT NULL,
                 title TEXT,
                 revision INTEGER NOT NULL,
                 lease_holder INTEGER NOT NULL,
                 lease_epoch INTEGER NOT NULL,
                 lease_valid INTEGER NOT NULL,
                 move_state TEXT NOT NULL
             );
             CREATE TABLE canonical_transcript (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 session_id INTEGER NOT NULL,
                 branch_id INTEGER NOT NULL,
                 entry_id INTEGER NOT NULL,
                 parent_seq INTEGER,
                 parent_entry_id INTEGER,
                 message_json TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE injection_receipts (
                 injection_id TEXT PRIMARY KEY,
                 session_id INTEGER NOT NULL,
                 branch_id INTEGER NOT NULL,
                 ordering_key TEXT NOT NULL,
                 receipt_json TEXT NOT NULL,
                 delivery_state TEXT NOT NULL,
                 delivered_at INTEGER,
                 erased INTEGER NOT NULL DEFAULT 0,
                 erased_at INTEGER
             );
             CREATE TABLE blob_scopes (
                 blob_ref TEXT NOT NULL,
                 session_scope TEXT NOT NULL,
                 PRIMARY KEY (blob_ref, session_scope)
             );
             CREATE TABLE retention_outbox (
                 idempotency_key TEXT PRIMARY KEY,
                 session_id INTEGER NOT NULL,
                 branch_id INTEGER NOT NULL,
                 module_id TEXT NOT NULL,
                 record_json TEXT NOT NULL,
                 status TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 acked_at INTEGER
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sessions VALUES (7, ?1, 'Legacy Session', 1, 11, 1, 1, 'Active')",
            [serde_json::to_string(&legacy_header).unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO canonical_transcript (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
             VALUES (7, 1, 1, NULL, NULL, ?1, 5500)",
            [serde_json::to_string(&legacy_msg).unwrap()],
        )
        .unwrap();
    }

    // Open with current `SqliteSessionStore::open`: additive migration runs idempotently!
    let store = SqliteSessionStore::open(&db_path).unwrap();
    let migrated_msgs = store
        .load_transcript(SessionId::new(7), MAIN_BRANCH)
        .await
        .unwrap();
    assert_eq!(migrated_msgs, vec![legacy_msg]);

    // Legacy session received a deterministic UUID and default `pinned = false`.
    let summary = store
        .load_session_summary(SessionId::new(7))
        .unwrap()
        .unwrap();
    assert!(!summary.pinned);
    assert_eq!(summary.title.as_deref(), Some("Legacy Session"));
    let uuid = store.session_uuid(&SessionId::new(7)).unwrap();
    assert_eq!(uuid.len(), 36);
    assert_eq!(
        store.resolve_session_ref(&uuid).unwrap().session_id,
        SessionId::new(7)
    );
}

#[tokio::test]
async fn reset_boundary_and_entry_label_mutations_enforce_lease_fencing() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&store, 20);
    append_text_entry(&store, sid, MAIN_BRANCH, 1, MessageRole::User, "hello").await;

    let stale_fence = current_fence(&store, sid, MAIN_BRANCH).await;
    // Take over lease as a new writer at epoch 2.
    store
        .replace_lease(sid, EngineId::new(22), LeaseEpoch::new(2))
        .unwrap();

    // Stale writer MUST fail with StaleEpoch on reset boundary and entry label mutations.
    assert!(matches!(
        store.insert_reset_boundary(&stale_fence, "stale clear"),
        Err(SdkError::StaleEpoch(_))
    ));
    assert_eq!(
        store
            .load_reset_boundaries(&sid, &MAIN_BRANCH)
            .unwrap()
            .len(),
        0
    );

    assert!(matches!(
        store.set_entry_label(&stale_fence, 1, "stale-label"),
        Err(SdkError::StaleEpoch(_))
    ));
    assert_eq!(
        store.list_entry_labels(&sid, &MAIN_BRANCH).unwrap().len(),
        0
    );

    assert!(matches!(
        store.clear_entry_label(&stale_fence, 1),
        Err(SdkError::StaleEpoch(_))
    ));

    // Active writer with fresh lease succeeds and advances revision.
    let live_fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (label, rev_after_label) = store
        .set_entry_label(&live_fence, 1, "active-label")
        .unwrap();
    assert_eq!(label.label, "active-label");
    assert_eq!(rev_after_label, live_fence.expected_rev + 1);

    let live_fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (boundary, rev_after_clear) = store
        .insert_reset_boundary(&live_fence, "active clear")
        .unwrap();
    assert_eq!(boundary.after_entry_id, 1);
    assert_eq!(rev_after_clear, live_fence.expected_rev + 1);
}

#[tokio::test]
async fn branch_and_fork_copy_reset_boundaries_up_to_cutoff() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&store, 30);
    append_text_entry(&store, sid, MAIN_BRANCH, 1, MessageRole::User, "pre-clear").await;
    append_text_entry(
        &store,
        sid,
        MAIN_BRANCH,
        2,
        MessageRole::Assistant,
        "pre-clear reply",
    )
    .await;

    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    store.insert_reset_boundary(&fence, "first clear").unwrap();

    append_text_entry(&store, sid, MAIN_BRANCH, 3, MessageRole::User, "post-clear").await;
    append_text_entry(
        &store,
        sid,
        MAIN_BRANCH,
        4,
        MessageRole::Assistant,
        "post-clear reply",
    )
    .await;

    // 1. Branch from entry 4 (past boundary at 2) preserves boundary at 2.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (branch_past, _) = store.branch_from_entry(&fence, 4, Some("past")).unwrap();
    let active_past = store
        .load_active_transcript_since_reset(&sid, &branch_past)
        .unwrap();
    assert_eq!(active_past.len(), 2);
    assert_eq!(active_past[0].entry_id, 3);
    assert_eq!(active_past[1].entry_id, 4);

    // 2. Branch from entry 3 (immediately past boundary at 2) preserves boundary at 2.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (branch_three, _) = store
        .branch_from_entry(&fence, 3, Some("after_reset"))
        .unwrap();
    let three_boundaries = store.load_reset_boundaries(&sid, &branch_three).unwrap();
    assert_eq!(three_boundaries.len(), 1);
    assert_eq!(three_boundaries[0].after_entry_id, 2);
    let active_three = store
        .load_active_transcript_since_reset(&sid, &branch_three)
        .unwrap();
    assert_eq!(active_three.len(), 1);
    assert_eq!(active_three[0].entry_id, 3);

    // 3. Branch from exact boundary entry 2 (right before `/clear`) MUST NOT copy the boundary
    //    at `after_entry_id == 2`, so entries 1 and 2 remain visible on the rewound branch.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (branch_exact, _) = store
        .branch_from_entry(&fence, 2, Some("rewind_before_clear"))
        .unwrap();
    assert_eq!(
        store
            .load_reset_boundaries(&sid, &branch_exact)
            .unwrap()
            .len(),
        0
    );
    let active_exact = store
        .load_active_transcript_since_reset(&sid, &branch_exact)
        .unwrap();
    assert_eq!(active_exact.len(), 2);
    assert_eq!(active_exact[0].entry_id, 1);
    assert_eq!(active_exact[1].entry_id, 2);

    // 4. Fork from exact boundary entry 2 also omits the boundary at `after_entry_id == 2`.
    let forked_exact_sid = SessionId::new(32);
    store
        .fork_from_entry(
            sid,
            MAIN_BRANCH,
            2,
            forked_exact_sid,
            Some("fork_at_2"),
            None,
        )
        .unwrap();
    assert_eq!(
        store
            .load_reset_boundaries(&forked_exact_sid, &MAIN_BRANCH)
            .unwrap()
            .len(),
        0
    );
    let active_forked_exact = store
        .load_active_transcript_since_reset(&forked_exact_sid, &MAIN_BRANCH)
        .unwrap();
    assert_eq!(active_forked_exact.len(), 2);
    assert_eq!(active_forked_exact[1].entry_id, 2);

    // 5. Branch from entry 1 (before boundary at 2) omits boundary at 2.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (branch_before, _) = store.branch_from_entry(&fence, 1, Some("before")).unwrap();
    assert_eq!(
        store
            .load_reset_boundaries(&sid, &branch_before)
            .unwrap()
            .len(),
        0
    );
    let active_before = store
        .load_active_transcript_since_reset(&sid, &branch_before)
        .unwrap();
    assert_eq!(active_before.len(), 1);
    assert_eq!(active_before[0].entry_id, 1);

    // 6. Full session fork preserves reset boundaries too.
    let forked_sid = SessionId::new(31);
    store
        .fork_session(sid, MAIN_BRANCH, forked_sid, Some("forked"))
        .unwrap();
    let active_forked = store
        .load_active_transcript_since_reset(&forked_sid, &MAIN_BRANCH)
        .unwrap();
    assert_eq!(active_forked.len(), 2);
    assert_eq!(active_forked[0].entry_id, 3);
}

#[tokio::test]
async fn resolve_session_ref_prioritizes_exact_numeric_id_over_short_uuid_prefixes() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid_one = create_test_session(&store, 1);
    let sid_two = create_test_session(&store, 2);
    let sid_three = create_test_session(&store, 3);

    // Deliberately assign UUIDs starting with `1` and `0001` to OTHER sessions so a naive
    // Tier-3 1-char UUID prefix matcher would either hijack or fail Ambiguous on `"1"`.
    store
        .set_session_uuid(&sid_one, "deadbeef-0000-4000-8000-000000000001")
        .unwrap();
    store
        .set_session_uuid(&sid_two, "1111aaaa-0000-4000-8000-000000000002")
        .unwrap();
    store
        .set_session_uuid(&sid_three, "0001bbbb-0000-4000-8000-000000000003")
        .unwrap();

    // Exact numeric ID `"1"` MUST resolve to `sid_one` (NOT `sid_two` and NOT `Ambiguous`).
    assert_eq!(store.resolve_session_ref("1").unwrap().session_id, sid_one);
    assert_eq!(store.resolve_session_ref("2").unwrap().session_id, sid_two);

    // A 4-char UUID prefix with a leading zero (`"0001"`) resolves to `sid_three` via UUID prefix!
    assert_eq!(
        store.resolve_session_ref("0001").unwrap().session_id,
        sid_three
    );
    // A 4-char UUID prefix (`"1111"`) resolves to `sid_two` when no `SessionId(1111)` exists.
    assert_eq!(
        store.resolve_session_ref("1111").unwrap().session_id,
        sid_two
    );

    // A 1-char query `"d"` does not accidentally match `"deadbeef-..."`.
    assert!(matches!(
        store.resolve_session_ref("d"),
        Err(SessionRefError::NotFound { .. })
    ));
}

async fn append_blocks_entry(
    store: &SqliteSessionStore,
    session_id: SessionId,
    branch_id: BranchId,
    entry_id: u64,
    role: MessageRole,
    content: Vec<ContentBlock>,
) {
    let fence = current_fence(store, session_id, branch_id).await;
    let msg = CanonicalMessage {
        entry_id,
        parent_entry_id: entry_id.checked_sub(1).filter(|parent| *parent > 0),
        turn_id: TurnId::new(entry_id),
        role,
        content,
        created_at_unix_ms: 30_000 + entry_id,
        injection_receipts: Vec::new(),
    };
    let payload_json = json!({ "kind": "test_blocks_entry", "entry_id": entry_id });
    let journal_entry = JournalEntry {
        journal_seq: 0,
        session_id,
        branch_id,
        turn_id: msg.turn_id,
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(payload_json.to_string().as_bytes()),
        payload_json,
        recorded_at_unix_ms: 30_000 + entry_id,
    };
    store
        .commit_exchange_atomic(&fence, msg, journal_entry, Vec::new())
        .await
        .unwrap();
}

fn host_tool_call(call_id: u64, name: &str) -> ContentBlock {
    ContentBlock::ToolCall(ToolCallSpec {
        logical_call_id: LogicalCallId::new(call_id),
        provider_call_id: None,
        provider_item_id: None,
        execution_owner: ExecutionOwner::Host,
        tool_name: name.to_owned(),
        arguments_json: json!({ "id": call_id }),
    })
}

fn completed_tool_result(call_id: u64, name: &str, text: &str) -> ContentBlock {
    ContentBlock::ToolResult(ToolResultBlock {
        logical_call_id: LogicalCallId::new(call_id),
        provider_call_id: None,
        provider_item_id: None,
        tool_name: name.to_owned(),
        outcome: ToolOutcome::Completed {
            output: ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: text.to_owned(),
                }],
                artifacts: Vec::new(),
                details_json: json!(null),
                is_error: false,
            },
        },
    })
}

#[tokio::test]
async fn checkpoints_and_bookmarks_stay_isolated_support_co_location_and_copy_on_branch_and_fork() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&store, 40);
    append_text_entry(&store, sid, MAIN_BRANCH, 1, MessageRole::User, "q1").await;
    append_text_entry(&store, sid, MAIN_BRANCH, 2, MessageRole::Assistant, "a1").await;
    append_text_entry(&store, sid, MAIN_BRANCH, 3, MessageRole::User, "q2").await;
    append_text_entry(&store, sid, MAIN_BRANCH, 4, MessageRole::Assistant, "a2").await;

    // A bookmark named `"checkpoint:x"` lives strictly in `entry_labels`, never in checkpoints.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    store
        .set_entry_label(&fence, 2, "checkpoint:decoy")
        .unwrap();
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    store.set_entry_label(&fence, 4, "tip-bookmark").unwrap();
    assert_eq!(store.list_checkpoints(&sid, &MAIN_BRANCH).unwrap().len(), 0);

    // Two distinct checkpoints CAN sit at the same `entry_id = 2` without touching `entry_labels`.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (cp_alpha, _) = store.create_checkpoint(&fence, "alpha", 2).unwrap();
    assert_eq!(cp_alpha.name, "alpha");
    assert_eq!(cp_alpha.entry_id, 2);

    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let cp_payload = json!({ "kind": "checkpoint_created", "name": "beta", "entry_id": 2 });
    let cp_journal = JournalEntry {
        journal_seq: 0,
        session_id: sid,
        branch_id: MAIN_BRANCH,
        turn_id: TurnId::new(1),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(cp_payload.to_string().as_bytes()),
        payload_json: cp_payload,
        recorded_at_unix_ms: 40_002,
    };
    let (cp_beta, _) = store
        .create_checkpoint_with_journal(&fence, "beta", 2, cp_journal)
        .unwrap();
    assert_eq!(cp_beta.name, "beta");
    assert_eq!(cp_beta.entry_id, 2);

    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    store.create_checkpoint(&fence, "late", 4).unwrap();

    // Duplicate checkpoint name fails closed with FenceConflict (never silently overwrites).
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    assert!(matches!(
        store.create_checkpoint(&fence, "alpha", 2),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        store.create_checkpoint(&fence, "alpha", 4),
        Err(SdkError::FenceConflict(_))
    ));
    // Non-existent entry and entry_id 0 fail closed.
    assert!(matches!(
        store.create_checkpoint(&fence, "missing", 99),
        Err(SdkError::NotFound(_))
    ));
    assert!(matches!(
        store.create_checkpoint(&fence, "zero", 0),
        Err(SdkError::InvalidArgument(_))
    ));

    // Entry bookmark at entry 2 survived both checkpoints intact.
    let main_labels = store.list_entry_labels(&sid, &MAIN_BRANCH).unwrap();
    assert_eq!(main_labels.len(), 2);
    assert_eq!(main_labels[0].entry_id, 2);
    assert_eq!(main_labels[0].label, "checkpoint:decoy");

    // Journal entry from `create_checkpoint_with_journal` was persisted atomically.
    let journal = store.load_journal(sid).await.unwrap();
    assert!(
        journal
            .iter()
            .any(|entry| entry.payload_json["kind"] == "checkpoint_created")
    );

    // Branch from entry 2 copies checkpoints AND bookmarks `<= 2` (and omits entry 4's).
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (branch_id, _) = store.branch_from_entry(&fence, 2, Some("rewind")).unwrap();
    let branch_cps = store.list_checkpoints(&sid, &branch_id).unwrap();
    let branch_cp_names: Vec<&str> = branch_cps.iter().map(|cp| cp.name.as_str()).collect();
    assert_eq!(branch_cp_names, vec!["alpha", "beta"]);
    let branch_labels = store.list_entry_labels(&sid, &branch_id).unwrap();
    assert_eq!(branch_labels.len(), 1);
    assert_eq!(branch_labels[0].label, "checkpoint:decoy");

    // Fork from entry 2 copies checkpoints AND bookmarks `<= 2`.
    let fork_cut_sid = SessionId::new(41);
    store
        .fork_from_entry(sid, MAIN_BRANCH, 2, fork_cut_sid, Some("fork_cut"), None)
        .unwrap();
    let fork_cut_cps = store.list_checkpoints(&fork_cut_sid, &MAIN_BRANCH).unwrap();
    assert_eq!(fork_cut_cps.len(), 2);
    let fork_cut_labels = store
        .list_entry_labels(&fork_cut_sid, &MAIN_BRANCH)
        .unwrap();
    assert_eq!(fork_cut_labels.len(), 1);
    assert_eq!(fork_cut_labels[0].label, "checkpoint:decoy");

    // Full session fork copies ALL checkpoints and ALL bookmarks.
    let full_fork_sid = SessionId::new(42);
    store
        .fork_session(sid, MAIN_BRANCH, full_fork_sid, Some("full_fork"))
        .unwrap();
    let full_fork_cps = store
        .list_checkpoints(&full_fork_sid, &MAIN_BRANCH)
        .unwrap();
    let full_fork_names: Vec<&str> = full_fork_cps.iter().map(|cp| cp.name.as_str()).collect();
    assert_eq!(full_fork_names, vec!["alpha", "beta", "late"]);
    let full_fork_labels = store
        .list_entry_labels(&full_fork_sid, &MAIN_BRANCH)
        .unwrap();
    assert_eq!(full_fork_labels.len(), 2);
}

#[tokio::test]
async fn branch_and_fork_refuse_mid_exchange_cuts_and_unanswered_tool_calls() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&store, 50);

    append_text_entry(&store, sid, MAIN_BRANCH, 1, MessageRole::User, "run tools").await;
    append_blocks_entry(
        &store,
        sid,
        MAIN_BRANCH,
        2,
        MessageRole::Assistant,
        vec![host_tool_call(10, "read_a"), host_tool_call(11, "read_b")],
    )
    .await;
    append_blocks_entry(
        &store,
        sid,
        MAIN_BRANCH,
        3,
        MessageRole::Tool,
        vec![completed_tool_result(10, "read_a", "res_a")],
    )
    .await;
    append_blocks_entry(
        &store,
        sid,
        MAIN_BRANCH,
        4,
        MessageRole::Tool,
        vec![completed_tool_result(11, "read_b", "res_b")],
    )
    .await;
    append_text_entry(&store, sid, MAIN_BRANCH, 5, MessageRole::Assistant, "done").await;

    // Cutting at entry 2 (assistant tool call) or entry 3 (only 1 of 2 results) MUST fail closed.
    for invalid_cut in [2u64, 3u64] {
        let fence = current_fence(&store, sid, MAIN_BRANCH).await;
        assert!(matches!(
            store.branch_from_entry(&fence, invalid_cut, None),
            Err(SdkError::InvalidArgument(_))
        ));
        assert!(matches!(
            store.branch_with_summary(&fence, invalid_cut, "summary", None),
            Err(SdkError::InvalidArgument(_))
        ));
        assert!(matches!(
            store.fork_from_entry(
                sid,
                MAIN_BRANCH,
                invalid_cut,
                SessionId::new(500 + invalid_cut),
                None,
                None
            ),
            Err(SdkError::InvalidArgument(_))
        ));
    }

    // Cutting at entry 4 (after all tool results for the exchange) succeeds for all three APIs.
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (complete_branch, _) = store.branch_from_entry(&fence, 4, None).unwrap();
    assert_eq!(
        store
            .load_transcript(sid, complete_branch)
            .await
            .unwrap()
            .len(),
        4
    );
    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let (sum_branch, _) = store
        .branch_with_summary(&fence, 4, "completed tools", None)
        .unwrap();
    assert_eq!(
        store.load_transcript(sid, sum_branch).await.unwrap().len(),
        5
    );
    store
        .fork_from_entry(sid, MAIN_BRANCH, 4, SessionId::new(51), None, None)
        .unwrap();
    assert_eq!(
        store
            .load_transcript(SessionId::new(51), MAIN_BRANCH)
            .await
            .unwrap()
            .len(),
        4
    );

    // An unanswered host tool call at the tip (no trailing ToolResult at all) MUST also be refused.
    let dangling_sid = create_test_session(&store, 52);
    append_text_entry(
        &store,
        dangling_sid,
        MAIN_BRANCH,
        1,
        MessageRole::User,
        "trigger",
    )
    .await;
    append_blocks_entry(
        &store,
        dangling_sid,
        MAIN_BRANCH,
        2,
        MessageRole::Assistant,
        vec![host_tool_call(99, "unfinished_tool")],
    )
    .await;
    let fence = current_fence(&store, dangling_sid, MAIN_BRANCH).await;
    assert!(matches!(
        store.branch_from_entry(&fence, 2, None),
        Err(SdkError::InvalidArgument(_))
    ));
    assert!(matches!(
        store.branch_with_summary(&fence, 2, "sum", None),
        Err(SdkError::InvalidArgument(_))
    ));
    assert!(matches!(
        store.fork_from_entry(dangling_sid, MAIN_BRANCH, 2, SessionId::new(53), None, None),
        Err(SdkError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn move_v4_and_jsonl_v4_preserve_pin_uuid_branch_meta_labels_checkpoints_and_resets() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&source, 60);
    append_text_entry(&source, sid, MAIN_BRANCH, 1, MessageRole::User, "pre-1").await;
    append_text_entry(
        &source,
        sid,
        MAIN_BRANCH,
        2,
        MessageRole::Assistant,
        "pre-2",
    )
    .await;

    let custom_uuid = "cafe1234-5678-4abc-8def-0123456789ab";
    source.set_session_pin(&sid, true).unwrap();
    source.set_session_uuid(&sid, custom_uuid).unwrap();

    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    source
        .set_entry_label(&fence, 2, "anchor-bookmark")
        .unwrap();
    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    source.create_checkpoint(&fence, "cp-one", 2).unwrap();
    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    source.create_checkpoint(&fence, "cp-two", 2).unwrap();
    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    source
        .insert_reset_boundary(&fence, "clear after entry 2")
        .unwrap();

    append_text_entry(&source, sid, MAIN_BRANCH, 3, MessageRole::User, "post-3").await;
    append_text_entry(
        &source,
        sid,
        MAIN_BRANCH,
        4,
        MessageRole::Assistant,
        "post-4",
    )
    .await;

    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    let (sum_branch, _) = source
        .branch_with_summary(&fence, 4, "handoff brief", Some("manual_summary"))
        .unwrap();
    let fence = current_fence(&source, sid, sum_branch).await;
    source
        .set_entry_label(&fence, 5, "summary-entry-label")
        .unwrap();
    let fence = current_fence(&source, sid, sum_branch).await;
    source.create_checkpoint(&fence, "summary-cp", 5).unwrap();

    let expected_meta = source
        .load_branch_metadata(sid, sum_branch)
        .unwrap()
        .unwrap();
    let expected_main_labels = source.list_entry_labels(&sid, &MAIN_BRANCH).unwrap();
    let expected_sum_labels = source.list_entry_labels(&sid, &sum_branch).unwrap();
    let expected_main_cps = source.list_checkpoints(&sid, &MAIN_BRANCH).unwrap();
    let expected_sum_cps = source.list_checkpoints(&sid, &sum_branch).unwrap();

    // 1. JSONL v4 round-trip into a store that already has another session's reset boundary.
    let v4_text = source.export_jsonl_v4(sid).unwrap();
    let v4_dest = SqliteSessionStore::open_in_memory().unwrap();
    let other_sid = create_test_session(&v4_dest, 1);
    append_text_entry(&v4_dest, other_sid, MAIN_BRANCH, 1, MessageRole::User, "x").await;
    let other_fence = current_fence(&v4_dest, other_sid, MAIN_BRANCH).await;
    v4_dest
        .insert_reset_boundary(&other_fence, "unrelated session clear")
        .unwrap();

    v4_dest
        .import_jsonl_v4(&v4_text, EngineId::new(22), LeaseEpoch::new(1))
        .unwrap();
    assert!(v4_dest.is_session_pinned(&sid).unwrap());
    assert_eq!(v4_dest.session_uuid(&sid).unwrap(), custom_uuid);
    assert_eq!(
        v4_dest.load_branch_metadata(sid, sum_branch).unwrap(),
        Some(expected_meta.clone())
    );
    assert_eq!(
        v4_dest.list_entry_labels(&sid, &MAIN_BRANCH).unwrap(),
        expected_main_labels
    );
    assert_eq!(
        v4_dest.list_entry_labels(&sid, &sum_branch).unwrap(),
        expected_sum_labels
    );
    assert_eq!(
        v4_dest.list_checkpoints(&sid, &MAIN_BRANCH).unwrap(),
        expected_main_cps
    );
    assert_eq!(
        v4_dest.list_checkpoints(&sid, &sum_branch).unwrap(),
        expected_sum_cps
    );
    let v4_resets = v4_dest.load_reset_boundaries(&sid, &MAIN_BRANCH).unwrap();
    assert_eq!(v4_resets.len(), 1);
    assert_eq!(v4_resets[0].after_entry_id, 2);
    assert_eq!(v4_resets[0].reason, "clear after entry 2");
    let v4_active = v4_dest
        .load_active_transcript_since_reset(&sid, &MAIN_BRANCH)
        .unwrap();
    assert_eq!(v4_active.len(), 2);
    assert_eq!(v4_active[0].entry_id, 3);

    // 2. Distributed 2PC Move V4 into a destination store that already has another session's
    //    reset boundary (verifying V4 digest ignores physical SQLite AUTOINCREMENT `seq` offsets).
    let move_dest = SqliteSessionStore::open_in_memory().unwrap();
    let dest_other = create_test_session(&move_dest, 1);
    append_text_entry(
        &move_dest,
        dest_other,
        MAIN_BRANCH,
        1,
        MessageRole::User,
        "existing dest msg",
    )
    .await;
    let dest_other_fence = current_fence(&move_dest, dest_other, MAIN_BRANCH).await;
    move_dest
        .insert_reset_boundary(&dest_other_fence, "existing dest clear")
        .unwrap();

    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let tx_id = coordinator
        .reserve_next_move_tx(sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    execute_two_phase_session_move(
        &coordinator,
        &source,
        &move_dest,
        tx_id,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        EngineId::new(33),
    )
    .unwrap();

    assert!(move_dest.is_session_pinned(&sid).unwrap());
    assert_eq!(move_dest.session_uuid(&sid).unwrap(), custom_uuid);
    assert_eq!(
        move_dest.load_branch_metadata(sid, sum_branch).unwrap(),
        Some(expected_meta)
    );
    assert_eq!(
        move_dest.list_entry_labels(&sid, &MAIN_BRANCH).unwrap(),
        expected_main_labels
    );
    assert_eq!(
        move_dest.list_entry_labels(&sid, &sum_branch).unwrap(),
        expected_sum_labels
    );
    assert_eq!(
        move_dest.list_checkpoints(&sid, &MAIN_BRANCH).unwrap(),
        expected_main_cps
    );
    assert_eq!(
        move_dest.list_checkpoints(&sid, &sum_branch).unwrap(),
        expected_sum_cps
    );
    let move_resets = move_dest.load_reset_boundaries(&sid, &MAIN_BRANCH).unwrap();
    assert_eq!(move_resets.len(), 1);
    assert_eq!(move_resets[0].after_entry_id, 2);
    assert_eq!(move_resets[0].reason, "clear after entry 2");
    let move_active = move_dest
        .load_active_transcript_since_reset(&sid, &MAIN_BRANCH)
        .unwrap();
    assert_eq!(move_active.len(), 2);
    assert_eq!(move_active[0].entry_id, 3);

    // 3. Tampering with V4 metadata (e.g., `pinned` or `checkpoints`) fails closed on digest check.
    let tamper_src = SqliteSessionStore::open_in_memory().unwrap();
    let tamper_sid = create_test_session(&tamper_src, 61);
    tamper_src.set_session_pin(&tamper_sid, true).unwrap();
    let prepared = prepare_source_move_out(
        &tamper_src,
        MoveTxId::new(10),
        tamper_sid,
        NodeId::new(1),
        NodeId::new(2),
    )
    .unwrap();
    let mut tampered_bundle = prepared.bundle;
    tampered_bundle.pinned = false;
    let tamper_dest = SqliteSessionStore::open_in_memory().unwrap();
    assert!(matches!(
        prepare_dest_move_in(&tamper_dest, MoveTxId::new(10), &tampered_bundle),
        Err(SessionMoveError::DigestMismatch { .. })
    ));
}

#[tokio::test]
async fn imports_and_moves_refuse_texts_that_the_store_would_not_create() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&source, 62);
    append_text_entry(&source, sid, MAIN_BRANCH, 1, MessageRole::User, "hello").await;
    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    source.set_entry_label(&fence, 1, "the-label").unwrap();
    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    source
        .create_checkpoint(&fence, "the-checkpoint", 1)
        .unwrap();
    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    source.insert_reset_boundary(&fence, "the-reason").unwrap();

    let exported = source.export_jsonl_v4(sid).unwrap();
    let tx_id = MoveTxId::new(20);
    let prepared =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    let bundle_json = serde_json::to_string(&prepared.bundle).unwrap();

    for text in ["the-label", "the-checkpoint", "the-reason"] {
        for bad in [
            "x".repeat(257),
            "nul\0byte".to_owned(),
            " padded ".to_owned(),
        ] {
            let quoted = format!("\"{text}\"");
            let replacement = serde_json::to_string(&bad).unwrap();
            assert!(exported.contains(&quoted), "{text}");
            assert!(bundle_json.contains(&quoted), "{text}");

            let imported = SqliteSessionStore::open_in_memory()
                .unwrap()
                .import_jsonl_v4(
                    &exported.replace(&quoted, &replacement),
                    WRITER,
                    LeaseEpoch::new(1),
                );
            assert!(imported.is_err(), "import took {bad:?} for {text}");

            // The digest is right, so only the check of the text can refuse the bundle.
            let mut bundle: SessionMoveBundle =
                serde_json::from_str(&bundle_json.replace(&quoted, &replacement)).unwrap();
            let digest = bundle.compute_canonical_digest().unwrap();
            bundle.snapshot_digest_bytes = *digest.as_bytes();
            bundle.snapshot_digest_hex = hex::encode(digest.as_bytes());
            let dest = SqliteSessionStore::open_in_memory().unwrap();
            let moved = prepare_dest_move_in(&dest, tx_id, &bundle);
            assert!(
                matches!(moved, Err(SessionMoveError::InvalidBundle(_))),
                "move of {bad:?} for {text}: {moved:?}"
            );
        }
    }
}

/// New sessions and engines get the ID after the highest one.
#[test]
fn a_move_leaves_ids_for_new_sessions_and_engines() {
    let highest = i64::MAX.unsigned_abs();
    for (session, holder) in [(highest, 11), (63, highest)] {
        let source = SqliteSessionStore::open_in_memory().unwrap();
        let session_id = SessionId::new(session);
        let writer = EngineId::new(holder);
        let header = SessionHeader {
            session_id,
            active_branch_id: MAIN_BRANCH,
            revision: 0,
            lease_holder: writer,
            lease_epoch: LeaseEpoch::new(1),
            context_scope: ExecutionContextScope::UserGlobal,
            schema_version: Version::new(0, 1, 0),
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
        };
        source
            .create_session(header, writer, LeaseEpoch::new(1))
            .unwrap();
        let tx_id = MoveTxId::new(30);
        let bundle =
            prepare_source_move_out(&source, tx_id, session_id, NodeId::new(1), NodeId::new(2))
                .unwrap()
                .bundle;

        let dest = SqliteSessionStore::open_in_memory().unwrap();
        let moved = prepare_dest_move_in(&dest, tx_id, &bundle);
        assert!(
            matches!(moved, Err(SessionMoveError::InvalidBundle(_))),
            "session {session}, holder {holder}: {moved:?}"
        );
        dest.allocate_session_id().unwrap();
        dest.allocate_engine_id().unwrap();
    }
}

#[tokio::test]
async fn delete_session_records_tombstone_preserves_move_history_and_never_reuses_ids() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    assert_eq!(store.allocate_session_id().unwrap(), SessionId::new(1));
    assert_eq!(store.allocate_session_id().unwrap(), SessionId::new(2));
    assert_eq!(store.allocate_session_id().unwrap(), SessionId::new(3));

    let sid_three = create_test_session(&store, 3);
    append_text_entry(&store, sid_three, MAIN_BRANCH, 1, MessageRole::User, "hi").await;
    let exported_v4 = store.export_jsonl_v4(sid_three).unwrap();

    // Deleting session 3 records a tombstone and advances the monotonic session_id counter.
    store.delete_session(&sid_three).unwrap();
    assert_eq!(store.allocate_session_id().unwrap(), SessionId::new(4));

    // Attempting to recreate, upsert, fork into, or import a deleted session ID fails closed.
    let recreate_header = SessionHeader {
        session_id: sid_three,
        active_branch_id: MAIN_BRANCH,
        revision: 0,
        lease_holder: WRITER,
        lease_epoch: LeaseEpoch::new(1),
        context_scope: ExecutionContextScope::Session {
            session_id: sid_three,
            branch_id: MAIN_BRANCH,
        },
        schema_version: Version::new(0, 1, 0),
        created_at_unix_ms: 10_000,
        updated_at_unix_ms: 10_000,
    };
    assert!(matches!(
        store.create_session(recreate_header.clone(), WRITER, LeaseEpoch::new(1)),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        store.upsert_header(recreate_header).await,
        Err(SdkError::FenceConflict(_))
    ));

    let parent_sid = create_test_session(&store, 4);
    append_text_entry(
        &store,
        parent_sid,
        MAIN_BRANCH,
        1,
        MessageRole::User,
        "parent",
    )
    .await;
    assert!(matches!(
        store.fork_session(parent_sid, MAIN_BRANCH, sid_three, Some("reuse")),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        store.import_jsonl_v4(&exported_v4, WRITER, LeaseEpoch::new(1)),
        Err(SdkError::FenceConflict(_))
    ));
    let v3_sample = format!(
        "{}\n{}\n",
        json!({"type":"session","version":3,"id":"legacy-reuse","cwd":"/tmp","timestamp":"2026-12-18T10:00:00.000Z"}),
        json!({"type":"message","id":"m1","parentId":null,"timestamp":"2026-12-18T10:00:01.000Z","message":{"role":"user","content":"hi"}}),
    );
    assert!(matches!(
        store.import_jsonl_v3(&v3_sample, sid_three, WRITER, LeaseEpoch::new(1)),
        Err(SdkError::FenceConflict(_))
    ));

    // Preserving `session_move_tx_history` on `delete_session` ensures a delayed
    // `prepare_dest_move_in` for an already-completed move is rejected instead of recreating
    // the deleted session in `PreparedInbound`.
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let moved_sid = create_test_session(&source, 77);
    append_text_entry(
        &source,
        moved_sid,
        MAIN_BRANCH,
        1,
        MessageRole::User,
        "moving",
    )
    .await;

    let tx_1 = coordinator
        .reserve_next_move_tx(moved_sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    let prepared =
        prepare_source_move_out(&source, tx_1, moved_sid, NodeId::new(1), NodeId::new(2)).unwrap();
    let saved_bundle = prepared.bundle.clone();

    execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        tx_1,
        moved_sid,
        NodeId::new(1),
        NodeId::new(2),
        EngineId::new(22),
    )
    .unwrap();

    // Delete moved session on destination, then replay the delayed prepare_dest_move_in.
    dest.delete_session(&moved_sid).unwrap();
    assert!(matches!(
        prepare_dest_move_in(&dest, tx_1, &saved_bundle),
        Err(SessionMoveError::CommitAlreadyDecided { tx_id: 1 })
    ));
    assert!(dest.load_header(moved_sid).await.unwrap().is_none());

    // A brand-new move targeting a session ID previously deleted on `dest` is also refused.
    let deleted_only_sid = create_test_session(&dest, 88);
    dest.delete_session(&deleted_only_sid).unwrap();
    create_test_session(&source, 88);
    let prepared_new = prepare_source_move_out(
        &source,
        MoveTxId::new(2),
        deleted_only_sid,
        NodeId::new(1),
        NodeId::new(2),
    )
    .unwrap();
    assert!(matches!(
        prepare_dest_move_in(&dest, MoveTxId::new(2), &prepared_new.bundle),
        Err(SessionMoveError::Storage(SdkError::FenceConflict(_)))
    ));
    assert!(dest.allocate_session_id().unwrap().as_u64() >= 89);

    // Deleting a `MovedOut` stub on `source` MUST still allow a newer move returning that session
    // back to `source`, while still blocking local `create_session` reuse and old tx replays!
    let return_sid = create_test_session(&source, 91);
    append_text_entry(
        &source,
        return_sid,
        MAIN_BRANCH,
        1,
        MessageRole::User,
        "roundtrip",
    )
    .await;
    let tx_out = coordinator
        .reserve_next_move_tx(return_sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        tx_out,
        return_sid,
        NodeId::new(1),
        NodeId::new(2),
        EngineId::new(22),
    )
    .unwrap();
    source.delete_session(&return_sid).unwrap();

    // Local `create_session` for `return_sid` on `source` is still refused while absent.
    assert!(matches!(
        source.create_session(
            SessionHeader {
                session_id: return_sid,
                active_branch_id: MAIN_BRANCH,
                revision: 0,
                lease_holder: EngineId::new(1),
                lease_epoch: LeaseEpoch::new(1),
                context_scope: ExecutionContextScope::UserGlobal,
                schema_version: Version::new(0, 1, 0),
                created_at_unix_ms: 1,
                updated_at_unix_ms: 1,
            },
            EngineId::new(1),
            LeaseEpoch::new(1),
        ),
        Err(SdkError::FenceConflict(_))
    ));

    // Moving `return_sid` back from `dest` to `source` under a newer tx succeeds!
    let tx_back = coordinator
        .reserve_next_move_tx(return_sid, NodeId::new(2), NodeId::new(1))
        .unwrap();
    execute_two_phase_session_move(
        &coordinator,
        &dest,
        &source,
        tx_back,
        return_sid,
        NodeId::new(2),
        NodeId::new(1),
        EngineId::new(11),
    )
    .unwrap();
    let returned = source
        .load_transcript(return_sid, MAIN_BRANCH)
        .await
        .unwrap();
    assert_eq!(returned.len(), 1);
}

#[tokio::test]
async fn resolve_session_ref_and_prompt_history_fold_unicode_case_symmetrically() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid_uber = create_test_session(&store, 41);
    let sid_cafe = create_test_session(&store, 42);

    let fence_uber = current_fence(&store, sid_uber, MAIN_BRANCH).await;
    store.update_title(&fence_uber, "Über auth").unwrap();
    let fence_cafe = current_fence(&store, sid_cafe, MAIN_BRANCH).await;
    store
        .update_title(&fence_cafe, "Éclair café notes")
        .unwrap();

    // Non-ASCII uppercase/lowercase prefix and substring queries must match symmetrically.
    for query in ["Über", "über", "ÜBER", "Über auth", "über auth"] {
        assert_eq!(
            store.resolve_session_ref(query).unwrap().session_id,
            sid_uber,
            "resolve_session_ref failed for Unicode query `{query}`"
        );
    }
    for query in ["Éclair", "éclair", "CAFÉ", "café"] {
        assert_eq!(
            store.resolve_session_ref(query).unwrap().session_id,
            sid_cafe,
            "resolve_session_ref failed for Unicode query `{query}`"
        );
    }

    // Prompt history search must handle non-ASCII Unicode case folding and literal `%`/`_`/`\`.
    store
        .record_prompt_history(Some(sid_uber), "Über config 100% ready")
        .unwrap();
    store
        .record_prompt_history(Some(sid_cafe), "Fix café_route\\path handler")
        .unwrap();

    for query in ["Über", "über", "ÜBER", "über config 100%"] {
        let hits = store.search_prompt_history(query, 10).unwrap();
        assert_eq!(hits.len(), 1, "expected 1 hit for Unicode query `{query}`");
        assert_eq!(hits[0].prompt_text, "Über config 100% ready");
    }
    for query in ["CAFÉ_ROUTE\\PATH", "café_route\\path"] {
        let hits = store.search_prompt_history(query, 10).unwrap();
        assert_eq!(hits.len(), 1, "expected 1 hit for query `{query}`");
        assert_eq!(hits[0].prompt_text, "Fix café_route\\path handler");
    }
    assert!(
        store
            .search_prompt_history("caféXroute", 10)
            .unwrap()
            .is_empty(),
        "underscore in prompt history search must match literally"
    );
}

/// A directory for database files that is removed at the end of the test.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("oms_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

#[test]
fn a_session_that_is_being_moved_keeps_its_pin_and_uuid() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&source, 80);
    let uuid = source.session_uuid(&sid).unwrap();
    let tx_id = MoveTxId::new(40);
    let bundle = prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2))
        .unwrap()
        .bundle;
    prepare_dest_move_in(&dest, tx_id, &bundle).unwrap();

    for store in [&source, &dest] {
        assert!(matches!(
            store.set_session_pin(&sid, true),
            Err(SdkError::FenceConflict(_))
        ));
        assert!(matches!(
            store.set_session_uuid(&sid, "deadbeef-0000-4000-8000-000000000001"),
            Err(SdkError::FenceConflict(_))
        ));
        assert!(!store.is_session_pinned(&sid).unwrap());
        assert_eq!(store.session_uuid(&sid).unwrap(), uuid);
    }
    assert!(matches!(
        source.set_session_pin(&SessionId::new(81), true),
        Err(SdkError::NotFound(_))
    ));
}

#[test]
fn an_aborted_move_gives_the_uuid_of_the_session_back() {
    let dir = TempDir::new("aborted_move_uuid");
    let dest_path = dir.0.join("dest.sqlite3");
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open(&dest_path).unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let (here, there) = (NodeId::new(1), NodeId::new(2));

    let first = create_test_session(&source, 82);
    let uuid = source.session_uuid(&first).unwrap();
    let tx_id = MoveTxId::new(41);
    let prepared = prepare_source_move_out(&source, tx_id, first, here, there).unwrap();
    coordinator.register_pending_move(&prepared).unwrap();
    prepare_dest_move_in(&dest, tx_id, &prepared.bundle).unwrap();
    abort_two_phase_move(&coordinator, &source, &dest, tx_id, WRITER).unwrap();

    source
        .set_session_uuid(&first, "deadbeef-0000-4000-8000-000000000002")
        .unwrap();
    let second = create_test_session(&source, 83);
    source.set_session_uuid(&second, &uuid).unwrap();

    // Opening a database gives a UUID to each session without one.
    drop(dest);
    let dest = SqliteSessionStore::open(&dest_path).unwrap();
    let tx_id = MoveTxId::new(42);
    let prepared = prepare_source_move_out(&source, tx_id, second, here, there).unwrap();
    prepare_dest_move_in(&dest, tx_id, &prepared.bundle).unwrap();

    drop(dest);
    let dest = SqliteSessionStore::open(&dest_path).unwrap();
    assert_eq!(dest.resolve_session_ref(&uuid).unwrap().session_id, second);
}

#[tokio::test]
async fn a_cut_after_an_unanswered_tool_call_is_refused_wherever_the_call_is() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&store, 84);
    append_text_entry(&store, sid, MAIN_BRANCH, 1, MessageRole::User, "go").await;
    append_blocks_entry(
        &store,
        sid,
        MAIN_BRANCH,
        2,
        MessageRole::Assistant,
        vec![host_tool_call(7, "never_answered")],
    )
    .await;
    append_text_entry(&store, sid, MAIN_BRANCH, 3, MessageRole::Assistant, "bye").await;

    let fence = current_fence(&store, sid, MAIN_BRANCH).await;
    let cuts = [
        store.branch_from_entry(&fence, 3, None).map(drop),
        store.branch_with_summary(&fence, 3, "sum", None).map(drop),
        store
            .fork_from_entry(sid, MAIN_BRANCH, 3, SessionId::new(85), None, None)
            .map(drop),
    ];
    for cut in cuts {
        assert!(matches!(cut, Err(SdkError::InvalidArgument(_))), "{cut:?}");
    }
    store.branch_from_entry(&fence, 1, None).unwrap();
}

#[tokio::test]
async fn an_import_refuses_a_reset_that_would_hide_later_messages() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let sid = create_test_session(&source, 86);
    append_text_entry(&source, sid, MAIN_BRANCH, 1, MessageRole::User, "hello").await;
    let fence = current_fence(&source, sid, MAIN_BRANCH).await;
    source.insert_reset_boundary(&fence, "clear").unwrap();
    let exported = source.export_jsonl_v4(sid).unwrap();
    assert!(exported.contains("\"after_entry_id\":1"));

    let import = |text: &str| {
        SqliteSessionStore::open_in_memory()
            .unwrap()
            .import_jsonl_v4(text, WRITER, LeaseEpoch::new(1))
    };
    import(&exported).unwrap();
    let hiding = exported.replace("\"after_entry_id\":1", "\"after_entry_id\":2");
    assert!(import(&hiding).is_err());
}

#[test]
fn prompt_history_search_ignores_the_case_of_all_letters() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    store
        .record_prompt_history(None, "\u{c9}TUDE 100%_done")
        .unwrap();
    store.record_prompt_history(None, "etude").unwrap();
    for query in ["\u{c9}TUDE", "\u{e9}tude", "100%_D"] {
        let hits = store.search_prompt_history(query, 10).unwrap();
        assert_eq!(hits.len(), 1, "{query}");
    }
    assert_eq!(store.search_prompt_history("TUDE", 1).unwrap().len(), 1);
}

/// Every commit of the writer clears the context and adds one message, so a reader must always see
/// exactly one.
#[tokio::test]
async fn the_active_transcript_comes_from_one_state_of_the_database() {
    let dir = TempDir::new("active_transcript_snapshot");
    let path = dir.0.join("sessions.sqlite3");
    let store = SqliteSessionStore::open(&path).unwrap();
    let sid = create_test_session(&store, 87);
    append_text_entry(&store, sid, MAIN_BRANCH, 1, MessageRole::User, "hello").await;

    let writer = std::thread::spawn(move || {
        let mut conn = Connection::open(path).unwrap();
        conn.execute_batch("PRAGMA synchronous = OFF; PRAGMA busy_timeout = 5000;")
            .unwrap();
        for entry_id in 1..2_000 {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO context_reset_boundaries
                    (session_id, branch_id, after_entry_id, reason, created_at)
                 VALUES (87, 1, ?1, 'clear', 1)",
                [entry_id],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO canonical_transcript
                    (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                 SELECT session_id, branch_id, entry_id + 1, seq, entry_id, message_json, created_at
                 FROM canonical_transcript WHERE session_id = 87 AND entry_id = ?1",
                [entry_id],
            )
            .unwrap();
            tx.commit().unwrap();
        }
    });
    while !writer.is_finished() {
        let active = store
            .load_active_transcript_since_reset(&sid, &MAIN_BRANCH)
            .unwrap();
        assert_eq!(active.len(), 1);
    }
    writer.join().unwrap();
}
