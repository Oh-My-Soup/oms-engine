//! Wave 0 (`[P0-09]`) storage integration tests: entry-level branch/fork, branch with summary,
//! session deletion with shared-blob safety, pinning, context-reset boundaries, entry bookmark
//! labels, fail-closed session ref resolution, bounded prompt history, and forward migration.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, ContentDigest, EffectLifecycleState, EngineId,
    ExecutionContextScope, JournalEntry, LeaseEpoch, MessageRole, SessionHeader, SessionId,
    StorageFence, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{SessionRefError, SqliteSessionStore, session_blob_scope};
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
        .record_prompt_history_bounded(Some(sid_2), "implement wave 0 storage", 3)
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

    let dir_path = std::env::temp_dir().join(format!("oms_wave0_migration_{}", std::process::id()));
    std::fs::create_dir_all(&dir_path).unwrap();
    let _guard = TempDirGuard(dir_path.clone());
    let db_path = dir_path.join("legacy_sessions.sqlite3");

    // Simulate a pre-Wave-0 database lacking `pinned`, `session_uuid`, `fork_from_entry_id`,
    // `fork_trigger`, `branch_metadata`, `entry_labels`, `context_reset_boundaries`, `prompt_history`.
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

    // Open with Wave-0 `SqliteSessionStore::open`: additive migration runs idempotently!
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

    // 2. Branch from entry 1 (before boundary at 2) omits boundary at 2.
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

    // 3. Full session fork preserves reset boundaries too.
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
