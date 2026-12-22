//! What a turn stores beside its messages: effect steps, replay attachments and ID counters
//! (RFC-0001 §2.2, §4.4).

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    ops::Deref,
    path::{Path, PathBuf},
};

use oms_contracts::{
    ArtifactDigest, BlobRef, BranchId, CanonicalMessage, ConnectionEpoch, ContentBlock,
    ContentDigest, Continuation, DeliveryState, EffectId, EffectLifecycleState, EngineId,
    ExecutionContextScope, IdempotencyKey, InjectionReceipt, JournalEntry, LeaseEpoch,
    LogicalCallId, MessageRole, ModuleId, PromptRegion, ProviderAccountAffinity, ReplayAttachment,
    ReplayCompatibilityKey, ReplayMode, RetentionRecord, RetentionStatus, SessionHeader, SessionId,
    StorageFence, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    EffectStepCommit, GroupedExchangeCommit, MoveTxId, NodeId, ReceiptDeliveryUpdate,
    SessionIdCounters, SqliteSessionStore, TwoPhaseMoveCoordinator, blob_ref_for_digest,
    execute_two_phase_session_move, session_blob_scope,
};
use semver::Version;
use serde_json::json;

const SESSION: SessionId = SessionId::new(1);
const BRANCH: BranchId = BranchId::new(1);
const WRITER: EngineId = EngineId::new(7);
const PROVIDER_CALL: EffectId = EffectId::new(4);
const PAYLOAD: &[u8] = b"signed thinking";

fn create_session(store: &SqliteSessionStore) {
    let header = SessionHeader {
        session_id: SESSION,
        active_branch_id: BRANCH,
        revision: 0,
        lease_holder: WRITER,
        lease_epoch: LeaseEpoch::new(1),
        context_scope: ExecutionContextScope::UserGlobal,
        schema_version: Version::new(0, 1, 0),
        created_at_unix_ms: 1_000,
        updated_at_unix_ms: 1_000,
    };
    store
        .create_session(header, WRITER, LeaseEpoch::new(1))
        .unwrap();
}

fn fence(expected_rev: u64) -> StorageFence {
    StorageFence {
        session_id: SESSION,
        branch_id: BRANCH,
        writer_id: WRITER,
        expected_rev,
        expected_lease_epoch: LeaseEpoch::new(1),
    }
}

fn journal_entry(seq: u64, state: EffectLifecycleState) -> JournalEntry {
    let payload_json = json!({ "kind": "provider_turn", "run_id": 1, "attempt_id": 2 });
    JournalEntry {
        journal_seq: seq,
        session_id: SESSION,
        branch_id: BRANCH,
        turn_id: TurnId::new(3),
        effect_id: Some(PROVIDER_CALL),
        logical_call_id: None,
        state,
        payload_digest: ContentDigest::sha256_of(payload_json.to_string().as_bytes()),
        payload_json,
        recorded_at_unix_ms: 2_000,
    }
}

fn store_receipt(store: &SqliteSessionStore, expected_rev: u64, injection_id: &str) -> u64 {
    let content = injection_id.as_bytes();
    let digest = ContentDigest::sha256_of(content);
    let receipt = InjectionReceipt {
        injection_id: injection_id.to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"module"),
        config_digest: ContentDigest::sha256_of(b"config"),
        renderer_version: Version::new(0, 2, 0),
        placement: PromptRegion::SessionStartMemory,
        ordering_key: injection_id.to_owned(),
        rendered_content_ref: blob_ref_for_digest(&digest).unwrap(),
        rendered_content_digest: digest,
        visibility_scope: ExecutionContextScope::UserGlobal,
        delivery_state: DeliveryState::Frozen,
        delivered_at_unix_ms: None,
    };
    store
        .store_frozen_receipt(&fence(expected_rev), &receipt, content)
        .unwrap()
}

fn step(
    expected_rev: u64,
    journal_entry: JournalEntry,
    injection_ids: &[&str],
    state: DeliveryState,
) -> EffectStepCommit {
    EffectStepCommit {
        fence: fence(expected_rev),
        journal_entry,
        receipts: Some(ReceiptDeliveryUpdate {
            injection_ids: injection_ids.iter().map(|id| (*id).to_owned()).collect(),
            state,
            delivered_at_unix_ms: (state == DeliveryState::Acknowledged).then_some(5_000),
            provider_effect_id: PROVIDER_CALL,
        }),
        blobs: Vec::new(),
        clear_continuation: false,
        id_counters: None,
    }
}

fn attachment(payload_ref: BlobRef) -> ReplayAttachment {
    ReplayAttachment {
        owner: ModuleId::new("test-provider").unwrap(),
        format_version: Version::new(1, 0, 0),
        scope: "test".to_owned(),
        covered_entries: vec![1],
        base_projection_digest: ContentDigest::sha256_of(b"projection"),
        compatibility_key: ReplayCompatibilityKey {
            provider_impl: "test".to_owned(),
            api_family: "test".to_owned(),
            endpoint: "https://api.example.com".to_owned(),
            account_scope: ProviderAccountAffinity::new("account").unwrap(),
            model_compat_class: "model".to_owned(),
            encoding_rev: "1".to_owned(),
        },
        payload_ref,
        replay_mode: ReplayMode::SignedBlock,
    }
}

/// Commit one answer with `attachments` on top of revision `expected_rev`.
fn commit_answer(
    store: &SqliteSessionStore,
    expected_rev: u64,
    attachments: Vec<ReplayAttachment>,
) -> Result<u64, SdkError> {
    store.commit_grouped_exchange_atomic(GroupedExchangeCommit {
        fence: fence(expected_rev),
        terminal_journal_entries: vec![journal_entry(0, EffectLifecycleState::Recorded)],
        canonical_messages: vec![CanonicalMessage {
            entry_id: 1,
            parent_entry_id: None,
            turn_id: TurnId::new(3),
            role: MessageRole::Assistant,
            content: vec![ContentBlock::Text {
                text: "answer".to_owned(),
            }],
            created_at_unix_ms: 2_000,
            injection_receipts: Vec::new(),
        }],
        adopted_injection_ids: Vec::new(),
        retention_records: Vec::new(),
        continuation_update: None,
        id_counters: Some(counters()),
        replay_attachments: attachments,
    })
}

fn counters() -> SessionIdCounters {
    SessionIdCounters {
        next_run_id: 11,
        next_attempt_id: 12,
        next_batch_id: 13,
        next_trajectory_seq: 14,
        next_turn_id: 15,
        next_effect_id: 16,
        next_logical_call_id: 17,
    }
}

/// A session with one answer that has a replay attachment.
fn session_with_attachment(path: &Path) -> (SqliteSessionStore, ReplayAttachment) {
    let store = SqliteSessionStore::open(path).unwrap();
    create_session(&store);
    let payload_ref = store
        .store_replay_payload(SESSION, &ContentDigest::sha256_of(PAYLOAD), PAYLOAD)
        .unwrap();
    let attachment = attachment(payload_ref);
    commit_answer(&store, 0, vec![attachment.clone()]).unwrap();
    (store, attachment)
}

fn assert_has_attachment(
    store: &SqliteSessionStore,
    session_id: SessionId,
    branch_id: BranchId,
    attachment: &ReplayAttachment,
) {
    assert_eq!(
        store
            .load_replay_attachments(session_id, branch_id)
            .unwrap(),
        std::slice::from_ref(attachment)
    );
    assert_eq!(
        store
            .load_blob_scoped(&attachment.payload_ref, &session_blob_scope(session_id))
            .unwrap(),
        PAYLOAD
    );
}

#[tokio::test]
async fn an_effect_step_commits_all_of_its_parts_or_none() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    create_session(&store);
    let rev = store_receipt(&store, 0, "a");
    let plan = b"the request plan".to_vec();
    let plan_ref = blob_ref_for_digest(&ContentDigest::sha256_of(&plan)).unwrap();

    // "b" does not exist, so nothing of this step may stay.
    let dispatched = journal_entry(1, EffectLifecycleState::DispatchCommitted);
    let mut broken = step(
        rev,
        dispatched.clone(),
        &["a", "b"],
        DeliveryState::Submitted,
    );
    broken.blobs = vec![plan.clone()];
    broken.id_counters = Some(counters());
    store.commit_effect_step_atomic(broken).unwrap_err();
    assert_eq!(
        store.load_journal(SESSION).await.unwrap(),
        [] as [JournalEntry; 0]
    );
    let receipt = store.load_injection_receipt("a").unwrap().unwrap();
    assert_eq!(receipt.delivery_state, DeliveryState::Frozen);
    assert!(
        store
            .load_blob_scoped(&plan_ref, &session_blob_scope(SESSION))
            .is_err()
    );
    assert_eq!(
        store
            .load_session_id_counters(SESSION)
            .unwrap()
            .next_effect_id,
        1
    );

    let mut complete = step(rev, dispatched, &["a"], DeliveryState::Submitted);
    complete.blobs = vec![plan.clone()];
    complete.id_counters = Some(counters());
    let (new_rev, updated) = store.commit_effect_step_atomic(complete).unwrap();
    assert_eq!(new_rev, rev + 1);
    assert_eq!(updated[0].delivery_state, DeliveryState::Submitted);
    assert_eq!(
        store
            .load_receipts_for_effect(SESSION, PROVIDER_CALL)
            .unwrap(),
        updated
    );
    assert_eq!(store.load_journal(SESSION).await.unwrap().len(), 1);
    assert_eq!(
        store
            .load_blob_scoped(&plan_ref, &session_blob_scope(SESSION))
            .unwrap(),
        plan
    );
    assert_eq!(store.load_session_id_counters(SESSION).unwrap(), counters());
}

#[test]
fn a_failed_effect_step_clears_the_continuation() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    create_session(&store);
    let rev = store
        .commit_grouped_exchange_atomic(GroupedExchangeCommit {
            fence: fence(0),
            terminal_journal_entries: Vec::new(),
            canonical_messages: Vec::new(),
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            continuation_update: Some(Some(Continuation {
                connection_epoch: ConnectionEpoch::initial(),
                remote_conversation_id: None,
                previous_response_id: Some("resp_1".to_owned()),
                acknowledged_input: Vec::new(),
                projection_digest: ContentDigest::sha256_of(b"projection"),
                delivered_injection_ids: None,
                expires_at_unix_ms: None,
            })),
            id_counters: None,
            replay_attachments: Vec::new(),
        })
        .unwrap();
    assert!(store.load_continuation(SESSION).unwrap().is_some());

    let failed = EffectStepCommit {
        clear_continuation: true,
        ..step(
            rev,
            journal_entry(1, EffectLifecycleState::OutcomeUnknown),
            &[],
            DeliveryState::DeliveryUnknown,
        )
    };
    store.commit_effect_step_atomic(failed).unwrap();
    assert_eq!(store.load_continuation(SESSION).unwrap(), None);
}

/// `NotDelivered` states that a submitted contribution did not arrive. One that was never
/// submitted stays `Frozen`.
#[test]
fn only_a_submitted_contribution_can_be_undelivered() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    create_session(&store);
    let mut rev = store_receipt(&store, 0, "a");
    let error = store
        .transition_injection_receipt(&fence(rev), "a", DeliveryState::NotDelivered, None)
        .unwrap_err();
    assert!(error.to_string().contains("illegal"), "{error}");
    assert_eq!(
        store.load_undelivered_receipts(SESSION, BRANCH).unwrap(),
        [] as [InjectionReceipt; 0]
    );

    for (seq, lifecycle, delivery) in [
        (
            1,
            EffectLifecycleState::DispatchCommitted,
            DeliveryState::Submitted,
        ),
        (2, EffectLifecycleState::Denied, DeliveryState::NotDelivered),
    ] {
        let commit = step(rev, journal_entry(seq, lifecycle), &["a"], delivery);
        rev = store.commit_effect_step_atomic(commit).unwrap().0;
    }
    let undelivered = store.load_undelivered_receipts(SESSION, BRANCH).unwrap();
    assert_eq!(undelivered.len(), 1);
    assert_eq!(undelivered[0].injection_id, "a");
}

#[test]
fn an_attachment_needs_its_payload_in_the_same_session() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    create_session(&store);
    let missing = blob_ref_for_digest(&ContentDigest::sha256_of(PAYLOAD)).unwrap();
    commit_answer(&store, 0, vec![attachment(missing)]).unwrap_err();
    assert_eq!(
        store.load_replay_attachments(SESSION, BRANCH).unwrap(),
        [] as [ReplayAttachment; 0]
    );
    commit_answer(&store, 0, Vec::new()).expect("the failed commit left nothing behind");
}

#[test]
fn attachments_follow_a_session_into_forks_exports_and_moves() {
    let dir = test_dir("follow");
    let (source, attachment) = session_with_attachment(&dir.join("source.sqlite3"));
    assert_has_attachment(&source, SESSION, BRANCH, &attachment);

    let fork = source
        .fork_session(SESSION, BRANCH, SessionId::new(2), None)
        .unwrap();
    assert_has_attachment(&source, fork.session_id, fork.active_branch_id, &attachment);

    let exported = source.export_jsonl_v4(SESSION).unwrap();
    let imported = SqliteSessionStore::open_in_memory().unwrap();
    imported
        .import_jsonl_v4(&exported, WRITER, LeaseEpoch::new(1))
        .unwrap();
    assert_has_attachment(&imported, SESSION, BRANCH, &attachment);
    assert_eq!(
        imported.load_session_id_counters(SESSION).unwrap(),
        counters()
    );

    let dest = move_to(
        &source,
        &dir.join("dest.sqlite3"),
        &dir.join("moves.sqlite3"),
    );
    assert_has_attachment(&dest, SESSION, BRANCH, &attachment);
    assert_eq!(dest.load_session_id_counters(SESSION).unwrap(), counters());
}

fn move_to(source: &SqliteSessionStore, dest: &Path, moves: &Path) -> SqliteSessionStore {
    let dest = SqliteSessionStore::open(dest).unwrap();
    execute_two_phase_session_move(
        &TwoPhaseMoveCoordinator::open(moves).unwrap(),
        source,
        &dest,
        MoveTxId::new(1),
        SESSION,
        NodeId::new(1),
        NodeId::new(2),
        EngineId::new(8),
    )
    .unwrap();
    dest
}

/// A database of an older version has no counters for turns, effects and calls, no replay
/// attachments and no blob ages.
#[tokio::test]
async fn an_old_database_opens_continues_and_moves() {
    let dir = test_dir("old");
    let path = dir.join("old.sqlite3");
    {
        let store = SqliteSessionStore::open(&path).unwrap();
        create_session(&store);
        let mut call = journal_entry(1, EffectLifecycleState::Completed);
        call.logical_call_id = Some(LogicalCallId::new(9));
        let rev = store.append_journal_entry(&fence(0), call).await.unwrap();
        let rev = commit_answer(&store, rev, Vec::new()).unwrap();
        commit_retained_message(&store, rev, 2);
    }
    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch(
        "DROP TABLE replay_attachments;
         DROP TABLE store_counters;
         ALTER TABLE blob_scopes DROP COLUMN stored_at;
         ALTER TABLE retention_outbox DROP COLUMN scope_json;
         ALTER TABLE sessions DROP COLUMN next_turn_id;
         ALTER TABLE sessions DROP COLUMN next_effect_id;
         ALTER TABLE sessions DROP COLUMN next_logical_call_id;",
    )
    .unwrap();
    drop(old);

    let store = SqliteSessionStore::open(&path).unwrap();
    assert_eq!(
        store.load_transcript(SESSION, BRANCH).await.unwrap().len(),
        2
    );
    assert_eq!(pending_scopes(&store), [ExecutionContextScope::UserGlobal]);
    let derived = store.load_session_id_counters(SESSION).unwrap();
    assert_eq!(
        (
            derived.next_run_id,
            derived.next_turn_id,
            derived.next_effect_id,
            derived.next_logical_call_id
        ),
        (11, 4, 5, 10)
    );
    assert!(store.allocate_engine_id().unwrap() > WRITER);

    let dest = move_to(
        &store,
        &dir.join("dest.sqlite3"),
        &dir.join("moves.sqlite3"),
    );
    assert_eq!(
        dest.load_transcript(SESSION, BRANCH).await.unwrap().len(),
        2
    );
    let moved = dest.load_session_id_counters(SESSION).unwrap();
    assert!(moved.next_effect_id >= derived.next_effect_id);
}

/// Commit a user message with a record for the memory backend.
fn commit_retained_message(store: &SqliteSessionStore, expected_rev: u64, entry_id: u64) -> u64 {
    let message = CanonicalMessage {
        entry_id,
        parent_entry_id: None,
        turn_id: TurnId::new(3),
        role: MessageRole::User,
        content: vec![ContentBlock::Text {
            text: format!("message {entry_id}"),
        }],
        created_at_unix_ms: 2_000,
        injection_receipts: Vec::new(),
    };
    let payload = serde_json::to_vec(&message).unwrap();
    let record = RetentionRecord {
        idempotency_key: IdempotencyKey::new(format!("ret:{entry_id}")).unwrap(),
        exchange_entry_id: entry_id,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: SESSION,
        branch_id: BRANCH,
        status: RetentionStatus::RetentionRequested,
        payload_ref: blob_ref_for_digest(&ContentDigest::sha256_of(&payload)).unwrap(),
        created_at_unix_ms: 2_000 + entry_id,
        acknowledged_at_unix_ms: None,
    };
    store
        .commit_grouped_exchange_atomic(GroupedExchangeCommit {
            fence: fence(expected_rev),
            terminal_journal_entries: Vec::new(),
            canonical_messages: vec![message],
            adopted_injection_ids: Vec::new(),
            retention_records: vec![record],
            continuation_update: None,
            id_counters: None,
            replay_attachments: Vec::new(),
        })
        .unwrap()
}

fn pending_scopes(store: &SqliteSessionStore) -> Vec<ExecutionContextScope> {
    store
        .load_pending_retention_with_scopes(SESSION)
        .unwrap()
        .into_iter()
        .map(|pending| pending.scope)
        .collect()
}

/// A record belongs to the scope that its session had when the exchange was made.
#[tokio::test]
async fn retention_records_keep_their_scope() {
    let dir = test_dir("scopes");
    let store = SqliteSessionStore::open(dir.join("source.sqlite3")).unwrap();
    create_session(&store);
    commit_retained_message(&store, 0, 1);
    let project = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"project"),
        label: None,
    };
    let mut header = store.load_header(SESSION).await.unwrap().unwrap();
    header.context_scope = project.clone();
    store.upsert_header(header).await.unwrap();
    commit_retained_message(&store, 2, 2);
    let expected = [ExecutionContextScope::UserGlobal, project.clone()];
    assert_eq!(pending_scopes(&store), expected);

    let imported = SqliteSessionStore::open_in_memory().unwrap();
    imported
        .import_jsonl_v4(
            &store.export_jsonl_v4(SESSION).unwrap(),
            WRITER,
            LeaseEpoch::new(1),
        )
        .unwrap();
    assert_eq!(pending_scopes(&imported), expected);

    let dest = move_to(
        &store,
        &dir.join("dest.sqlite3"),
        &dir.join("moves.sqlite3"),
    );
    assert_eq!(pending_scopes(&dest), expected);

    // Deleting the old scope reaches its records, and leaves those of the new one.
    let erasure = dest
        .erase_memory_scope(&ExecutionContextScope::UserGlobal, None)
        .unwrap();
    assert_eq!(erasure.removed_outbox_records, 1);
    assert_eq!(pending_scopes(&dest), [project]);
}

#[test]
fn engines_and_connections_never_share_an_id() {
    let dir = test_dir("engines");
    let path = dir.join("session.sqlite3");
    let store = SqliteSessionStore::open(&path).unwrap();
    // The lease holder of a session of an older version is a process ID.
    create_session(&store);
    let first = store.allocate_engine_id().unwrap();
    assert!(first > WRITER);
    let first_connection = store.allocate_connection_epoch().unwrap();

    // Two processes that have the same database open.
    let other = SqliteSessionStore::open(&path).unwrap();
    let second = other.allocate_engine_id().unwrap();
    let third = store.allocate_engine_id().unwrap();
    assert!(first < second && second < third);
    assert!(other.allocate_connection_epoch().unwrap() > first_connection);
}

/// An empty directory that belongs to one test of this process. Removed when dropped, which has to
/// be after the stores in it: Windows does not delete an open file.
struct TestDir(PathBuf);

impl Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

fn test_dir(name: &str) -> TestDir {
    let dir = std::env::temp_dir().join(format!("oms_turn_state_{name}_{}", std::process::id()));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    TestDir(dir)
}
