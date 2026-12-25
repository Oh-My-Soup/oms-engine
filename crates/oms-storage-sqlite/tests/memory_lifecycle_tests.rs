//! Retention records, memory erasure and blob collection (RFC-0001 §4.4 Slots 2 and 4).

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use oms_contracts::{
    ArtifactDigest, BlobRef, BranchId, CanonicalMessage, ContentBlock, ContentDigest,
    DeliveryState, EffectLifecycleState, EngineId, ExecutionContextScope, IdempotencyKey,
    InjectionReceipt, JournalEntry, LeaseEpoch, MessageRole, ModuleId, PromptRegion,
    RetentionRecord, RetentionStatus, SessionHeader, SessionId, StorageFence, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    BlobCollection, GroupedExchangeCommit, SqliteSessionStore, blob_ref_for_digest,
    session_blob_scope,
};
use semver::Version;
use serde_json::{Value, json};

const HOUR_MS: u64 = 60 * 60 * 1000;
const WRITER: EngineId = EngineId::new(7);
const BRANCH: BranchId = BranchId::new(1);

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oms_storage_memory_{name}_{}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

fn now_ms() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    u64::try_from(elapsed.as_millis()).unwrap()
}

fn project(name: &str) -> ExecutionContextScope {
    ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(name.as_bytes()),
        label: Some(name.to_owned()),
    }
}

fn create_session(store: &SqliteSessionStore, id: u64, scope: &ExecutionContextScope) -> SessionId {
    let session_id = SessionId::new(id);
    let header = SessionHeader {
        session_id,
        active_branch_id: BRANCH,
        revision: 0,
        lease_holder: WRITER,
        lease_epoch: LeaseEpoch::new(1),
        context_scope: scope.clone(),
        schema_version: Version::new(0, 1, 0),
        created_at_unix_ms: 1_000,
        updated_at_unix_ms: 1_000,
    };
    store
        .create_session(header, WRITER, LeaseEpoch::new(1))
        .unwrap();
    session_id
}

fn fence(session_id: SessionId, expected_rev: u64) -> StorageFence {
    StorageFence {
        session_id,
        branch_id: BRANCH,
        writer_id: WRITER,
        expected_rev,
        expected_lease_epoch: LeaseEpoch::new(1),
    }
}

fn message(entry_id: u64, content: Vec<ContentBlock>) -> CanonicalMessage {
    CanonicalMessage {
        entry_id,
        parent_entry_id: None,
        turn_id: TurnId::new(1),
        role: MessageRole::User,
        content,
        created_at_unix_ms: 2_000,
        injection_receipts: Vec::new(),
    }
}

fn text_message(entry_id: u64, text: &str) -> CanonicalMessage {
    message(
        entry_id,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
    )
}

fn journal_entry(session_id: SessionId, seq: u64, payload_json: Value) -> JournalEntry {
    JournalEntry {
        journal_seq: seq,
        session_id,
        branch_id: BRANCH,
        turn_id: TurnId::new(1),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(payload_json.to_string().as_bytes()),
        payload_json,
        recorded_at_unix_ms: 2_000,
    }
}

fn retention_record(session_id: SessionId, message: &CanonicalMessage) -> RetentionRecord {
    let payload = serde_json::to_vec(message).unwrap();
    RetentionRecord {
        idempotency_key: IdempotencyKey::new(format!(
            "ret:{}:{}",
            session_id.as_u64(),
            message.entry_id
        ))
        .unwrap(),
        exchange_entry_id: message.entry_id,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id,
        branch_id: BRANCH,
        status: RetentionStatus::RetentionRequested,
        payload_ref: blob_ref_for_digest(&ContentDigest::sha256_of(&payload)).unwrap(),
        created_at_unix_ms: 2_000,
        acknowledged_at_unix_ms: None,
    }
}

fn commit(
    store: &SqliteSessionStore,
    fence: StorageFence,
    messages: Vec<CanonicalMessage>,
    journal: Vec<JournalEntry>,
    retention: Vec<RetentionRecord>,
) -> Result<u64, SdkError> {
    store.commit_grouped_exchange_atomic(GroupedExchangeCommit {
        fence,
        terminal_journal_entries: journal,
        canonical_messages: messages,
        adopted_injection_ids: Vec::new(),
        retention_records: retention,
        continuation_update: None,
        id_counters: None,
        replay_attachments: Vec::new(),
    })
}

fn store_session_blob(store: &SqliteSessionStore, session_id: SessionId, bytes: &[u8]) -> BlobRef {
    store
        .store_blob_scoped(
            &session_blob_scope(session_id),
            &ContentDigest::sha256_of(bytes),
            bytes,
        )
        .unwrap()
}

fn has_blob(store: &SqliteSessionStore, session_id: SessionId, blob_ref: &BlobRef) -> bool {
    store
        .load_blob_scoped(blob_ref, &session_blob_scope(session_id))
        .is_ok()
}

/// Store a receipt with `content` for a memory of `scope`.
fn store_receipt(
    store: &SqliteSessionStore,
    fence: &StorageFence,
    injection_id: &str,
    content: &[u8],
    scope: &ExecutionContextScope,
) -> u64 {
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
        visibility_scope: scope.clone(),
        delivery_state: DeliveryState::Frozen,
        delivered_at_unix_ms: None,
    };
    store
        .store_frozen_receipt(fence, &receipt, content)
        .unwrap()
}

/// A writer that lost its lease cannot mark a record as delivered. The current writer can, at any
/// revision, because deliveries run beside its turns.
#[test]
fn acknowledging_retention_requires_the_lease() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1, &project("a"));
    let exchange = text_message(1, "hello");
    let record = retention_record(session_id, &exchange);
    let key = record.idempotency_key.clone();
    commit(
        &store,
        fence(session_id, 0),
        vec![exchange],
        Vec::new(),
        vec![record],
    )
    .unwrap();

    store
        .replace_lease(session_id, EngineId::new(8), LeaseEpoch::new(2))
        .unwrap();
    let stale = store
        .ack_retention(&fence(session_id, 1), &key)
        .expect_err("the old writer must be refused");
    assert!(matches!(stale, SdkError::StaleEpoch(_)), "{stale}");
    assert_eq!(store.load_pending_retention(session_id).unwrap().len(), 1);

    let current = StorageFence {
        writer_id: EngineId::new(8),
        expected_lease_epoch: LeaseEpoch::new(2),
        ..fence(session_id, 0)
    };
    assert!(store.ack_retention(&current, &key).unwrap());
    assert_eq!(
        store.load_pending_retention(session_id).unwrap(),
        [] as [RetentionRecord; 0]
    );
}

/// A record that the backend refused for good goes together with its copy of the message. A writer
/// that lost its lease cannot discard it.
#[test]
fn discarding_retention_removes_the_record_and_its_payload() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1, &project("a"));
    let exchange = text_message(1, "hello");
    let record = retention_record(session_id, &exchange);
    let (payload_ref, key) = (record.payload_ref.clone(), record.idempotency_key.clone());
    commit(
        &store,
        fence(session_id, 0),
        vec![exchange],
        Vec::new(),
        vec![record],
    )
    .unwrap();

    let stale = StorageFence {
        writer_id: EngineId::new(8),
        ..fence(session_id, 1)
    };
    store
        .discard_retention(&stale, &key)
        .expect_err("another writer must be refused");
    assert!(has_blob(&store, session_id, &payload_ref));

    assert!(
        store
            .discard_retention(&fence(session_id, 0), &key)
            .unwrap()
    );
    assert_eq!(
        store.load_all_retention(session_id).unwrap(),
        [] as [RetentionRecord; 0]
    );
    assert!(!has_blob(&store, session_id, &payload_ref));
    assert!(
        !store
            .discard_retention(&fence(session_id, 0), &key)
            .unwrap()
    );
}

/// A header is only replaced at exactly the revision that it names, and the revision advances.
#[tokio::test]
async fn a_header_is_replaced_only_at_its_own_revision() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1, &project("a"));
    let mut header = store.load_header(session_id).await.unwrap().unwrap();

    header.revision = 5;
    let ahead = store
        .upsert_header(header.clone())
        .await
        .expect_err("a revision that was never reached must be refused");
    assert!(matches!(ahead, SdkError::FenceConflict(_)), "{ahead}");

    header.revision = 0;
    header.context_scope = project("b");
    store.upsert_header(header).await.unwrap();
    let stored = store.load_header(session_id).await.unwrap().unwrap();
    assert_eq!(stored.revision, 1);
    assert_eq!(stored.context_scope, project("b"));
}

/// The collector removes a blob only if it is old and nothing names it: no message, no journal
/// entry, no open retention record, and no other blob that is still in use.
#[test]
fn only_old_blobs_without_a_reference_are_collected() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1, &project("a"));
    let image = store_session_blob(&store, session_id, b"image");
    let nested = store_session_blob(&store, session_id, b"tool list");
    let plan = store_session_blob(
        &store,
        session_id,
        json!({ "tools_ref": nested }).to_string().as_bytes(),
    );
    let orphan = store_session_blob(&store, session_id, b"orphan");
    let digest = ContentDigest::sha256_of(b"shared");
    let unscoped = store
        .store_blob_scoped("unscoped", &digest, b"shared")
        .unwrap();

    let exchange = message(
        1,
        vec![ContentBlock::ImageRef {
            blob_ref: image.clone(),
            media_type: "image/png".to_owned(),
        }],
    );
    let record = retention_record(session_id, &exchange);
    let (payload_ref, key) = (record.payload_ref.clone(), record.idempotency_key.clone());
    commit(
        &store,
        fence(session_id, 0),
        vec![exchange],
        vec![journal_entry(
            session_id,
            1,
            json!({ "kind": "provider_turn", "request_plan_ref": plan }),
        )],
        vec![record],
    )
    .unwrap();

    assert_eq!(
        store.collect_unreferenced_blobs().unwrap(),
        BlobCollection::default(),
        "a young blob can belong to a turn that is still running"
    );

    let later = now_ms() + 25 * HOUR_MS;
    let collected = store.collect_unreferenced_blobs_at(later).unwrap();
    assert_eq!(
        collected,
        BlobCollection {
            removed_blobs: 1,
            freed_bytes: 6
        }
    );
    assert!(!has_blob(&store, session_id, &orphan));
    for kept in [&image, &plan, &nested, &payload_ref] {
        assert!(has_blob(&store, session_id, kept), "{kept} is in use");
    }
    assert!(store.load_blob_scoped(&unscoped, "unscoped").is_ok());

    // Once the backend has the exchange, the copy of the message is not needed any more.
    assert!(store.ack_retention(&fence(session_id, 1), &key).unwrap());
    let collected = store
        .collect_unreferenced_blobs_at(later + 25 * HOUR_MS)
        .unwrap();
    assert_eq!(collected.removed_blobs, 1);
    assert!(!has_blob(&store, session_id, &payload_ref));
    assert_eq!(
        store.load_all_retention(session_id).unwrap(),
        [] as [RetentionRecord; 0]
    );
    assert!(has_blob(&store, session_id, &image));
}

/// The blobs of a session that is being moved belong to its frozen snapshot. A blob of unknown age
/// gets a full grace period.
#[test]
fn frozen_sessions_and_blobs_of_unknown_age_are_not_collected() {
    let tmp = TempDir::new("grace");
    let db_path = tmp.0.join("sessions.sqlite");
    let store = SqliteSessionStore::open(&db_path).unwrap();
    let session_id = create_session(&store, 1, &project("a"));
    let orphan = store_session_blob(&store, session_id, b"orphan");
    let far_future = now_ms() + 100 * HOUR_MS;

    let revision = store
        .set_move_state(session_id, &fence(session_id, 0), true)
        .unwrap();
    assert_eq!(
        store.collect_unreferenced_blobs_at(far_future).unwrap(),
        BlobCollection::default()
    );
    store
        .set_move_state(session_id, &fence(session_id, revision), false)
        .unwrap();

    // Databases of older builds do not know when a blob was stored.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute("UPDATE blob_scopes SET stored_at = 0", [])
        .unwrap();
    drop(conn);
    assert_eq!(
        store.collect_unreferenced_blobs_at(far_future).unwrap(),
        BlobCollection::default()
    );
    assert!(has_blob(&store, session_id, &orphan));
    let collected = store
        .collect_unreferenced_blobs_at(far_future + 25 * HOUR_MS)
        .unwrap();
    assert_eq!(collected.removed_blobs, 1);
}

/// Deleting a scope removes its receipts, records and payloads in every session, from the file and
/// the WAL. Conversations and other projects stay, and other writers of the scope are fenced off.
#[tokio::test]
async fn erasing_a_scope_removes_its_memory_from_every_session() {
    const SECRET: &str = "MEMORY-SECRET-THAT-MUST-NOT-REMAIN";

    let tmp = TempDir::new("erase");
    let store = SqliteSessionStore::open(tmp.0.join("sessions.sqlite")).unwrap();
    // The label is only for display, so another one is still the same project.
    let deleted_scope = project("a");
    let same_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"a"),
        label: None,
    };
    let own = create_session(&store, 1, &deleted_scope);
    let other_writer = create_session(&store, 2, &same_scope);
    let other_project = create_session(&store, 3, &project("b"));

    let revision = store_receipt(
        &store,
        &fence(own, 0),
        "inj-1",
        SECRET.as_bytes(),
        &deleted_scope,
    );
    for (session_id, revision) in [(own, revision), (other_writer, 0), (other_project, 0)] {
        let exchange = text_message(1, "a conversation");
        let record = retention_record(session_id, &exchange);
        commit(
            &store,
            fence(session_id, revision),
            vec![exchange],
            Vec::new(),
            vec![record],
        )
        .unwrap();
    }

    let own_revision = revision + 1;
    let stale = store
        .erase_memory_scope(&deleted_scope, Some(&fence(own, own_revision + 1)))
        .expect_err("the fence of the caller must hold");
    assert!(matches!(stale, SdkError::FenceConflict(_)), "{stale}");
    assert_eq!(store.load_pending_retention(own).unwrap().len(), 1);

    let erasure = store
        .erase_memory_scope(&deleted_scope, Some(&fence(own, own_revision)))
        .unwrap();
    assert_eq!(erasure.erased_receipts, ["inj-1"]);
    assert_eq!(erasure.removed_outbox_records, 2);
    assert_eq!(erasure.affected_sessions, 2);
    assert_eq!(erasure.revision, Some(own_revision + 1));
    assert!(erasure.wal_truncated);

    for session_id in [own, other_writer] {
        assert_eq!(
            store.load_all_retention(session_id).unwrap(),
            [] as [RetentionRecord; 0]
        );
        assert_eq!(
            store
                .load_transcript(session_id, BRANCH)
                .await
                .unwrap()
                .len(),
            1
        );
    }
    assert_eq!(
        store.load_pending_retention(other_project).unwrap().len(),
        1
    );
    assert!(store.load_receipt_content("inj-1", own).is_err());
    for entry in std::fs::read_dir(&tmp.0).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            !bytes
                .windows(SECRET.len())
                .any(|window| window == SECRET.as_bytes()),
            "{} still has the deleted memory",
            path.display()
        );
    }

    let planned_before = commit(
        &store,
        fence(other_writer, 1),
        vec![text_message(2, "planned with the deleted memory")],
        Vec::new(),
        Vec::new(),
    )
    .expect_err("a writer that planned before the deletion must reopen its session");
    assert!(
        matches!(planned_before, SdkError::StaleEpoch(_)),
        "{planned_before}"
    );
    commit(
        &store,
        fence(other_project, 1),
        vec![text_message(2, "next")],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
}

/// The payload of a replay attachment can quote a memory. It goes too, also if only the journal of
/// an interrupted turn names it.
#[test]
fn erasing_a_scope_removes_replay_payloads() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let scope = project("a");
    let session_id = create_session(&store, 1, &scope);
    let payload_ref = store_session_blob(&store, session_id, b"signed thinking");
    let attachment = json!({
        "owner": "oms/provider-test",
        "format_version": "1.0.0",
        "scope": "turn",
        "covered_entries": [1],
        "base_projection_digest": ContentDigest::sha256_of(b"base"),
        "compatibility_key": {
            "provider_impl": "test",
            "api_family": "test",
            "endpoint": "https://example.invalid",
            "account_scope": "account",
            "model_compat_class": "model",
            "encoding_rev": "1"
        },
        "payload_ref": payload_ref,
        "replay_mode": "signed_block"
    });
    serde_json::from_value::<oms_contracts::ReplayAttachment>(attachment.clone())
        .expect("the test attachment must match the contract");
    commit(
        &store,
        fence(session_id, 0),
        Vec::new(),
        vec![journal_entry(
            session_id,
            1,
            json!({
                "kind": "provider_response_received",
                "turn_result": { "replay_attachments": [attachment] }
            }),
        )],
        Vec::new(),
    )
    .unwrap();

    let erasure = store.erase_memory_scope(&scope, None).unwrap();
    assert_eq!(erasure.removed_blobs, 1);
    assert_eq!(erasure.revision, None);
    assert!(!has_blob(&store, session_id, &payload_ref));
}

/// A deletion does not change half of a scope: a session that is being moved blocks all of it.
#[test]
fn a_session_in_a_move_blocks_the_erasure() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let scope = project("a");
    let active = create_session(&store, 1, &scope);
    let moving = create_session(&store, 2, &scope);
    let exchange = text_message(1, "hello");
    let record = retention_record(active, &exchange);
    commit(
        &store,
        fence(active, 0),
        vec![exchange],
        Vec::new(),
        vec![record],
    )
    .unwrap();
    store
        .set_move_state(moving, &fence(moving, 0), true)
        .unwrap();

    let error = store
        .erase_memory_scope(&scope, None)
        .expect_err("a frozen session must block the deletion");
    assert!(error.to_string().contains("being moved"), "{error}");
    assert_eq!(store.load_pending_retention(active).unwrap().len(), 1);
}

/// A fork has the entries of its parent, so it also continues from the compaction of its parent.
#[tokio::test]
async fn a_fork_takes_over_the_latest_compaction_epoch() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let parent = create_session(&store, 1, &project("a"));
    commit(
        &store,
        fence(parent, 0),
        vec![text_message(1, "hello")],
        vec![
            journal_entry(
                parent,
                1,
                json!({ "kind": "compaction_epoch", "epoch_entry_id": 1 }),
            ),
            journal_entry(
                parent,
                2,
                json!({ "kind": "compaction_epoch", "epoch_entry_id": 2 }),
            ),
            journal_entry(parent, 3, json!({ "kind": "user_message" })),
        ],
        Vec::new(),
    )
    .unwrap();

    let child = SessionId::new(9);
    store.fork_session(parent, BRANCH, child, None).unwrap();
    let journal = store.load_journal(child).await.unwrap();
    assert_eq!(journal.len(), 1);
    assert_eq!(journal[0].session_id, child);
    assert_eq!(journal[0].payload_json["epoch_entry_id"], 2);
}

/// Mode instructions of middleware stay. A note is memory, whatever its name contains.
#[test]
fn a_note_named_like_a_mode_instruction_is_erased() {
    const NOTE: &str = "02:2147483647:oms-memory-local:note:a:mode-gate-b";
    const INSTRUCTION: &str = "00:2147483647:oms/middleware-core/mode-gate:mode-gate-plan";

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let scope = project("a");
    let session_id = create_session(&store, 1, &scope);
    let revision = store_receipt(&store, &fence(session_id, 0), NOTE, b"a memory", &scope);
    store_receipt(
        &store,
        &fence(session_id, revision),
        INSTRUCTION,
        b"plan only",
        &scope,
    );

    let erasure = store.erase_memory_scope(&scope, None).unwrap();

    assert_eq!(erasure.erased_receipts, [NOTE]);
    assert!(store.load_receipt_content(NOTE, session_id).is_err());
    assert_eq!(
        store.load_receipt_content(INSTRUCTION, session_id).unwrap(),
        b"plan only"
    );
}

#[test]
fn erasing_scope_reports_max_erased_timestamp_across_future_stamped_records() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let scope = project("future-clock");
    let session_id = create_session(&store, 1, &scope);

    let future_outbox_ts = now_ms() + 120_000;
    let exchange = text_message(1, "clock skew turn");
    let mut record = retention_record(session_id, &exchange);
    record.created_at_unix_ms = future_outbox_ts;
    commit(
        &store,
        fence(session_id, 0),
        vec![exchange],
        Vec::new(),
        vec![record],
    )
    .unwrap();

    let erasure = store.erase_memory_scope(&scope, None).unwrap();
    assert_eq!(erasure.removed_outbox_records, 1);
    assert_eq!(erasure.max_erased_timestamp_ms, Some(future_outbox_ts));

    // Empty scope erasure reports None.
    let empty_erasure = store
        .erase_memory_scope(&project("empty-scope"), None)
        .unwrap();
    assert_eq!(empty_erasure.max_erased_timestamp_ms, None);
}
