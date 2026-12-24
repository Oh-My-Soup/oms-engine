//! What a user sees of the stored sessions: the list of recent ones, fork families and branches.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{path::PathBuf, process};

use oms_contracts::{
    ArtifactDigest, BranchId, CanonicalMessage, ContentBlock, ContentDigest, DeliveryState,
    EffectId, EffectLifecycleState, EngineId, ExecutionContextScope, InjectionReceipt,
    JournalEntry, LeaseEpoch, MessageRole, PromptRegion, SessionHeader, SessionId, StorageFence,
    TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    MoveState, SessionForkLineage, SessionSummary, SqliteSessionStore, blob_ref_for_digest,
    session_blob_scope,
};
use rusqlite::Connection;
use semver::Version;
use serde_json::json;

const WRITER: EngineId = EngineId::new(7);
const BRANCH: BranchId = BranchId::new(1);

fn project(name: &str) -> ExecutionContextScope {
    ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(name.as_bytes()),
        label: None,
    }
}

fn create_session_in(
    store: &SqliteSessionStore,
    id: u64,
    context_scope: ExecutionContextScope,
) -> SessionId {
    let session_id = SessionId::new(id);
    let header = SessionHeader {
        session_id,
        active_branch_id: BRANCH,
        revision: 0,
        lease_holder: WRITER,
        lease_epoch: LeaseEpoch::new(1),
        context_scope,
        schema_version: Version::new(0, 1, 0),
        created_at_unix_ms: 1_000,
        updated_at_unix_ms: 1_000,
    };
    store
        .create_session(header, WRITER, LeaseEpoch::new(1))
        .unwrap();
    session_id
}

fn create_session(store: &SqliteSessionStore, id: u64) -> SessionId {
    create_session_in(store, id, project("here"))
}

/// The fence of the current writer, at the current revision.
async fn fence(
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

fn text_message(entry_id: u64, role: MessageRole, text: &str) -> CanonicalMessage {
    CanonicalMessage {
        entry_id,
        parent_entry_id: entry_id.checked_sub(1).filter(|parent| *parent > 0),
        turn_id: TurnId::new(1),
        role,
        content: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        created_at_unix_ms: 2_000 + entry_id,
        injection_receipts: Vec::new(),
    }
}

async fn append(
    store: &SqliteSessionStore,
    session_id: SessionId,
    branch_id: BranchId,
    message: CanonicalMessage,
) {
    let fence = fence(store, session_id, branch_id).await;
    let payload_json = json!({ "kind": "test" });
    let journal_entry = JournalEntry {
        journal_seq: 0,
        session_id,
        branch_id,
        turn_id: TurnId::new(1),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(payload_json.to_string().as_bytes()),
        payload_json,
        recorded_at_unix_ms: 2_000,
    };
    store
        .commit_exchange_atomic(&fence, message, journal_entry, Vec::new())
        .await
        .unwrap();
}

/// Append one question and its answer.
async fn talk(
    store: &SqliteSessionStore,
    session_id: SessionId,
    branch_id: BranchId,
    question: &str,
) {
    let transcript = store.load_transcript(session_id, branch_id).await.unwrap();
    let next = transcript.last().map_or(1, |message| message.entry_id + 1);
    for message in [
        text_message(next, MessageRole::User, question),
        text_message(next + 1, MessageRole::Assistant, "an answer"),
    ] {
        append(store, session_id, branch_id, message).await;
    }
}

/// Set the time of the last change, which the store takes from the clock.
fn set_updated_at(conn: &Connection, session_id: SessionId, updated_at: u64) {
    let changed = conn
        .execute(
            "UPDATE sessions SET header_json = json_set(header_json, '$.updated_at_unix_ms', ?1)
             WHERE session_id = ?2",
            [updated_at, session_id.as_u64()].map(|value| i64::try_from(value).unwrap()),
        )
        .unwrap();
    assert_eq!(changed, 1);
}

fn ids(summaries: &[SessionSummary]) -> Vec<u64> {
    summaries
        .iter()
        .map(|summary| summary.header.session_id.as_u64())
        .collect()
}

struct DatabaseFile {
    dir: PathBuf,
    store: SqliteSessionStore,
    /// A second connection, for changes that the store does not offer.
    conn: Connection,
}

impl DatabaseFile {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("oms_browsing_{name}_{}", process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.sqlite3");
        let store = SqliteSessionStore::open(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        Self { dir, store, conn }
    }
}

impl Drop for DatabaseFile {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.dir));
    }
}

#[tokio::test]
async fn recent_sessions_are_those_with_content_and_the_newest_is_first() {
    let db = DatabaseFile::new("recent");
    let store = &db.store;
    let oldest = create_session(store, 9);
    talk(store, oldest, BRANCH, "  How does the parser work?").await;
    talk(store, oldest, BRANCH, "And the lexer?").await;
    let newest = create_session(store, 2);
    talk(store, newest, BRANCH, "Fix the build").await;
    let named = create_session(store, 5);
    let named_fence = fence(store, named, BRANCH).await;
    store.update_title(&named_fence, "Ideas").unwrap();
    let unused = create_session(store, 7);
    let frozen = create_session(store, 8);
    talk(store, frozen, BRANCH, "moved away").await;
    let frozen_fence = fence(store, frozen, BRANCH).await;
    store.set_move_state(frozen, &frozen_fence, true).unwrap();
    for (session_id, updated_at) in [(oldest, 10), (named, 20), (newest, 30)] {
        set_updated_at(&db.conn, session_id, updated_at);
    }
    set_updated_at(&db.conn, unused, 40);
    set_updated_at(&db.conn, frozen, 50);

    let recent = store.list_recent_sessions(10).unwrap();

    assert_eq!(ids(&recent), [2, 5, 9]);
    assert_eq!(recent[1].title.as_deref(), Some("Ideas"));
    assert_eq!(recent[1].active_branch.message_count, 0);
    assert_eq!(recent[1].active_branch.first_user_text, None);
    let branch = &recent[2].active_branch;
    assert_eq!((branch.message_count, branch.user_message_count), (4, 2));
    assert_eq!(
        branch.first_user_text.as_deref(),
        Some("How does the parser work?")
    );
    assert_eq!(branch.last_user_text.as_deref(), Some("And the lexer?"));
    assert_eq!(branch.last_message_at_unix_ms, Some(2_004));
    assert_eq!(recent[2].header.updated_at_unix_ms, 10);
    assert_eq!(ids(&store.list_recent_sessions(2).unwrap()), [2, 5]);
}

#[tokio::test]
async fn the_latest_session_can_be_limited_to_one_project() {
    let db = DatabaseFile::new("latest");
    let store = &db.store;
    for (id, name, updated_at) in [(1, "here", 10), (2, "here", 20), (3, "elsewhere", 30)] {
        let session_id = create_session_in(store, id, project(name));
        talk(store, session_id, BRANCH, "hello").await;
        set_updated_at(&db.conn, session_id, updated_at);
    }
    let unused = create_session_in(store, 4, project("here"));
    set_updated_at(&db.conn, unused, 40);

    let latest_in = |name: &str| {
        let scope = project(name);
        store
            .latest_session(|header| header.context_scope == scope)
            .unwrap()
            .map(|header| header.session_id.as_u64())
    };

    assert_eq!(latest_in("here"), Some(2));
    assert_eq!(latest_in("elsewhere"), Some(3));
    assert_eq!(latest_in("nowhere"), None);
    let latest = store.latest_session(|_| true).unwrap().unwrap();
    assert_eq!(latest.session_id.as_u64(), 3);
}

#[tokio::test]
async fn a_long_message_is_quoted_in_part_and_a_summary_shows_every_state() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1);
    talk(&store, session_id, BRANCH, &"ä".repeat(5_000)).await;
    let current = fence(&store, session_id, BRANCH).await;
    store.set_move_state(session_id, &current, true).unwrap();

    let summary = store.load_session_summary(session_id).unwrap().unwrap();

    let quote = summary.active_branch.first_user_text.unwrap();
    assert_eq!(quote, "ä".repeat(240));
    assert_eq!(summary.move_state, MoveState::Frozen);
    assert_eq!(summary.fork, None);
    assert_eq!(store.load_session_summary(SessionId::new(2)).unwrap(), None);
}

#[tokio::test]
async fn a_family_has_all_ancestors_and_their_forks() {
    let db = DatabaseFile::new("family");
    let store = &db.store;
    let root = create_session(store, 1);
    talk(store, root, BRANCH, "hello").await;
    let fork = |parent: u64, child: u64, label: Option<&str>| {
        store
            .fork_session(SessionId::new(parent), BRANCH, SessionId::new(child), label)
            .unwrap();
    };
    fork(1, 2, Some("first try"));
    fork(1, 3, None);
    fork(2, 4, Some("deeper"));
    let unrelated = create_session(store, 5);
    talk(store, unrelated, BRANCH, "something else").await;

    let family = store.load_session_family(SessionId::new(4), 10).unwrap();

    assert_eq!(ids(&family), [1, 2, 4, 3]);
    assert_eq!(family[0].fork, None);
    assert_eq!(
        family[2].fork,
        Some(SessionForkLineage {
            parent_session_id: SessionId::new(2),
            from_branch_id: BRANCH,
            label: Some("deeper".to_owned()),
        })
    );
    assert_eq!(
        ids(&store.load_session_family(SessionId::new(4), 3).unwrap()),
        [1, 2, 4],
        "the way to the session itself is kept"
    );
    assert_eq!(ids(&store.load_session_family(unrelated, 10).unwrap()), [5]);

    // A damaged database: the root claims to be a fork of its own descendant.
    db.conn
        .execute(
            "UPDATE sessions SET parent_session_id = 4, fork_from_branch_id = 1 WHERE session_id = 1",
            [],
        )
        .unwrap();
    let mut damaged = ids(&store.load_session_family(root, 10).unwrap());
    damaged.sort_unstable();
    assert_eq!(damaged, [1, 2, 3, 4]);
}

/// Store a receipt that only this session may see, and adopt it with a message.
async fn append_with_receipt(
    store: &SqliteSessionStore,
    session_id: SessionId,
    injection_id: &str,
    content: &[u8],
) {
    let digest = ContentDigest::sha256_of(content);
    let mut receipt = InjectionReceipt {
        injection_id: injection_id.to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"module"),
        config_digest: ContentDigest::sha256_of(b"config"),
        renderer_version: Version::new(0, 2, 0),
        placement: PromptRegion::SessionStartMemory,
        ordering_key: "note".to_owned(),
        rendered_content_ref: blob_ref_for_digest(&digest).unwrap(),
        rendered_content_digest: digest,
        visibility_scope: ExecutionContextScope::Session {
            session_id,
            branch_id: BRANCH,
        },
        delivery_state: DeliveryState::Frozen,
        delivered_at_unix_ms: None,
    };
    let current = fence(store, session_id, BRANCH).await;
    store
        .store_frozen_receipt(&current, &receipt, content)
        .unwrap();
    for (state, delivered_at) in [
        (DeliveryState::Submitted, None),
        (DeliveryState::Acknowledged, Some(5_000)),
    ] {
        let current = fence(store, session_id, BRANCH).await;
        receipt = store
            .transition_injection_receipt(&current, injection_id, state, delivered_at)
            .unwrap()
            .1;
    }
    let mut message = text_message(3, MessageRole::Assistant, "with a note");
    message.injection_receipts.push(receipt);
    append(store, session_id, BRANCH, message).await;
}

#[tokio::test]
async fn a_new_branch_is_an_independent_copy() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1);
    talk(&store, session_id, BRANCH, "hello").await;
    append_with_receipt(&store, session_id, "note", b"a memory").await;
    let original = store.load_transcript(session_id, BRANCH).await.unwrap();

    let before = fence(&store, session_id, BRANCH).await;
    let (new_branch, revision) = store.create_branch(&before).unwrap();

    assert_eq!(new_branch, BranchId::new(2));
    assert_eq!(revision, before.expected_rev + 1);
    let copied = store.load_transcript(session_id, new_branch).await.unwrap();
    let contents = |messages: &[CanonicalMessage]| {
        messages
            .iter()
            .map(|message| (message.entry_id, message.content.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(contents(&copied), contents(&original));
    let receipts = store.load_adopted_receipts(session_id, new_branch).unwrap();
    assert_eq!(receipts.len(), 1);
    assert_ne!(receipts[0].injection_id, "note");
    assert_eq!(copied[2].injection_receipts, receipts);
    assert_eq!(
        receipts[0].visibility_scope,
        ExecutionContextScope::Session {
            session_id,
            branch_id: new_branch
        }
    );
    assert_eq!(
        store
            .load_receipt_content(&receipts[0].injection_id, session_id)
            .unwrap(),
        b"a memory"
    );

    talk(&store, session_id, new_branch, "only here").await;
    assert_eq!(
        store.load_transcript(session_id, BRANCH).await.unwrap(),
        original
    );
    let branches = store.list_branches(session_id).unwrap();
    assert_eq!(
        branches
            .iter()
            .map(|branch| (branch.branch_id.as_u64(), branch.message_count))
            .collect::<Vec<_>>(),
        [(1, 3), (2, 5)]
    );
    assert_eq!(branches[1].last_user_text.as_deref(), Some("only here"));
    let summary = store.load_session_summary(session_id).unwrap().unwrap();
    assert_eq!(summary.active_branch.branch_id, BRANCH);

    let again = fence(&store, session_id, new_branch).await;
    assert_eq!(store.create_branch(&again).unwrap().0, BranchId::new(3));
}

/// Another session stores the erased text again, so its blob exists, but not for this session.
#[tokio::test]
async fn an_erased_receipt_does_not_stop_a_copy_when_another_session_has_its_blob() {
    const CONTENT: &[u8] = b"a memory";
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let forgetful = create_session(&store, 1);
    talk(&store, forgetful, BRANCH, "hello").await;
    append_with_receipt(&store, forgetful, "note", CONTENT).await;
    let current = fence(&store, forgetful, BRANCH).await;
    store.erase_receipt_content(&current, "note").unwrap();
    let other = create_session(&store, 2);
    talk(&store, other, BRANCH, "hello").await;
    append_with_receipt(&store, other, "other note", CONTENT).await;

    let current = fence(&store, forgetful, BRANCH).await;
    let (new_branch, _) = store.create_branch(&current).unwrap();
    let fork = store
        .fork_session(forgetful, BRANCH, SessionId::new(3), None)
        .unwrap();

    let blob_ref = blob_ref_for_digest(&ContentDigest::sha256_of(CONTENT)).unwrap();
    for (session_id, branch_id) in [
        (forgetful, new_branch),
        (fork.session_id, fork.active_branch_id),
    ] {
        let copied = store.load_transcript(session_id, branch_id).await.unwrap();
        assert_eq!(copied.len(), 3);
        let receipts = store
            .load_adopted_receipt_records(session_id, branch_id)
            .unwrap();
        assert_eq!(receipts.len(), 1);
        assert!(receipts[0].erased);
        let refused = store
            .load_blob_scoped(&blob_ref, &session_blob_scope(session_id))
            .unwrap_err();
        assert!(
            matches!(refused, SdkError::CapabilityDenied(_)),
            "{refused}"
        );
    }
    assert_eq!(
        store.load_receipt_content("other note", other).unwrap(),
        CONTENT
    );
}

#[tokio::test]
async fn open_work_only_stops_the_copy_of_its_own_branch() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1);
    talk(&store, session_id, BRANCH, "hello").await;
    let current = fence(&store, session_id, BRANCH).await;
    let (busy, _) = store.create_branch(&current).unwrap();
    let payload_json = json!({ "kind": "provider_turn" });
    let dispatch = JournalEntry {
        journal_seq: 0,
        session_id,
        branch_id: busy,
        turn_id: TurnId::new(2),
        effect_id: Some(EffectId::new(1)),
        logical_call_id: None,
        state: EffectLifecycleState::DispatchCommitted,
        payload_digest: ContentDigest::sha256_of(payload_json.to_string().as_bytes()),
        payload_json,
        recorded_at_unix_ms: 3_000,
    };
    let current = fence(&store, session_id, busy).await;
    store
        .append_journal_entry(&current, dispatch)
        .await
        .unwrap();

    let current = fence(&store, session_id, busy).await;
    let refused = store.create_branch(&current).unwrap_err();
    assert!(matches!(refused, SdkError::InvalidArgument(_)), "{refused}");
    assert_eq!(fence(&store, session_id, busy).await, current);

    let current = fence(&store, session_id, BRANCH).await;
    assert_eq!(store.create_branch(&current).unwrap().0, BranchId::new(3));
}

#[tokio::test]
async fn a_branch_without_messages_is_not_copied() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1);
    let empty = fence(&store, session_id, BRANCH).await;

    let refused = store.create_branch(&empty).unwrap_err();

    assert!(matches!(&refused, SdkError::NotFound(_)), "{refused}");
    assert!(refused.to_string().contains("no messages"), "{refused}");
    assert_eq!(fence(&store, session_id, BRANCH).await, empty);
    let branches = store.list_branches(session_id).unwrap();
    assert_eq!(branches.len(), 1, "the empty active branch is listed");
    assert!(matches!(
        store.list_branches(SessionId::new(2)),
        Err(SdkError::NotFound(_))
    ));
}

#[tokio::test]
async fn a_resume_opens_the_branch_that_was_made_active() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = create_session(&store, 1);
    talk(&store, session_id, BRANCH, "hello").await;
    let current = fence(&store, session_id, BRANCH).await;
    let (new_branch, _) = store.create_branch(&current).unwrap();

    let stale = StorageFence {
        branch_id: new_branch,
        ..current
    };
    let refused = store.activate_branch(&stale).unwrap_err();
    assert!(matches!(refused, SdkError::FenceConflict(_)), "{refused}");
    let missing = fence(&store, session_id, BranchId::new(9)).await;
    let refused = store.activate_branch(&missing).unwrap_err();
    assert!(refused.to_string().contains("no branch 9"), "{refused}");
    let header = store.load_header(session_id).await.unwrap().unwrap();
    assert_eq!(header.active_branch_id, BRANCH);

    let current = fence(&store, session_id, new_branch).await;
    let revision = store.activate_branch(&current).unwrap();

    let header = store.load_header(session_id).await.unwrap().unwrap();
    assert_eq!(header.active_branch_id, new_branch);
    assert_eq!(header.revision, revision);
}
