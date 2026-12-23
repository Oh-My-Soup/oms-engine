//! Titles and branches: changes of the stored session between the runs of a coordinator.

use oms_contracts::{BranchId, MessageRole, SessionId, StorageFence};
use oms_runtime::{CrashFaultPoint, RuntimeError};
use oms_sdk::{SdkError, SessionStore};
use oms_security_runtime::{ProtectedSecret, StreamingLiteralRedactor};

use super::{
    Arc, AtomicUsize, BRANCH, EngineId, Provider, Reply, SESSION, SessionCoordinator,
    SessionCoordinatorBuilder, SessionCoordinatorConfig, SqliteSessionStore, TestProvider, engine,
    text_turn, tool_outcomes, touch_tools, touch_turn,
};

fn answers(texts: &[&str]) -> Arc<TestProvider> {
    TestProvider::new(
        texts
            .iter()
            .map(|text| Reply::Turn(text_turn(text)))
            .collect(),
    )
}

/// Another engine that opens `branch_id` of the session.
fn engine_on(
    store: &SqliteSessionStore,
    provider: &Arc<TestProvider>,
    branch_id: BranchId,
) -> SessionCoordinatorBuilder {
    let engine_id: EngineId = store.allocate_engine_id().unwrap();
    SessionCoordinator::builder(
        SessionCoordinatorConfig::new(engine_id, SESSION, branch_id, "test-model"),
        store.clone(),
        Arc::clone(provider) as Arc<dyn Provider>,
    )
}

#[tokio::test]
async fn a_title_is_stored_without_secrets_and_the_session_goes_on() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "key",
        b"sk-title-secret".to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();
    let provider = answers(&["one", "two"]);
    let mut session = engine(&store, &provider)
        .with_redactor(redactor)
        .create_session()
        .await
        .unwrap();
    session.run_turn("first").await.unwrap();

    let title = session
        .set_title("rotate sk-title-secret now")
        .await
        .unwrap();

    assert_eq!(title, "rotate [REDACTED] now");
    assert_eq!(store.get_title(SESSION).unwrap(), Some(title));
    assert_eq!(session.run_turn("second").await.unwrap().final_text, "two");
}

#[tokio::test]
async fn a_new_branch_and_its_origin_go_on_apart() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = answers(&["shared answer", "origin answer", "branch answer"]);
    let mut origin = engine(&store, &provider).create_session().await.unwrap();
    origin.run_turn("shared").await.unwrap();
    let shared = origin.transcript().to_vec();

    let new_branch = origin.create_branch().await.unwrap();
    assert_eq!(new_branch, BranchId::new(2));
    assert_eq!(origin.branch_id(), BRANCH);
    origin.run_turn("only in the origin").await.unwrap();
    drop(origin);

    let (mut branched, _) = engine_on(&store, &provider, new_branch)
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(branched.transcript(), shared);
    branched.activate_branch().await.unwrap();
    branched.run_turn("only in the branch").await.unwrap();

    let stored_origin = store.load_transcript(SESSION, BRANCH).await.unwrap();
    let stored_branch = store.load_transcript(SESSION, new_branch).await.unwrap();
    let answer = |messages: &[oms_contracts::CanonicalMessage]| {
        messages.last().map(|message| message.content.clone())
    };
    assert_eq!(
        answer(&stored_origin),
        Some(text_turn("origin answer").assistant_content)
    );
    assert_eq!(
        answer(&stored_branch),
        Some(text_turn("branch answer").assistant_content)
    );
    let header = store.load_header(SESSION).await.unwrap().unwrap();
    assert_eq!(header.active_branch_id, new_branch);
}

/// The copy of the compaction epoch takes the journal number that the origin would use next.
#[tokio::test]
async fn a_branch_of_a_compacted_session_is_compacted_and_both_go_on() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let long = "many words ".repeat(200);
    let provider = answers(&[&long, &long, "origin", "branch"]);
    let mut origin = engine(&store, &provider).create_session().await.unwrap();
    origin.run_turn("one").await.unwrap();
    origin.run_turn("two").await.unwrap();
    let before = origin.estimated_history_tokens();
    let compacted = origin.compact_session(1_000).await.unwrap();
    assert_eq!(origin.estimated_history_tokens(), compacted.after_tokens);
    assert!(origin.estimated_history_tokens() < before);

    let new_branch = origin.create_branch().await.unwrap();
    assert_eq!(origin.run_turn("three").await.unwrap().final_text, "origin");
    drop(origin);

    let (mut branched, _) = engine_on(&store, &provider, new_branch)
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(branched.estimated_history_tokens(), compacted.after_tokens);
    assert_eq!(
        branched.run_turn("three").await.unwrap().final_text,
        "branch"
    );
}

#[tokio::test]
async fn a_branch_has_the_answer_of_an_interrupted_run() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = answers(&["the answer"]);
    let mut session = engine(&store, &provider)
        .with_crash_hook(CrashFaultPoint::AfterProviderResponseBeforeAdoption)
        .create_session()
        .await
        .unwrap();
    session.run_turn("one").await.unwrap_err();
    session.set_crash_hook(None);

    let new_branch = session.create_branch().await.unwrap();

    let copied = store.load_transcript(SESSION, new_branch).await.unwrap();
    assert_eq!(
        copied.last().unwrap().content,
        text_turn("the answer").assistant_content
    );
}

/// Points at which a crash leaves a tool call without a result in the transcript, and the outcome
/// that recovery gives it.
const OPEN_TOOL_CALLS: [(CrashFaultPoint, &str); 3] = [
    (
        CrashFaultPoint::AfterProviderResponseBeforeAdoption,
        "never ran",
    ),
    (CrashFaultPoint::AfterDispatchCommitBeforeIo, "unknown"),
    // The tool finished, so no dispatch is open, only the exchange is missing.
    (CrashFaultPoint::BeforeExchangeCommit, "completed"),
];

/// A stored session whose process died at `point` of a turn that calls a tool.
async fn crashed_at(point: CrashFaultPoint) -> SqliteSessionStore {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = TestProvider::new(vec![Reply::Turn(touch_turn(&["call_a"]))]);
    let mut session = engine(&store, &provider)
        .with_tools(touch_tools(&Arc::new(AtomicUsize::new(0))))
        .with_crash_hook(point)
        .create_session()
        .await
        .unwrap();
    session.run_turn("touch").await.unwrap_err();
    store
}

/// Open the session with a model once, which ends the work that the crash left open.
async fn recover(store: &SqliteSessionStore) {
    let (recovered, _) = engine(store, &answers(&[]))
        .with_tools(touch_tools(&Arc::new(AtomicUsize::new(0))))
        .recover_session(true)
        .await
        .unwrap();
    drop(recovered);
}

/// Take the lease of the session like a program that runs no engine.
async fn take_lease(store: &SqliteSessionStore) -> StorageFence {
    let header = store.load_header(SESSION).await.unwrap().unwrap();
    let writer_id = store.allocate_engine_id().unwrap();
    let epoch = header.lease_epoch.checked_next().unwrap();
    let header = store.replace_lease(SESSION, writer_id, epoch).unwrap();
    StorageFence {
        session_id: SESSION,
        branch_id: BRANCH,
        writer_id,
        expected_rev: header.revision,
        expected_lease_epoch: header.lease_epoch,
    }
}

fn assert_open_work(refused: &SdkError, point: CrashFaultPoint) {
    assert!(
        matches!(refused, SdkError::InvalidArgument(_)),
        "{point:?}: {refused}"
    );
    assert!(
        refused
            .to_string()
            .contains("open the session with a model first"),
        "{point:?}: {refused}"
    );
}

/// The copy would show an unanswered request, and recovery would never warn about its call.
#[tokio::test]
async fn a_branch_with_open_work_is_copied_only_after_recovery() {
    for (point, outcome) in OPEN_TOOL_CALLS {
        let store = crashed_at(point).await;
        let current = take_lease(&store).await;

        let refused = store.create_branch(&current).unwrap_err();

        assert_open_work(&refused, point);
        assert_eq!(store.list_branches(SESSION).unwrap().len(), 1);
        let header = store.load_header(SESSION).await.unwrap().unwrap();
        assert_eq!(header.revision, current.expected_rev, "{point:?}");

        recover(&store).await;
        let current = take_lease(&store).await;
        let (new_branch, _) = store.create_branch(&current).unwrap();
        let copied = store.load_transcript(SESSION, new_branch).await.unwrap();
        assert_eq!(tool_outcomes(&copied), [outcome], "{point:?}");
    }
}

#[tokio::test]
async fn a_session_with_open_work_is_forked_only_by_the_owner_of_its_turn() {
    let refused_fork = SessionId::new(2);
    let fork_during_turn = SessionId::new(3);
    let fork_after_recovery = SessionId::new(4);
    for (point, outcome) in OPEN_TOOL_CALLS {
        let store = crashed_at(point).await;

        let refused = store
            .fork_session(SESSION, BRANCH, refused_fork, None)
            .unwrap_err();

        assert_open_work(&refused, point);
        assert_eq!(store.load_header(refused_fork).await.unwrap(), None);

        store
            .fork_session_during_turn(SESSION, BRANCH, fork_during_turn, None)
            .unwrap();
        let copied = store
            .load_transcript(fork_during_turn, BRANCH)
            .await
            .unwrap();
        assert_eq!(copied.len(), 1, "{point:?}");
        assert_eq!(copied[0].role, MessageRole::User);

        recover(&store).await;
        store
            .fork_session(SESSION, BRANCH, fork_after_recovery, None)
            .unwrap();
        let copied = store
            .load_transcript(fork_after_recovery, BRANCH)
            .await
            .unwrap();
        assert_eq!(tool_outcomes(&copied), [outcome], "{point:?}");
    }
}

#[tokio::test]
async fn an_engine_without_the_lease_changes_nothing() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = answers(&["one"]);
    let mut old = engine(&store, &provider).create_session().await.unwrap();
    old.run_turn("one").await.unwrap();
    let (_new, _) = engine(&store, &provider)
        .recover_session(true)
        .await
        .unwrap();

    for refused in [
        old.set_title("late").await.map(drop).unwrap_err(),
        old.create_branch().await.map(drop).unwrap_err(),
        old.activate_branch().await.unwrap_err(),
    ] {
        assert!(matches!(refused, RuntimeError::StaleEpoch(_)), "{refused}");
    }
    assert_eq!(store.get_title(SESSION).unwrap(), None);
    assert_eq!(store.list_branches(SESSION).unwrap().len(), 1);
}
