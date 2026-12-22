//! A crash at every point of a run, and a process that is really killed.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use oms_contracts::{EffectLifecycleState, MessageRole};
use oms_runtime::{CrashFaultPoint, RuntimeError};
use oms_sdk::SessionStore;

use super::{
    ACKNOWLEDGED_AT, Arc, AtomicUsize, BRANCH, ContentDigest, Ordering, PromptRegion, Reply,
    SESSION, SdkError, SqliteSessionStore, TestProvider, Tool, ToolDescriptor,
    ToolExecutionContext, ToolInvocation, ToolOutput, ToolRegistry, async_trait, engine,
    memory_with, text_turn, tool_outcomes, touch_descriptor, touch_tools, touch_turn,
};

const CHILD_DIR: &str = "OMS_TEST_KILLED_CHILD_DIR";

struct Expected {
    point: CrashFaultPoint,
    outcomes: &'static [&'static str],
    executions: usize,
    unknown_effects: usize,
    provider_outcomes: usize,
}

#[tokio::test]
async fn a_crash_at_any_point_leaves_a_session_that_continues() {
    let cases = [
        Expected {
            point: CrashFaultPoint::AfterProviderDispatchCommitBeforeIo,
            outcomes: &[],
            executions: 0,
            unknown_effects: 1,
            provider_outcomes: 0,
        },
        Expected {
            point: CrashFaultPoint::AfterProviderResponseBeforeAdoption,
            outcomes: &["never ran", "never ran"],
            executions: 0,
            unknown_effects: 0,
            provider_outcomes: 1,
        },
        Expected {
            point: CrashFaultPoint::AfterDispatchCommitBeforeIo,
            outcomes: &["unknown", "never ran"],
            executions: 0,
            unknown_effects: 1,
            provider_outcomes: 1,
        },
        Expected {
            point: CrashFaultPoint::AfterToolDispatchedBeforeOutcome,
            outcomes: &["unknown", "unknown"],
            executions: 0,
            unknown_effects: 2,
            provider_outcomes: 1,
        },
        Expected {
            point: CrashFaultPoint::BeforeExchangeCommit,
            outcomes: &["completed", "completed"],
            executions: 2,
            unknown_effects: 0,
            provider_outcomes: 1,
        },
        Expected {
            point: CrashFaultPoint::AfterExchangeCommit,
            outcomes: &["completed", "completed"],
            executions: 2,
            unknown_effects: 0,
            provider_outcomes: 0,
        },
    ];
    for expected in cases {
        crash_and_continue(&expected).await;
    }
}

async fn crash_and_continue(expected: &Expected) {
    let point = expected.point;
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    let (memory, loader) = memory_with(&[PromptRegion::SessionStartMemory]);

    let crashed_provider = TestProvider::new(vec![Reply::Turn(touch_turn(&["call_a", "call_b"]))]);
    let mut crashed = engine(&store, &crashed_provider)
        .with_tools(touch_tools(&executions))
        .with_memory(memory.clone(), Some(loader.clone()))
        .with_crash_hook(point)
        .create_session()
        .await
        .unwrap();
    let error = crashed.run_turn("touch both").await.unwrap_err();
    assert!(
        matches!(error, RuntimeError::CrashInjected(at) if at == point),
        "{point:?}: {error:?}"
    );
    drop(crashed);

    let provider = TestProvider::new(vec![Reply::Turn(text_turn("done"))]);
    let (mut recovered, report) = engine(&store, &provider)
        .with_tools(touch_tools(&executions))
        .with_memory(memory.clone(), Some(loader))
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(
        report.recovered_effects.len(),
        expected.unknown_effects,
        "{point:?}"
    );
    assert_eq!(
        report.recovered_provider_outcomes, expected.provider_outcomes,
        "{point:?}"
    );
    assert_eq!(
        tool_outcomes(recovered.transcript()),
        expected.outcomes,
        "{point:?}"
    );
    assert_eq!(
        store.load_pending_dispatches(SESSION).unwrap(),
        [] as [oms_contracts::JournalEntry; 0]
    );
    assert_eq!(
        store.load_pending_provider_outcomes(SESSION).unwrap(),
        [] as [oms_contracts::JournalEntry; 0]
    );

    // The request plan of the crashed call can still be read.
    let journal = store.load_journal(SESSION).await.unwrap();
    let first_request = journal
        .iter()
        .find(|entry| entry.payload_json["kind"] == "provider_turn")
        .and_then(|entry| entry.effect_id)
        .unwrap();
    let submitted = recovered
        .load_submitted_plan(first_request)
        .await
        .unwrap()
        .unwrap();
    if let Some(sent) = crashed_provider.plans().first() {
        assert_eq!(&submitted, sent, "{point:?}");
    }

    let summary = recovered.run_turn("go on").await.unwrap();
    assert_eq!(summary.final_text, "done");
    assert_eq!(
        executions.load(Ordering::SeqCst),
        expected.executions,
        "{point:?}: no tool runs twice"
    );

    // The next request has the note exactly once, with the frozen text, and without a new query.
    let plans = provider.plans();
    let notes: Vec<&ContentDigest> = plans[0]
        .rendered_contributions
        .iter()
        .map(|receipt| &receipt.rendered_content_digest)
        .collect();
    assert_eq!(
        notes,
        [&submitted.rendered_contributions[0].rendered_content_digest],
        "{point:?}"
    );
    assert_eq!(memory.queries(), 1, "{point:?}");

    // No ID of the crashed process is used for something else.
    let journal = store.load_journal(SESSION).await.unwrap();
    let dispatched: Vec<u64> = journal
        .iter()
        .filter(|entry| entry.state == EffectLifecycleState::DispatchCommitted)
        .map(|entry| entry.effect_id.unwrap().as_u64())
        .collect();
    let distinct: BTreeSet<u64> = dispatched.iter().copied().collect();
    assert_eq!(dispatched.len(), distinct.len(), "{point:?}");
    assert!(
        plans[0].turn_id > submitted.turn_id
            && plans[0].run_id > submitted.run_id
            && plans[0].attempt_id > submitted.attempt_id,
        "{point:?}"
    );
}

#[tokio::test]
async fn a_final_answer_is_adopted_with_its_contributions_after_a_crash() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (memory, loader) = memory_with(&[PromptRegion::SessionStartMemory]);
    let mut crashed = engine(
        &store,
        &TestProvider::new(vec![Reply::Turn(text_turn("the answer"))]),
    )
    .with_memory(memory, Some(loader))
    .with_crash_hook(CrashFaultPoint::AfterProviderResponseBeforeAdoption)
    .create_session()
    .await
    .unwrap();
    crashed.run_turn("a question").await.unwrap_err();
    drop(crashed);
    assert_eq!(
        store.load_adopted_receipts(SESSION, BRANCH).unwrap(),
        [] as [oms_contracts::InjectionReceipt; 0]
    );

    let (recovered, _) = engine(&store, &TestProvider::new(Vec::new()))
        .recover_session(true)
        .await
        .unwrap();
    let answer = recovered.transcript().last().unwrap();
    assert_eq!(answer.role, MessageRole::Assistant);
    assert_eq!(answer.content, text_turn("the answer").assistant_content);
    let adopted = store.load_adopted_receipts(SESSION, BRANCH).unwrap();
    assert_eq!(adopted.len(), 1);
    assert_eq!(adopted[0].delivered_at_unix_ms, Some(ACKNOWLEDGED_AT));
    assert_eq!(answer.injection_receipts, adopted);
}

/// Recovering twice finds nothing left to do.
#[tokio::test]
async fn recovery_can_be_repeated() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    let provider = TestProvider::new(vec![Reply::Turn(touch_turn(&["call_a"]))]);
    let mut crashed = engine(&store, &provider)
        .with_tools(touch_tools(&executions))
        .with_crash_hook(CrashFaultPoint::AfterDispatchCommitBeforeIo)
        .create_session()
        .await
        .unwrap();
    crashed.run_turn("touch").await.unwrap_err();
    drop(crashed);

    let (first, _) = engine(&store, &provider)
        .recover_session(true)
        .await
        .unwrap();
    let transcript = first.transcript().to_vec();
    drop(first);
    let (second, report) = engine(&store, &provider)
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(
        report.recovered_effects,
        [] as [oms_runtime::RecoveredEffect; 0]
    );
    assert_eq!(report.recovered_provider_outcomes, 0);
    assert_eq!(second.transcript(), transcript);
}

/// Writes down that it runs, and then blocks until its process ends.
struct BlockingTool {
    dir: PathBuf,
}

#[async_trait]
impl Tool for BlockingTool {
    fn descriptor(&self) -> ToolDescriptor {
        touch_descriptor()
    }

    async fn execute(
        &self,
        _invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        std::fs::write(self.dir.join("running"), b"").unwrap();
        // The parent kills this process. If the parent died, the child must end too.
        tokio::time::sleep(Duration::from_secs(60)).await;
        Ok(ToolOutput::text("not reached"))
    }
}

/// The process that [`a_killed_process_leaves_a_session_that_continues`] starts and kills.
#[tokio::test]
#[ignore = "runs only as the child process of another test"]
async fn killed_child() {
    let Some(dir) = std::env::var_os(CHILD_DIR).map(PathBuf::from) else {
        return;
    };
    let store = SqliteSessionStore::open(database(&dir)).unwrap();
    let mut tools = ToolRegistry::new();
    tools
        .register_static(Arc::new(BlockingTool { dir }))
        .unwrap();
    let provider = TestProvider::new(vec![Reply::Turn(touch_turn(&["call_a"]))]);
    let mut session = engine(&store, &provider)
        .with_tools(tools)
        .create_session()
        .await
        .unwrap();
    session.run_turn("touch").await.unwrap();
}

#[tokio::test]
async fn a_killed_process_leaves_a_session_that_continues() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crashes::killed_child", "--ignored"])
        .env(CHILD_DIR, dir.path())
        .spawn()
        .unwrap();
    let running = dir.path().join("running");
    for _ in 0..600 {
        if running.exists() || child.try_wait().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let was_running = running.exists();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(was_running, "the child did not reach its tool call");

    let store = SqliteSessionStore::open(database(dir.path())).unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    let provider = TestProvider::new(vec![Reply::Turn(text_turn("done"))]);
    let (mut recovered, report) = engine(&store, &provider)
        .with_tools(touch_tools(&executions))
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(report.recovered_effects.len(), 1);
    assert_eq!(
        report.recovered_effects[0].previous_state,
        EffectLifecycleState::Dispatched
    );
    assert_eq!(tool_outcomes(recovered.transcript()), ["unknown"]);
    assert_eq!(
        recovered.run_turn("go on").await.unwrap().final_text,
        "done"
    );
    assert_eq!(executions.load(Ordering::SeqCst), 0);
}

fn database(dir: &Path) -> PathBuf {
    dir.join("session.sqlite3")
}
