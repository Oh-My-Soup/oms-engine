//! Retention delivery, memory erasure and compaction epochs (RFC-0001 §2.1, §4.4 Slot 2).

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, ContentDigest, EngineEvent, EngineId,
    ExecutionContextScope, ModuleIdentity, ProjectionConstraints, PromptContribution,
    ProviderEvent, ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult, RetentionRecord,
    SessionId, SpanRange, TokenUsage,
};
use oms_memory_local::LocalMemorySystem;
use oms_runtime::{
    CrashFaultPoint, SessionCoordinator, SessionCoordinatorConfig, erase_memory_scope,
};
use oms_sdk::{MemorySystem, Provider, SdkError, SessionStore};
use oms_storage_sqlite::SqliteSessionStore;
use tokio::sync::mpsc;

const SESSION: SessionId = SessionId::new(1);
const BRANCH: BranchId = BranchId::new(1);

/// Answers each turn with the next text. Without constraints, asking for them fails.
struct ScriptedProvider {
    answers: Mutex<VecDeque<String>>,
    constraints: Mutex<Option<ProjectionConstraints>>,
    plans: Mutex<Vec<ProviderRequestPlan>>,
}

impl ScriptedProvider {
    fn new(answers: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().map(|text| (*text).to_owned()).collect()),
            constraints: Mutex::new(Some(ProjectionConstraints::default())),
            plans: Mutex::new(Vec::new()),
        })
    }

    fn set_constraints(&self, constraints: Option<ProjectionConstraints>) {
        *self.constraints.lock().unwrap() = constraints;
    }

    fn last_plan(&self) -> ProviderRequestPlan {
        self.plans.lock().unwrap().last().unwrap().clone()
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn provider_id(&self) -> &'static str {
        "scripted-memory-provider"
    }

    async fn projection_constraints(
        &self,
        _plan: &ProviderRequestPlan,
    ) -> Result<ProjectionConstraints, SdkError> {
        self.constraints
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| SdkError::Internal("no constraints".to_owned()))
    }

    async fn stream_turn(
        &self,
        plan: ProviderRequestPlan,
        event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError> {
        self.plans.lock().unwrap().push(plan);
        let text = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| SdkError::Internal("no answer left".to_owned()))?;
        let result = ProviderTurnResult {
            response_id: Some("response".to_owned()),
            assistant_content: vec![ContentBlock::Text { text }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage::default(),
            replay_attachments: Vec::new(),
            continuation: None,
        };
        for event in [
            ProviderEvent::RequestAcknowledged {
                response_id: result.response_id.clone(),
                acknowledged_at_unix_ms: 1_700_000_000_500,
            },
            ProviderEvent::Completed(result.clone()),
        ] {
            drop(event_tx.send(event).await);
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BackendMode {
    Store,
    Hang,
    FailEntry(u64),
}

struct StoredExchange {
    entry_id: u64,
    text: String,
    scope: ExecutionContextScope,
}

struct TestMemory {
    identity: ModuleIdentity,
    mode: Mutex<BackendMode>,
    stored: Mutex<Vec<StoredExchange>>,
}

impl TestMemory {
    fn new(mode: BackendMode) -> Arc<Self> {
        Arc::new(Self {
            identity: LocalMemorySystem::default_module_identity(),
            mode: Mutex::new(mode),
            stored: Mutex::new(Vec::new()),
        })
    }

    fn stored_entry_ids(&self) -> Vec<u64> {
        let stored = self.stored.lock().unwrap();
        stored.iter().map(|exchange| exchange.entry_id).collect()
    }
}

#[async_trait]
impl MemorySystem for TestMemory {
    fn module_identity(&self) -> &ModuleIdentity {
        &self.identity
    }

    async fn retrieve_contributions(
        &self,
        _session_id: SessionId,
        _branch_id: BranchId,
        _query: &str,
        _scope: &ExecutionContextScope,
    ) -> Result<Vec<PromptContribution>, SdkError> {
        Ok(Vec::new())
    }

    async fn retain_exchange(
        &self,
        record: RetentionRecord,
        payload: &[u8],
        scope: &ExecutionContextScope,
    ) -> Result<(), SdkError> {
        let mode = *self.mode.lock().unwrap();
        match mode {
            BackendMode::Hang => std::future::pending().await,
            BackendMode::FailEntry(entry_id) if entry_id == record.exchange_entry_id => {
                Err(SdkError::Internal("backend offline".to_owned()))
            }
            BackendMode::Store | BackendMode::FailEntry(_) => {
                let message: CanonicalMessage = serde_json::from_slice(payload)
                    .map_err(|error| SdkError::InvalidArgument(error.to_string()))?;
                self.stored.lock().unwrap().push(StoredExchange {
                    entry_id: record.exchange_entry_id,
                    text: message_text(&message),
                    scope: scope.clone(),
                });
                Ok(())
            }
        }
    }

    async fn delete_scope(&self, _scope: &ExecutionContextScope) -> Result<(), SdkError> {
        Ok(())
    }
}

fn message_text(message: &CanonicalMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn project() -> ExecutionContextScope {
    ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"project"),
        label: Some("project".to_owned()),
    }
}

fn config(engine_id: u64) -> SessionCoordinatorConfig {
    let mut config =
        SessionCoordinatorConfig::new(EngineId::new(engine_id), SESSION, BRANCH, "test-model");
    config.context_scope = project();
    config
}

async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..2_000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out: {what}");
}

/// The turn ends although the backend never answers. The process then ends between the adoption of
/// the exchange and its delivery, and the next start delivers the prompt and the answer, with their
/// content and in the scope that recall uses.
#[tokio::test]
async fn a_crash_before_the_delivery_loses_no_exchange() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut coordinator = SessionCoordinator::builder(
        config(1),
        store.clone(),
        ScriptedProvider::new(&["The zeppelin runs in Frankfurt"]),
    )
    .with_memory(TestMemory::new(BackendMode::Hang), None)
    .create_session()
    .await
    .unwrap();
    tokio::time::timeout(
        Duration::from_secs(10),
        coordinator.run_turn("Where does the zeppelin run?"),
    )
    .await
    .expect("a backend that hangs must not delay the turn")
    .unwrap();
    drop(coordinator);
    assert_eq!(store.load_pending_retention(SESSION).unwrap().len(), 2);

    let memory = TestMemory::new(BackendMode::Store);
    let backend: Arc<dyn MemorySystem> = Arc::<TestMemory>::clone(&memory);
    let (_coordinator, report) =
        SessionCoordinator::builder(config(2), store.clone(), ScriptedProvider::new(&[]))
            .with_memory(backend, None)
            .recover_session(true)
            .await
            .unwrap();
    assert_eq!(report.pending_retention_count, 2);
    wait_until("the background delivery", || {
        store.load_pending_retention(SESSION).unwrap().is_empty()
    })
    .await;

    let stored = memory.stored.lock().unwrap();
    let texts: Vec<&str> = stored.iter().map(|item| item.text.as_str()).collect();
    assert_eq!(
        texts,
        [
            "Where does the zeppelin run?",
            "The zeppelin runs in Frankfurt"
        ]
    );
    assert!(stored.iter().all(|item| item.scope == project()));
}

/// Exchanges of one project never become memory of another, also if the session is resumed there
/// before they are delivered, or before the last one is in the transcript.
#[tokio::test]
async fn a_session_resumed_elsewhere_keeps_its_old_exchanges_in_their_project() {
    let elsewhere = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"elsewhere"),
        label: None,
    };
    for crash in [
        None,
        Some(CrashFaultPoint::AfterProviderResponseBeforeAdoption),
    ] {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let mut first =
            SessionCoordinator::builder(config(1), store.clone(), ScriptedProvider::new(&["old"]))
                .with_memory(TestMemory::new(BackendMode::Hang), None)
                .create_session()
                .await
                .unwrap();
        first.set_crash_hook(crash);
        assert_eq!(first.run_turn("old prompt").await.is_err(), crash.is_some());
        drop(first);

        let memory = TestMemory::new(BackendMode::Store);
        let backend: Arc<dyn MemorySystem> = Arc::<TestMemory>::clone(&memory);
        let mut moved = config(2);
        moved.context_scope = elsewhere.clone();
        let (mut resumed, _) =
            SessionCoordinator::builder(moved, store.clone(), ScriptedProvider::new(&["new"]))
                .with_memory(backend, None)
                .recover_session(true)
                .await
                .unwrap();
        resumed.run_turn("new prompt").await.unwrap();
        resumed.drain_pending_retention().await.unwrap();

        let stored = memory.stored.lock().unwrap();
        let scopes: Vec<(&str, bool)> = stored
            .iter()
            .map(|item| (item.text.as_str(), item.scope == project()))
            .collect();
        assert_eq!(
            scopes,
            [
                ("old prompt", true),
                ("old", true),
                ("new prompt", false),
                ("new", false)
            ],
            "{crash:?}"
        );
    }
}

/// A record that the backend refuses stays pending, is reported, does not hold up the next one, and
/// is delivered later.
#[tokio::test]
async fn a_failed_record_does_not_stop_the_others() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let memory = TestMemory::new(BackendMode::FailEntry(1));
    let backend: Arc<dyn MemorySystem> = Arc::<TestMemory>::clone(&memory);
    let mut coordinator =
        SessionCoordinator::builder(config(1), store.clone(), ScriptedProvider::new(&["answer"]))
            .with_memory(backend, None)
            .create_session()
            .await
            .unwrap();
    let mut events = coordinator.subscribe_events();
    coordinator.run_turn("prompt").await.unwrap();

    wait_until("the delivery of the second record", || {
        store.load_pending_retention(SESSION).unwrap().len() == 1
    })
    .await;
    assert_eq!(memory.stored_entry_ids(), [2]);
    let pending = store.load_pending_retention(SESSION).unwrap();
    assert_eq!(pending[0].exchange_entry_id, 1);
    let mut reported = false;
    while let Ok(event) = events.try_recv() {
        if let EngineEvent::Warning { code, message } = event {
            reported |= code == "RETENTION_DELIVERY_FAILED" && message.contains("backend offline");
        }
    }
    assert!(reported, "the failure must be visible");

    *memory.mode.lock().unwrap() = BackendMode::Store;
    coordinator.drain_pending_retention().await.unwrap();
    assert_eq!(
        store.load_pending_retention(SESSION).unwrap(),
        [] as [RetentionRecord; 0]
    );
    assert_eq!(memory.stored_entry_ids(), [2, 1]);
}

/// Deleting the project memory in a running session removes it from the backend, the outbox and the
/// next request, and the session goes on. Without a session the library function does the same.
#[tokio::test]
async fn deleting_memory_reaches_the_backend_the_outbox_and_the_next_request() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let memory = Arc::new(LocalMemorySystem::open_in_memory().unwrap());
    memory
        .add_note(&project(), "rule", "Deploy on Fridays")
        .unwrap();
    let provider = ScriptedProvider::new(&["first", "second"]);
    let model: Arc<dyn Provider> = Arc::<ScriptedProvider>::clone(&provider);
    let mut coordinator = SessionCoordinator::builder(config(1), store.clone(), model)
        .with_local_memory(Arc::clone(&memory))
        .create_session()
        .await
        .unwrap();
    coordinator.run_turn("one").await.unwrap();
    coordinator.drain_pending_retention().await.unwrap();
    assert_eq!(provider.last_plan().rendered_contributions.len(), 1);
    assert_eq!(memory.retained_records(SESSION).unwrap().len(), 2);

    let erased = coordinator.erase_memory_scope(&project()).await.unwrap();
    assert_eq!(erased.len(), 1);
    assert_eq!(
        memory.list_notes(&project()).unwrap(),
        [] as [oms_memory_local::MemoryNote; 0]
    );
    assert_eq!(
        memory.retained_records(SESSION).unwrap(),
        [] as [RetentionRecord; 0]
    );
    assert_eq!(
        store.load_all_retention(SESSION).unwrap(),
        [] as [RetentionRecord; 0]
    );

    coordinator.run_turn("two").await.unwrap();
    assert_eq!(
        provider.last_plan().rendered_contributions,
        [] as [oms_contracts::InjectionReceipt; 0]
    );
    coordinator.drain_pending_retention().await.unwrap();
    assert_eq!(memory.retained_records(SESSION).unwrap().len(), 2);
    drop(coordinator);

    let backend: Arc<dyn MemorySystem> = Arc::<LocalMemorySystem>::clone(&memory);
    let erasure = erase_memory_scope(&store, &[backend], &project())
        .await
        .unwrap();
    assert_eq!(erasure.removed_outbox_records, 2);
    assert_eq!(
        memory.retained_records(SESSION).unwrap(),
        [] as [RetentionRecord; 0]
    );
    let transcript = store.load_transcript(SESSION, BRANCH).await.unwrap();
    assert_eq!(transcript.len(), 4, "the conversation itself stays");
}

async fn session_with_three_long_turns(
    store: &SqliteSessionStore,
    provider: &Arc<ScriptedProvider>,
) -> SessionCoordinator {
    let model: Arc<dyn Provider> = Arc::<ScriptedProvider>::clone(provider);
    let mut coordinator = SessionCoordinator::builder(config(1), store.clone(), model)
        .create_session()
        .await
        .unwrap();
    for number in 1..=3 {
        let prompt = format!("prompt {number} {}", "x".repeat(300));
        coordinator.run_turn(&prompt).await.unwrap();
    }
    coordinator
}

fn long_answers() -> [String; 3] {
    ["alpha ", "beta1 ", "gamma "].map(|word| word.repeat(120))
}

/// A resumed session continues with the compacted history, not with the full one.
#[tokio::test]
async fn a_compaction_epoch_survives_a_resume() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let answers = long_answers();
    let provider = ScriptedProvider::new(&answers.each_ref().map(String::as_str));
    let mut coordinator = session_with_three_long_turns(&store, &provider).await;
    let result = coordinator.compact_session(350).await.unwrap();
    assert!(result.messages_after < result.messages_before);
    let projection = coordinator.active_compacted_transcript().unwrap().to_vec();
    drop(coordinator);

    let stored = store.load_transcript(SESSION, BRANCH).await.unwrap();
    assert_eq!(stored.len(), 7);
    assert!(message_text(&stored[6]).starts_with("[compaction epoch] entries 1..=6"));

    let provider = ScriptedProvider::new(&["after the resume"]);
    let model: Arc<dyn Provider> = Arc::<ScriptedProvider>::clone(&provider);
    let (mut coordinator, _) = SessionCoordinator::builder(config(2), store.clone(), model)
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(
        coordinator.active_compacted_transcript(),
        Some(projection.as_slice())
    );
    coordinator.run_turn("next").await.unwrap();
    assert_eq!(
        provider.last_plan().messages.len(),
        projection.len() + 1,
        "the request has the projection and the new prompt"
    );
}

/// What the provider protects is in the compacted history word for word, and its exchange groups
/// are kept or dropped as a whole.
#[tokio::test]
async fn a_compaction_respects_the_constraints_of_the_provider() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let answers = long_answers();
    let provider = ScriptedProvider::new(&answers.each_ref().map(String::as_str));
    let mut coordinator = session_with_three_long_turns(&store, &provider).await;
    let span = |start_entry, end_entry| SpanRange {
        start_entry,
        end_entry,
    };
    provider.set_constraints(Some(ProjectionConstraints {
        protected_spans: vec![span(2, 2)],
        atomic_exchange_groups: vec![vec![3, 4]],
        permitted_rewrite_regions: vec![span(1, 1), span(3, 6)],
        ..ProjectionConstraints::default()
    }));

    coordinator.compact_session(700).await.unwrap();
    let projection = coordinator.active_compacted_transcript().unwrap();
    assert!(projection.contains(&coordinator.transcript()[1]));
    let has_entry = |entry_id| projection.iter().any(|kept| kept.entry_id == entry_id);
    assert_eq!(has_entry(3), has_entry(4));
}

/// A provider that cannot state its constraints stops the compaction, and nothing is changed.
#[tokio::test]
async fn a_compaction_without_constraints_fails() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let answers = long_answers();
    let provider = ScriptedProvider::new(&answers.each_ref().map(String::as_str));
    let mut coordinator = session_with_three_long_turns(&store, &provider).await;
    provider.set_constraints(None);

    let error = coordinator
        .compact_session(350)
        .await
        .expect_err("the compaction must fail");
    assert!(error.to_string().contains("no constraints"), "{error}");
    assert!(coordinator.active_compacted_transcript().is_none());
    assert_eq!(
        store.load_transcript(SESSION, BRANCH).await.unwrap().len(),
        6
    );
}
