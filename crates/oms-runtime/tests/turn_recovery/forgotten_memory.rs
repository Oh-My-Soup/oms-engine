//! Memory that is deleted while an exchange is unfinished, and contributions that are sent again.

use std::time::Duration;

use oms_contracts::{InjectionReceipt, MiddlewareProposal, StorageFence};
use oms_memory_local::LocalMemorySystem;
use oms_runtime::{CrashFaultPoint, RuntimeError, UserMessageState, erase_memory_scope};
use oms_sdk::{Middleware, SessionStore};

use super::{
    Arc, AtomicUsize, BRANCH, BlobRef, BranchId, ContentDigest, ExecutionContextScope,
    InMemoryBlobLoader, MemorySystem, ModuleIdentity, Ordering, PromptContribution, PromptRegion,
    Reply, RetentionRecord, SESSION, SdkError, SessionCoordinator, SessionId, SqliteSessionStore,
    TestProvider, ToolInvocation, TrustClass, async_trait, engine, memory_with, text_turn,
    tool_outcomes, touch_tools, touch_turn,
};

fn session_scope() -> ExecutionContextScope {
    ExecutionContextScope::Session {
        session_id: SESSION,
        branch_id: BRANCH,
    }
}

#[tokio::test]
async fn a_session_resumes_after_its_memory_was_deleted_during_an_exchange() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    let (memory, loader) = memory_with(&[
        PromptRegion::SessionStartMemory,
        PromptRegion::TurnLocalRecall,
    ]);
    let crashed_provider = TestProvider::new(vec![Reply::Turn(touch_turn(&["call_a"]))]);
    let mut crashed = engine(&store, &crashed_provider)
        .with_tools(touch_tools(&executions))
        .with_memory(memory, Some(loader))
        .with_crash_hook(CrashFaultPoint::AfterProviderResponseBeforeAdoption)
        .create_session()
        .await
        .unwrap();
    crashed.run_turn("one").await.unwrap_err();
    drop(crashed);

    let erasure = erase_memory_scope(&store, &[], &session_scope())
        .await
        .unwrap();
    assert_eq!(erasure.erased_receipts.len(), 2);

    let provider = TestProvider::new(vec![Reply::Turn(text_turn("done"))]);
    let (mut resumed, _) = engine(&store, &provider)
        .with_tools(touch_tools(&executions))
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(tool_outcomes(resumed.transcript()), ["never ran"]);
    resumed.run_turn("two").await.unwrap();
    assert_eq!(
        provider.plans()[0].rendered_contributions,
        [] as [InjectionReceipt; 0]
    );
}

/// The open session has something to reconcile, which must not make it catch up with the deletion.
#[tokio::test]
async fn an_open_session_stops_when_its_memory_is_deleted() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    let provider = TestProvider::new(vec![
        Reply::Turn(touch_turn(&["call_a"])),
        Reply::Turn(text_turn("done")),
    ]);
    let mut session = engine(&store, &provider)
        .with_tools(touch_tools(&executions))
        .with_crash_hook(CrashFaultPoint::BeforeExchangeCommit)
        .create_session()
        .await
        .unwrap();
    session.run_turn("one").await.unwrap_err();
    session.set_crash_hook(None);
    erase_memory_scope(&store, &[], &session_scope())
        .await
        .unwrap();

    let error = session.run_turn("two").await.unwrap_err();
    assert!(matches!(error, RuntimeError::StaleEpoch(_)), "{error:?}");
    assert_eq!(
        session.last_user_message_state(),
        UserMessageState::NotCommitted
    );
    assert_eq!(provider.plans().len(), 1);
    drop(session);

    let (mut resumed, _) = engine(&store, &provider)
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(resumed.run_turn("two").await.unwrap().final_text, "done");
}

/// The journaled response can quote the deleted memory.
#[tokio::test]
async fn a_response_from_before_a_deletion_does_not_become_memory() {
    for response in [text_turn("quotes the memory"), touch_turn(&["call_a"])] {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let executions = Arc::new(AtomicUsize::new(0));
        let memory = Arc::new(LocalMemorySystem::open_in_memory().unwrap());
        let provider = TestProvider::new(vec![Reply::Turn(response)]);
        let mut crashed = engine(&store, &provider)
            .with_tools(touch_tools(&executions))
            .with_local_memory(Arc::clone(&memory))
            .with_crash_hook(CrashFaultPoint::AfterProviderResponseBeforeAdoption)
            .create_session()
            .await
            .unwrap();
        crashed.run_turn("one").await.unwrap_err();
        drop(crashed);

        // The backend compares milliseconds.
        tokio::time::sleep(Duration::from_millis(5)).await;
        let backend: Arc<dyn MemorySystem> = Arc::<LocalMemorySystem>::clone(&memory);
        erase_memory_scope(&store, &[backend], &session_scope())
            .await
            .unwrap();

        let (resumed, _) = engine(&store, &provider)
            .with_local_memory(Arc::clone(&memory))
            .recover_session(true)
            .await
            .unwrap();
        assert!(resumed.transcript().len() > 1);
        resumed.drain_pending_retention().await.unwrap();
        assert_eq!(
            memory.retained_records(SESSION).unwrap(),
            [] as [RetentionRecord; 0]
        );
        // The refused records are not offered to the backend again.
        assert_eq!(
            store.load_all_retention(SESSION).unwrap(),
            [] as [RetentionRecord; 0]
        );
    }
}

#[tokio::test]
async fn a_crash_before_the_dispatch_does_not_block_the_next_prompt() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (memory, loader) = memory_with(&[PromptRegion::SessionStartMemory]);
    let provider = TestProvider::new(vec![
        Reply::Error {
            acknowledged: false,
            error: SdkError::Internal("connection reset".to_owned()),
        },
        Reply::Turn(text_turn("done")),
    ]);
    let mut session = engine(&store, &provider)
        .with_memory(memory, Some(loader))
        .create_session()
        .await
        .unwrap();
    session.run_turn("one").await.unwrap_err();

    // The process ends after the note was frozen again, and before its request was journaled.
    provider.withholds_constraints.store(true, Ordering::SeqCst);
    tokio::select! {
        ended = session.run_turn("two") => panic!("unexpected end {ended:?}"),
        () = provider.hanging.notified() => {}
    }
    drop(session);
    provider
        .withholds_constraints
        .store(false, Ordering::SeqCst);

    let (mut resumed, _) = engine(&store, &provider)
        .recover_session(true)
        .await
        .unwrap();
    assert_eq!(resumed.run_turn("three").await.unwrap().final_text, "done");
    assert_eq!(provider.plans()[1].rendered_contributions.len(), 1);
}

/// Adds the same instructions to every run.
struct RulesMiddleware {
    identity: ModuleIdentity,
    content_ref: BlobRef,
}

#[async_trait]
impl Middleware for RulesMiddleware {
    fn middleware_id(&self) -> &'static str {
        "rules"
    }

    async fn before_tool_authorize(
        &self,
        _invocation: &ToolInvocation,
    ) -> Result<MiddlewareProposal, SdkError> {
        Ok(MiddlewareProposal::AllowUnchanged)
    }

    async fn contribute_prompt(
        &self,
        _session_id: SessionId,
        _branch_id: BranchId,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<PromptContribution>, SdkError> {
        Ok(vec![PromptContribution {
            module_identity: self.identity.clone(),
            contribution_id: "rules".to_owned(),
            placement: PromptRegion::SessionStartMemory,
            trust_class: TrustClass::TrustedStatic,
            priority: 1,
            scope: scope.clone(),
            content_ref: self.content_ref.clone(),
            estimated_cost: 1,
            provenance: "test".to_owned(),
        }])
    }
}

/// Resume the session with the rules, run one turn, and return the ID of the only contribution
/// in its request. Its text must be there.
async fn rules_receipt_of_next_turn(
    store: &SqliteSessionStore,
    is_new: bool,
) -> (SessionCoordinator, String) {
    let text = "answer in English";
    let digest = ContentDigest::sha256_of(text.as_bytes());
    let content_ref = BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).unwrap();
    let mut loader = InMemoryBlobLoader::new();
    loader.insert(content_ref.clone(), text.as_bytes().to_vec());
    let (memory, _) = memory_with(&[]);
    let rules = RulesMiddleware {
        identity: memory.identity.clone(),
        content_ref,
    };

    let provider = TestProvider::new(vec![Reply::Turn(text_turn("done"))]);
    let builder = engine(store, &provider)
        .with_memory(memory, Some(Arc::new(loader)))
        .with_middleware(Arc::new(rules));
    let mut session = if is_new {
        builder.create_session().await.unwrap()
    } else {
        builder.recover_session(true).await.unwrap().0
    };
    session.run_turn("next").await.unwrap();

    let contributions = &provider.plans()[0].rendered_contributions;
    assert_eq!(contributions.len(), 1);
    let injection_id = contributions[0].injection_id.clone();
    let rendered = store.load_receipt_content(&injection_id, SESSION).unwrap();
    assert!(String::from_utf8(rendered).unwrap().contains(text));
    (session, injection_id)
}

#[tokio::test]
async fn instructions_of_middleware_reach_the_model_after_a_deletion() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (session, first) = rules_receipt_of_next_turn(&store, true).await;
    drop(session);

    // Instructions are not memory.
    let erasure = erase_memory_scope(&store, &[], &session_scope())
        .await
        .unwrap();
    assert_eq!(erasure.erased_receipts, [] as [String; 0]);
    let (session, second) = rules_receipt_of_next_turn(&store, false).await;
    assert_eq!(second, first);

    // Older versions erased them too. A receipt without its text is replaced.
    let fence = StorageFence {
        session_id: SESSION,
        branch_id: BRANCH,
        writer_id: session.engine_id(),
        expected_rev: session.observed_rev(),
        expected_lease_epoch: session.writer_lease_epoch(),
    };
    store.erase_receipt_content(&fence, &first).unwrap();
    drop(session);
    let (_, third) = rules_receipt_of_next_turn(&store, false).await;
    assert_ne!(third, first);
    assert!(store.load_header(SESSION).await.unwrap().is_some());
}
