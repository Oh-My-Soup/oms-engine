//! Provider requests: admission, errors, contributions, continuations and replay payloads.

use oms_contracts::{
    CapabilitySpec, ConnectionEpoch, Continuation, DeliveryState, EffectLifecycleState,
    JournalEntry, MessageRole, NetworkProtocol, ProviderAccountAffinity, RedirectPolicy,
    ReplayAttachment, ReplayCompatibilityKey, ReplayMode,
};
use oms_kernel::{AuthorityLayers, CapabilitySet};
use oms_provider_support::{ReplayPayloadStore, load_verified_payload, store_verified_payload};
use oms_runtime::{
    CrashFaultPoint, RuntimeError, SqliteReplayPayloadStore, UserMessageState,
    unbounded_authority_layers,
};
use oms_sdk::{CancelSignal, SessionStore};
use oms_security_runtime::{ProtectedSecret, StreamingLiteralRedactor};

use super::{
    ACKNOWLEDGED_AT, Arc, AtomicUsize, BRANCH, ContentBlock, ContentDigest, ModuleId, Ordering,
    PromptRegion, ProviderTurnResult, Reply, SESSION, SdkError, SqliteSessionStore, TestProvider,
    Version, engine, memory_with, text_turn, tool_outcomes, touch_tools, touch_turn,
};

fn error(acknowledged: bool) -> Reply {
    Reply::Error {
        acknowledged,
        error: SdkError::Internal("connection reset".to_owned()),
    }
}

/// A run that failed after a tool result is over. The next request starts with a new prompt, so the
/// steps of that run may be dropped.
#[tokio::test]
async fn a_run_that_ended_after_a_tool_result_can_be_compacted() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut replies: Vec<Reply> = (0..8)
        .map(|step| {
            let mut turn = touch_turn(&[format!("call_{step}").as_str()]);
            turn.assistant_content.insert(
                0,
                ContentBlock::Reasoning {
                    text: "a long thought ".repeat(80),
                    signature: Some(format!("signature {step}")),
                },
            );
            Reply::Turn(turn)
        })
        .collect();
    replies.push(error(true));
    replies.push(Reply::Turn(text_turn("done")));
    let provider = TestProvider::new(replies);
    let mut session = engine(&store, &provider)
        .with_tools(touch_tools(&Arc::new(AtomicUsize::new(0))))
        .create_session()
        .await
        .unwrap();
    session.run_turn("one").await.unwrap_err();
    assert_eq!(session.transcript().last().unwrap().role, MessageRole::Tool);

    let result = session.compact_session(1_000).await.unwrap();
    assert!(result.messages_after < result.messages_before);
    assert_eq!(session.run_turn("two").await.unwrap().final_text, "done");
}

fn continued(turn: ProviderTurnResult) -> ProviderTurnResult {
    ProviderTurnResult {
        continuation: Some(Continuation {
            connection_epoch: ConnectionEpoch::initial(),
            remote_conversation_id: None,
            previous_response_id: Some("resp_1".to_owned()),
            acknowledged_input: vec![1],
            projection_digest: ContentDigest::sha256_of(b"projection"),
            delivered_injection_ids: None,
            expires_at_unix_ms: None,
        }),
        ..turn
    }
}

async fn journal_of_kind(store: &SqliteSessionStore, kind: &str) -> Vec<JournalEntry> {
    let mut journal = store.load_journal(SESSION).await.unwrap();
    journal.retain(|entry| entry.payload_json["kind"] == kind);
    journal
}

#[tokio::test]
async fn a_provider_error_clears_the_continuation() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = TestProvider::new(vec![
        Reply::Turn(continued(text_turn("one"))),
        error(false),
        Reply::Turn(text_turn("three")),
    ]);
    let mut session = engine(&store, &provider).create_session().await.unwrap();
    session.run_turn("one").await.unwrap();
    assert!(store.load_continuation(SESSION).unwrap().is_some());

    session.run_turn("two").await.unwrap_err();
    assert_eq!(session.continuation(), None);
    assert_eq!(store.load_continuation(SESSION).unwrap(), None);

    session.run_turn("three").await.unwrap();
    let plans = provider.plans();
    assert!(plans[1].continuation.is_some());
    assert_eq!(plans[2].continuation, None);
}

#[tokio::test]
async fn a_failed_request_is_never_taken_for_one_that_was_not_sent() {
    for (acknowledged, delivery) in [
        (false, DeliveryState::DeliveryUnknown),
        (true, DeliveryState::Acknowledged),
    ] {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let (memory, loader) = memory_with(&[PromptRegion::SessionStartMemory]);
        // The HTTP broker also reports this after it has followed a redirect.
        let denied = Reply::Error {
            acknowledged,
            error: SdkError::CapabilityDenied("redirect to another origin".to_owned()),
        };
        let provider = TestProvider::new(vec![denied, Reply::Turn(text_turn("done"))]);
        let mut session = engine(&store, &provider)
            .with_memory(memory.clone(), Some(loader))
            .create_session()
            .await
            .unwrap();
        session.run_turn("one").await.unwrap_err();

        let failed = journal_of_kind(&store, "provider_turn_error").await;
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].state, EffectLifecycleState::OutcomeUnknown);
        let first = &provider.plans()[0].rendered_contributions[0];
        let stored = store
            .load_injection_receipt(&first.injection_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.delivery_state, delivery);

        // The next run sends the same text under a new ID, and only that one is adopted.
        session.run_turn("two").await.unwrap();
        let plans = provider.plans();
        let resent = &plans[1].rendered_contributions;
        assert_eq!(resent.len(), 1);
        assert_ne!(resent[0].injection_id, first.injection_id);
        assert_eq!(
            resent[0].rendered_content_digest,
            first.rendered_content_digest
        );
        let adopted = store.load_adopted_receipts(SESSION, BRANCH).unwrap();
        assert_eq!(adopted.len(), 1);
        assert_eq!(adopted[0].injection_id, resent[0].injection_id);
        assert_eq!(adopted[0].delivered_at_unix_ms, Some(ACKNOWLEDGED_AT));
    }
}

#[tokio::test]
async fn recall_for_one_turn_is_not_sent_in_later_turns() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (memory, loader) = memory_with(&[
        PromptRegion::SessionStartMemory,
        PromptRegion::TurnLocalRecall,
    ]);
    let executions = Arc::new(AtomicUsize::new(0));
    let provider = TestProvider::new(vec![
        Reply::Turn(touch_turn(&["call_a"])),
        Reply::Turn(text_turn("one")),
        Reply::Turn(text_turn("two")),
        Reply::Turn(text_turn("three")),
    ]);
    let mut session = engine(&store, &provider)
        .with_tools(touch_tools(&executions))
        .with_memory(memory, Some(loader))
        .create_session()
        .await
        .unwrap();
    session.run_turn("one").await.unwrap();
    session.run_turn("two").await.unwrap();
    drop(session);
    let (mut resumed, _) = engine(&store, &provider)
        .recover_session(true)
        .await
        .unwrap();
    resumed.run_turn("three").await.unwrap();

    let recalls: Vec<(usize, usize)> = provider
        .plans()
        .iter()
        .map(|plan| {
            let count = |region: PromptRegion| {
                plan.rendered_contributions
                    .iter()
                    .filter(|receipt| receipt.placement == region)
                    .count()
            };
            (
                count(PromptRegion::SessionStartMemory),
                count(PromptRegion::TurnLocalRecall),
            )
        })
        .collect();
    assert_eq!(recalls, [(1, 1), (1, 1), (1, 0), (1, 0)]);
}

fn provider_needs() -> Vec<CapabilitySpec> {
    vec![CapabilitySpec::NetworkConnect {
        origin: "https://api.example.com".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::DenyAll,
    }]
}

#[tokio::test]
async fn the_admin_policy_applies_to_provider_requests() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = TestProvider::new(vec![Reply::Turn(text_turn("done"))]);
    let mut session = engine(&store, &provider)
        .with_provider_capabilities(provider_needs())
        .with_authority_layers(AuthorityLayers {
            admin: CapabilitySet::empty(),
            ..unbounded_authority_layers()
        })
        .create_session()
        .await
        .unwrap();
    let denied = session.run_turn("one").await.unwrap_err();
    assert!(
        matches!(&denied, RuntimeError::CapabilityDenied(reason) if reason.contains("https://api.example.com")),
        "{denied:?}"
    );
    assert_eq!(
        provider.plans(),
        [] as [oms_contracts::ProviderRequestPlan; 0]
    );
    assert_eq!(
        journal_of_kind(&store, "provider_turn").await,
        [] as [JournalEntry; 0]
    );

    // The tool policy of a session does not limit its provider.
    session.set_authority_layers(AuthorityLayers {
        session: CapabilitySet::empty(),
        ..unbounded_authority_layers()
    });
    session.run_turn("two").await.unwrap();
    assert_eq!(provider.plans().len(), 1);
}

#[tokio::test]
async fn a_frontend_can_tell_whether_the_prompt_was_stored() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = TestProvider::new(vec![error(false)]);
    let mut session = engine(&store, &provider).create_session().await.unwrap();

    let (cancel_tx, cancelled) = CancelSignal::channel();
    cancel_tx.send(true).unwrap();
    session
        .run_turn_cancellable("never stored", cancelled)
        .await
        .unwrap_err();
    assert_eq!(
        session.last_user_message_state(),
        UserMessageState::NotCommitted
    );

    session.run_turn("stored").await.unwrap_err();
    assert_eq!(
        session.last_user_message_state(),
        UserMessageState::Committed
    );
    assert_eq!(session.transcript().len(), 1);
}

#[tokio::test]
async fn a_response_that_cannot_be_correlated_does_not_block_the_session() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    let provider = TestProvider::new(vec![
        Reply::Turn(touch_turn(&["same", "same"])),
        Reply::Turn(text_turn("done")),
    ]);
    let mut session = engine(&store, &provider)
        .with_tools(touch_tools(&executions))
        .create_session()
        .await
        .unwrap();
    let error = session.run_turn("one").await.unwrap_err();
    assert!(matches!(error, RuntimeError::MalformedNativeCorrelation(_)));

    assert_eq!(session.run_turn("two").await.unwrap().final_text, "done");
    assert_eq!(executions.load(Ordering::SeqCst), 0);
    assert_eq!(
        store.load_pending_provider_outcomes(SESSION).unwrap(),
        [] as [JournalEntry; 0]
    );
    let roles: Vec<MessageRole> = session
        .transcript()
        .iter()
        .map(|message| message.role)
        .collect();
    assert_eq!(
        roles,
        [
            MessageRole::User,
            MessageRole::Developer,
            MessageRole::User,
            MessageRole::Assistant
        ]
    );
}

/// The same coordinator goes on after a storage step failed in the middle of a tool batch.
#[tokio::test]
async fn the_next_run_finishes_an_interrupted_batch() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    let provider = TestProvider::new(vec![
        Reply::Turn(touch_turn(&["call_a", "call_b"])),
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
    session.run_turn("two").await.unwrap();

    assert_eq!(executions.load(Ordering::SeqCst), 2);
    let sent = &provider.plans()[1].messages;
    assert_eq!(tool_outcomes(sent), ["completed", "completed"]);
    assert_eq!(sent.last().unwrap().role, MessageRole::User);
    assert_eq!(
        store.load_transcript(SESSION, BRANCH).await.unwrap(),
        session.transcript()
    );
}

#[tokio::test]
async fn a_side_question_is_a_journaled_effect_with_its_own_ids() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = TestProvider::new(vec![
        Reply::Turn(continued(text_turn("one"))),
        Reply::Turn(text_turn("aside")),
        error(false),
        Reply::Turn(text_turn("two")),
    ]);
    let mut session = engine(&store, &provider).create_session().await.unwrap();
    session.run_turn("one").await.unwrap();
    let transcript = session.transcript().to_vec();

    assert_eq!(session.run_side_question("why?").await.unwrap(), "aside");
    session.run_side_question("and?").await.unwrap_err();
    assert_eq!(session.transcript(), transcript);
    assert!(store.load_continuation(SESSION).unwrap().is_some());
    assert_eq!(
        store.load_pending_dispatches(SESSION).unwrap(),
        [] as [JournalEntry; 0]
    );

    let asked = journal_of_kind(&store, "side_question").await;
    assert_eq!(asked.len(), 2);
    let plan = session
        .load_submitted_plan(asked[0].effect_id.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plan, provider.plans()[1]);

    session.run_turn("two").await.unwrap();
    let plans = provider.plans();
    for pair in plans.windows(2) {
        assert!(pair[0].run_id < pair[1].run_id);
        assert!(pair[0].turn_id < pair[1].turn_id);
        assert!(pair[0].attempt_id < pair[1].attempt_id);
    }
    assert!(plans[3].continuation.is_some());
}

/// The TUI drops the future of a side question when the user presses Escape.
#[tokio::test]
async fn a_dropped_side_question_does_not_disturb_the_session() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = TestProvider::new(vec![Reply::Hang, Reply::Turn(text_turn("done"))]);
    let mut session = engine(&store, &provider).create_session().await.unwrap();
    tokio::select! {
        answer = session.run_side_question("why?") => panic!("unexpected answer {answer:?}"),
        () = provider.hanging.notified() => {}
    }

    session.run_turn("one").await.unwrap();
    assert_eq!(
        store.load_pending_dispatches(SESSION).unwrap(),
        [] as [JournalEntry; 0]
    );
    let roles: Vec<MessageRole> = session
        .transcript()
        .iter()
        .map(|message| message.role)
        .collect();
    assert_eq!(roles, [MessageRole::User, MessageRole::Assistant]);
}

pub(super) fn attachment(payloads: &dyn ReplayPayloadStore, payload: &[u8]) -> ReplayAttachment {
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
            model_compat_class: "test-model".to_owned(),
            encoding_rev: "1".to_owned(),
        },
        payload_ref: store_verified_payload(Some(payloads), payload.to_vec()).unwrap(),
        replay_mode: ReplayMode::SignedBlock,
    }
}

#[tokio::test]
async fn replay_payloads_survive_a_resume_unless_they_hold_a_secret() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "key",
        b"sk-replay-secret".to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();
    let provider = TestProvider::new(Vec::new());
    let mut session = engine(&store, &provider).create_session().await.unwrap();

    let payloads = SqliteReplayPayloadStore::new(store.clone(), SESSION).with_redactor(redactor);
    let kept = attachment(&payloads, b"signed thinking");
    let secret = attachment(&payloads, b"echo of sk-replay-secret");
    let answer = ProviderTurnResult {
        replay_attachments: vec![kept.clone(), secret.clone()],
        ..text_turn("one")
    };
    provider.replies.lock().unwrap().extend([
        Reply::Turn(answer),
        Reply::Turn(text_turn("two")),
        Reply::Turn(text_turn("three")),
    ]);
    session.run_turn("one").await.unwrap();
    session.run_turn("two").await.unwrap();
    assert_eq!(
        load_verified_payload(&payloads, &secret.payload_ref)
            .unwrap()
            .as_deref(),
        Some(b"echo of sk-replay-secret".as_slice())
    );
    drop(session);

    let (mut resumed, _) = engine(&store, &provider)
        .recover_session(true)
        .await
        .unwrap();
    resumed.run_turn("three").await.unwrap();
    let plans = provider.plans();
    assert_eq!(
        plans[1].replay_attachments,
        [kept.clone(), secret.clone()],
        "a live session replays both"
    );
    assert_eq!(plans[2].replay_attachments, std::slice::from_ref(&kept));

    let reopened = SqliteReplayPayloadStore::new(store, SESSION);
    assert_eq!(
        load_verified_payload(&reopened, &kept.payload_ref)
            .unwrap()
            .as_deref(),
        Some(b"signed thinking".as_slice())
    );
    assert_eq!(
        load_verified_payload(&reopened, &secret.payload_ref).unwrap(),
        None
    );
}
