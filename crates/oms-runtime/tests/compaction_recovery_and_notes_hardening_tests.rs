//! Regression tests for compaction epoch recovery redaction, session note scrubbing edge cases,
//! interrupted clear/rewind reconciliation, and overflow compaction retry/cancellation safety.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Waker},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CanonicalMessage, CompactionMode, ContentBlock, EngineId, ProjectionConstraints,
    ProviderEvent, ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult, SessionId,
    SessionNote, SessionNoteId, StorageFence, TokenUsage,
};
use oms_runtime::{
    CompactionPolicyConfig, CompactionRequest, CompactionSummarizer, CompactionSummaryOutput,
    CompactionSummaryRequest, HandoffCompactionContext, HandoffCompactionDecision,
    HandoffCompactionHook, RuntimeError, SessionCoordinator, SessionCoordinatorConfig,
};
use oms_sdk::{Provider, SdkError, SessionStore};
use oms_security_runtime::{LiveEpochFence, ProtectedSecret, StreamingLiteralRedactor};
use oms_storage_sqlite::SqliteSessionStore;
use tokio::sync::mpsc;

struct ScriptedProvider {
    replies: Mutex<VecDeque<String>>,
    plans: Mutex<Vec<ProviderRequestPlan>>,
}

impl ScriptedProvider {
    fn new(replies: Vec<&str>) -> Arc<Self> {
        Arc::new(Self {
            replies: Mutex::new(replies.into_iter().map(str::to_owned).collect()),
            plans: Mutex::new(Vec::new()),
        })
    }

    fn plans(&self) -> Vec<ProviderRequestPlan> {
        self.plans.lock().unwrap().clone()
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn provider_id(&self) -> &'static str {
        "scripted-test"
    }

    async fn projection_constraints(
        &self,
        _plan: &ProviderRequestPlan,
    ) -> Result<ProjectionConstraints, SdkError> {
        Ok(ProjectionConstraints::default())
    }

    async fn stream_turn(
        &self,
        plan: ProviderRequestPlan,
        event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError> {
        self.plans.lock().unwrap().push(plan);
        let text = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| "ok".to_owned());
        let _ = event_tx
            .send(ProviderEvent::TextDelta {
                delta: text.clone(),
            })
            .await;
        Ok(ProviderTurnResult {
            response_id: Some("resp-ok".to_owned()),
            assistant_content: vec![ContentBlock::Text { text }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage {
                input_tokens: 20,
                output_tokens: 10,
                cached_input_tokens: 0,
                reasoning_tokens: 0,
            },
            replay_attachments: Vec::new(),
            continuation: None,
        })
    }
}

fn base_config(session_id: SessionId) -> SessionCoordinatorConfig {
    SessionCoordinatorConfig::new(
        EngineId::new(1),
        session_id,
        BranchId::initial(),
        "gpt-test",
    )
}

fn all_plan_text(plan: &ProviderRequestPlan) -> String {
    let mut combined = String::new();
    for message in &plan.messages {
        for block in &message.content {
            match block {
                ContentBlock::Text { text } | ContentBlock::Reasoning { text, .. } => {
                    combined.push_str(text);
                    combined.push('\n');
                }
                _ => {}
            }
        }
    }
    combined
}

#[tokio::test]
async fn recovered_compaction_epoch_redacts_inline_summary_secrets_before_provider_projection() {
    struct SecretEmbeddingSummarizer {
        secret: String,
    }

    #[async_trait]
    impl CompactionSummarizer for SecretEmbeddingSummarizer {
        async fn summarize(
            &self,
            req: CompactionSummaryRequest,
            _cancel: oms_sdk::CancelSignal,
        ) -> Result<CompactionSummaryOutput, RuntimeError> {
            Ok(CompactionSummaryOutput {
                summary_text: format!("Compacted context containing {}", self.secret),
                mode: req.mode,
                structured_artifact: None,
                usage: Some(TokenUsage::default()),
            })
        }
    }

    let secret = "pre-rotation-compaction-secret-998877";
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = SessionId::new(41);

    // Phase 1: run turns and compact BEFORE `secret` is registered in `StreamingLiteralRedactor`.
    let initial_provider = ScriptedProvider::new(vec!["reply-1", "reply-2", "reply-3"]);
    let mut coord = SessionCoordinator::builder(
        base_config(session_id),
        store.clone(),
        initial_provider as Arc<dyn Provider>,
    )
    .with_compaction_policy(CompactionPolicyConfig {
        allow_manual_below_hysteresis: true,
        ..CompactionPolicyConfig::default()
    })
    .unwrap()
    .with_compaction_summarizer(Arc::new(SecretEmbeddingSummarizer {
        secret: secret.to_owned(),
    }))
    .create_session()
    .await
    .unwrap();
    coord.run_turn("first turn message").await.unwrap();
    coord.run_turn("second turn message").await.unwrap();
    coord.run_turn("third turn message").await.unwrap();

    let compaction = coord
        .compact_session_with_options(CompactionRequest::handoff(4_000))
        .await
        .unwrap();
    assert!(
        compaction
            .summary_text
            .as_deref()
            .is_some_and(|text| text.contains(secret)),
        "pre-rotation summary should have been stored before secret registration"
    );

    // Phase 2: recover session with `secret` now protected in `StreamingLiteralRedactor`.
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "rotated-secret",
        secret.as_bytes().to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();
    let resumed_provider = ScriptedProvider::new(vec!["resumed-reply"]);
    let (mut recovered, _report) = SessionCoordinator::builder(
        base_config(session_id),
        store,
        Arc::clone(&resumed_provider) as Arc<dyn Provider>,
    )
    .with_redactor(redactor)
    .recover_session(true)
    .await
    .unwrap();

    recovered.run_turn("after recovery").await.unwrap();

    let plans = resumed_provider.plans();
    assert_eq!(plans.len(), 1);
    let projected = all_plan_text(&plans[0]);
    assert!(
        !projected.contains(secret),
        "recovered inline compaction summary leaked secret into provider request plan: {projected}"
    );
    assert!(
        projected.contains("[REDACTED]"),
        "expected redacted marker in projected compaction summary: {projected}"
    );
}

#[tokio::test]
async fn session_notes_redacts_prefixed_literals_triple_quotes_escaped_quotes_and_yaml_blocks() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = SessionId::new(42);
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "org-prefix",
        b"org-prefix-1".to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();

    let provider = ScriptedProvider::new(vec!["ok"]);
    let mut coord = SessionCoordinator::builder(
        base_config(session_id),
        store,
        provider as Arc<dyn Provider>,
    )
    .with_redactor(redactor)
    .create_session()
    .await
    .unwrap();

    let payloads: &[(&str, &str, &[&str])] = &[
        (
            "prefix-assign-quoted",
            r#"api_key="org-prefix-1_REAL_SECRET_9999""#,
            &["org-prefix-1", "REAL_SECRET_9999"],
        ),
        (
            "prefix-assign-unquoted",
            "api_key=org-prefix-1_REAL_UNQUOTED_8888",
            &["org-prefix-1", "REAL_UNQUOTED_8888"],
        ),
        (
            "prefix-bearer-header",
            "Authorization: Bearer org-prefix-1_REAL_JWT_PAYLOAD",
            &["org-prefix-1", "REAL_JWT_PAYLOAD"],
        ),
        (
            "prefix-bearer-standalone",
            "Bearer org-prefix-1_REAL_JWT_PAYLOAD",
            &["org-prefix-1", "REAL_JWT_PAYLOAD"],
        ),
        (
            "triple-double-quoted",
            "api_key = \"\"\"super_secret_value_1234\"\"\"",
            &["super_secret_value_1234"],
        ),
        (
            "triple-single-quoted-multiline",
            "password = '''line1_secret_1234\nline2_secret_5678'''",
            &["line1_secret_1234", "line2_secret_5678"],
        ),
        (
            "single-quote-escaped-apostrophe",
            r"password='ab\'SUPERSECRET1234'",
            &["SUPERSECRET1234"],
        ),
        (
            "escaped-json-internal-quote",
            r#"{\"password\":\"ab\\\"SUPERSECRET1234\"}"#,
            &["SUPERSECRET1234"],
        ),
        (
            "double-backslash-json",
            r#"{\\"api_key\\":\\"super_secret_double_1234\\"}"#,
            &["super_secret_double_1234"],
        ),
        (
            "triple-backslash-json",
            r#"{\\\"api_key\\\":\\\"super_secret_triple_1234\\\"}"#,
            &["super_secret_triple_1234"],
        ),
        (
            "multiline-json",
            "\"api_key\":\n  \"multiline_json_secret_9999\"",
            &["multiline_json_secret_9999"],
        ),
        (
            "yaml-block-scalar",
            "password: |\n  super_secret_yaml_1234\n  second_secret_yaml_5678\nsafe_field: visible_ok",
            &["super_secret_yaml_1234", "second_secret_yaml_5678"],
        ),
        (
            "yaml-folded-block-scalar",
            "secret: >-\n  folded_secret_yaml_4321\nnext_key: visible_ok",
            &["folded_secret_yaml_4321"],
        ),
    ];

    for (note_id, body, forbidden_fragments) in payloads {
        let note = SessionNote::new(
            SessionNoteId::new(*note_id).unwrap(),
            (*body).to_owned(),
            1_000,
            false,
        )
        .unwrap();
        let stored = coord.add_session_note(note).await.unwrap();
        for fragment in *forbidden_fragments {
            assert!(
                !stored.body.contains(fragment),
                "note `{note_id}` leaked `{fragment}` in stored body: {}",
                stored.body
            );
        }
        assert!(
            stored.body.contains("[REDACTED]"),
            "note `{note_id}` should contain [REDACTED]: {}",
            stored.body
        );
    }

    // Confirm benign trailing fields in YAML block note survived untouched.
    let listed = coord.list_session_notes().unwrap();
    let yaml_note = listed
        .iter()
        .find(|note| note.id.as_str() == "yaml-block-scalar")
        .unwrap();
    assert!(
        yaml_note.body.contains("safe_field: visible_ok"),
        "non-secret sibling YAML key should be preserved: {}",
        yaml_note.body
    );

    // Already-redacted marker stays idempotent and benign text is untouched.
    let clean = coord
        .add_session_note(
            SessionNote::new(
                SessionNoteId::new("already-redacted").unwrap(),
                "api_key=\"[REDACTED]\" note=hello".to_owned(),
                1_001,
                false,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clean.body, "api_key=\"[REDACTED]\" note=hello");
}

#[tokio::test]
async fn interrupted_clear_context_and_rewind_reconcile_reset_boundary_and_active_branch() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = SessionId::new(43);
    let provider = ScriptedProvider::new(vec![
        "before-clear-1",
        "before-clear-2",
        "after-clear-reply",
        "after-rewind-reply",
    ]);
    let mut coord = SessionCoordinator::builder(
        base_config(session_id),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();
    coord.run_turn("PRE_CLEAR_HISTORY_ONE").await.unwrap();
    coord.run_turn("PRE_CLEAR_HISTORY_TWO").await.unwrap();

    // Poll `clear_context` once so `needs_reconciliation = true` and `spawn_blocking` starts,
    // then drop the future before it awaits the result.
    {
        let mut fut = Box::pin(coord.clear_context("dropped clear"));
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::as_mut(&mut fut).poll(&mut cx);
    }

    // Wait until the background `spawn_blocking(insert_reset_boundary)` commits in SQLite.
    let mut committed = false;
    for _ in 0..100 {
        if store
            .latest_reset_boundary(&session_id, &BranchId::initial())
            .unwrap()
            .is_some()
        {
            committed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        committed,
        "dropped clear_context task should have committed reset boundary"
    );

    // Next turn must reconcile the reset boundary and omit pre-clear history from provider plan.
    coord.run_turn("AFTER_CLEAR_PROMPT").await.unwrap();
    let plans = provider.plans();
    let post_clear_plan = plans.last().unwrap();
    let projected = all_plan_text(post_clear_plan);
    assert!(
        !projected.contains("PRE_CLEAR_HISTORY_ONE")
            && !projected.contains("PRE_CLEAR_HISTORY_TWO"),
        "post-clear turn must not project pre-clear history: {projected}"
    );
    assert!(projected.contains("AFTER_CLEAR_PROMPT"));

    // Now test interrupted `rewind_to_entry` when SQLite has already switched `active_branch_id`.
    let initial_branch = coord.branch_id();
    let first_entry_id = coord
        .transcript()
        .first()
        .map(|msg: &CanonicalMessage| msg.entry_id)
        .unwrap();
    {
        let mut fut = Box::pin(coord.rewind_to_entry(first_entry_id, Some("dropped rewind")));
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::as_mut(&mut fut).poll(&mut cx);
    }

    // Wait for `branch_from_entry` to finish, then activate the newly created branch if the
    // dropped future didn't reach `activate_branch`, simulating drop right after `activate_branch`.
    let mut new_branch = None;
    for _ in 0..100 {
        let branches = store.list_branches(session_id).unwrap();
        if let Some(found) = branches
            .into_iter()
            .find(|branch| branch.branch_id != initial_branch)
        {
            new_branch = Some(found.branch_id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let rewound_branch = new_branch.expect("dropped rewind should have created branch in SQLite");
    let header = store.load_header(session_id).await.unwrap().unwrap();
    if header.active_branch_id != rewound_branch {
        let fence = StorageFence {
            session_id,
            branch_id: rewound_branch,
            expected_rev: header.revision,
            writer_id: header.lease_holder,
            expected_lease_epoch: header.lease_epoch,
        };
        store.activate_branch(&fence).unwrap();
    }

    coord.run_turn("AFTER_REWIND_PROMPT").await.unwrap();
    assert_eq!(
        coord.branch_id(),
        rewound_branch,
        "reload_own_commits must sync coordinator.branch_id with header.active_branch_id"
    );
    let post_rewind_plan = provider.plans().last().unwrap().clone();
    let rewound_text = all_plan_text(&post_rewind_plan);
    assert!(rewound_text.contains("PRE_CLEAR_HISTORY_ONE"));
    assert!(
        !rewound_text.contains("PRE_CLEAR_HISTORY_TWO"),
        "rewound branch must exclude post-rewind-point messages: {rewound_text}"
    );
    assert!(rewound_text.contains("AFTER_REWIND_PROMPT"));
}

#[tokio::test]
async fn compact_on_overflow_does_not_retry_hook_veto_and_preserves_policy_on_cancellation() {
    struct CountingSummarizer {
        calls: Arc<AtomicUsize>,
        delay: Duration,
    }

    #[async_trait]
    impl CompactionSummarizer for CountingSummarizer {
        async fn summarize(
            &self,
            req: CompactionSummaryRequest,
            _cancel: oms_sdk::CancelSignal,
        ) -> Result<CompactionSummaryOutput, RuntimeError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            Ok(CompactionSummaryOutput {
                summary_text: "concise summary".to_owned(),
                mode: req.mode,
                structured_artifact: None,
                usage: Some(TokenUsage::default()),
            })
        }
    }

    struct AbortFirstHook {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl HandoffCompactionHook for AbortFirstHook {
        async fn before_commit_compaction(
            &self,
            _ctx: &HandoffCompactionContext,
        ) -> Result<HandoffCompactionDecision, RuntimeError> {
            let call_num = self.calls.fetch_add(1, Ordering::SeqCst);
            if call_num == 0 {
                Ok(HandoffCompactionDecision::Abort {
                    reason: "vetoed by policy hook".to_owned(),
                })
            } else {
                Ok(HandoffCompactionDecision::Accept)
            }
        }
    }

    // 1. Hook veto must NOT trigger a retry against full context_limit_tokens.
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let session_id = SessionId::new(44);
    let provider = ScriptedProvider::new(vec!["a1", "a2", "a3"]);
    let summary_calls = Arc::new(AtomicUsize::new(0));
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let policy = CompactionPolicyConfig {
        allow_manual_below_hysteresis: false,
        default_mode: CompactionMode::Handoff,
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        base_config(session_id),
        store,
        provider as Arc<dyn Provider>,
    )
    .with_compaction_policy(policy)
    .unwrap()
    .with_compaction_summarizer(Arc::new(CountingSummarizer {
        calls: Arc::clone(&summary_calls),
        delay: Duration::ZERO,
    }))
    .with_handoff_compaction_hook(Arc::new(AbortFirstHook {
        calls: Arc::clone(&hook_calls),
    }))
    .create_session()
    .await
    .unwrap();
    coord.run_turn("message one for overflow").await.unwrap();
    coord.run_turn("message two for overflow").await.unwrap();
    coord.run_turn("message three for overflow").await.unwrap();

    // `context_limit_tokens = 10_000` satisfies `fits_hysteresis_budget`, so `tightened_limit < 10_000`.
    let veto_res = coord.compact_on_overflow(10_000, None).await;
    assert!(
        matches!(veto_res, Err(RuntimeError::CapabilityDenied(_))),
        "expected hook veto CapabilityDenied, got {veto_res:?}"
    );
    assert_eq!(
        summary_calls.load(Ordering::SeqCst),
        1,
        "compact_on_overflow must not re-invoke summarizer after hook veto"
    );
    assert_eq!(
        hook_calls.load(Ordering::SeqCst),
        1,
        "compact_on_overflow must not re-invoke handoff hook after veto"
    );
    assert!(
        !coord.compaction_policy().allow_manual_below_hysteresis,
        "allow_manual_below_hysteresis must remain false after compact_on_overflow"
    );

    // 2. Dropping `compact_on_overflow` mid-await must never leak `allow_manual_below_hysteresis = true`.
    let store2 = SqliteSessionStore::open_in_memory().unwrap();
    let session_id2 = SessionId::new(45);
    let provider2 = ScriptedProvider::new(vec!["b1", "b2"]);
    let mut coord2 = SessionCoordinator::builder(
        base_config(session_id2),
        store2,
        provider2 as Arc<dyn Provider>,
    )
    .with_compaction_policy(CompactionPolicyConfig {
        allow_manual_below_hysteresis: false,
        default_mode: CompactionMode::Handoff,
        ..CompactionPolicyConfig::default()
    })
    .unwrap()
    .with_compaction_summarizer(Arc::new(CountingSummarizer {
        calls: Arc::new(AtomicUsize::new(0)),
        delay: Duration::from_secs(5),
    }))
    .with_epochs(LiveEpochFence::initial())
    .create_session()
    .await
    .unwrap();
    coord2.run_turn("cancel test one").await.unwrap();
    coord2.run_turn("cancel test two").await.unwrap();

    let timed_out = tokio::time::timeout(
        Duration::from_millis(25),
        coord2.compact_on_overflow(10_000, None),
    )
    .await;
    assert!(
        timed_out.is_err(),
        "expected compact_on_overflow future to be cancelled"
    );
    assert!(
        !coord2.compaction_policy().allow_manual_below_hysteresis,
        "cancelling compact_on_overflow must never leak allow_manual_below_hysteresis = true"
    );
}
