//! Runtime integration tests covering:
//! - Real LLM `ProviderCompactionSummarizer` (Soft & Handoff modes + focus + secret redaction)
//! - Deterministic offline `LocalHandoffSummarizer` JSON/Markdown continuation artifacts
//! - `HandoffCompactionHook` (`Accept`, `ReplaceSummary` with redaction, `Abort` veto)
//! - Manual compaction honoring `allow_manual_below_hysteresis`
//! - Automatic pre-turn, mid-turn tool-loop (exchange-atomic), and post-turn compaction
//! - Context-overflow recovery (`compact_on_overflow` + automatic pre-delta recovery)
//! - Verus-verified `RetryController` + `RetryFallbackChain` (pre-delta retry, ordered fallback,
//!   strict no-retry after delta emitted, structured `ProviderRejected` + `Retry-After`)
//! - Durable checkpoints, non-destructive `rewind_to_checkpoint` / `rewind_to_entry`, and `/clear`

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
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, AttemptId, BranchId, CompactionMode, ContentBlock, EffectId, EngineEvent,
    EngineId, ExecutionOwner, LogicalCallId, ModelRequestOptions, MountMode, ProjectionConstraints,
    ProviderCallId, ProviderEvent, ProviderFinishReason, ProviderRequestEnvelope,
    ProviderRequestPlan, ProviderTurnResult, RunId, SamplingParams, SchedulingClass, ServiceTier,
    SessionId, SpeculationClass, StorageFence, TokenUsage, ToolCallSpec, ToolDescriptor,
    ToolInvocation, ToolOutput, TurnId,
};
use oms_kernel::KernelError;
use oms_provider_support::RetryPolicy;
use oms_runtime::{
    AutoApproveTrustedChannel, CompactionPolicyConfig, CompactionRequest, CompactionSummarizer,
    CompactionSummaryOutput, CompactionSummaryRequest, FallbackTarget, HandoffCompactionContext,
    HandoffCompactionDecision, HandoffCompactionHook, LocalHandoffSummarizer,
    ProviderCompactionSummarizer, RetryFallbackChain, RuntimeError, SessionCoordinator,
    SessionCoordinatorConfig, SummaryTokenBudget, ToolRegistry, is_context_overflow_error,
    is_fallback_eligible_provider_error, is_retryable_provider_error, seal_envelope,
};
use oms_sdk::{CancelSignal, Provider, SdkError, SessionStore, Tool, ToolExecutionContext};
use oms_security_runtime::{ProtectedSecret, StreamingLiteralRedactor};
use oms_storage_sqlite::SqliteSessionStore;
use serde_json::json;
use tokio::sync::{broadcast, mpsc};

type StepAction = Box<
    dyn Fn(
            &ProviderRequestPlan,
            &mpsc::Sender<ProviderEvent>,
        ) -> Result<ProviderTurnResult, SdkError>
        + Send
        + Sync,
>;

struct ScriptedProvider {
    id: String,
    actions: Mutex<VecDeque<StepAction>>,
    seen_plans: Mutex<Vec<ProviderRequestPlan>>,
}

impl ScriptedProvider {
    fn new(id: &str) -> Arc<Self> {
        Arc::new(Self {
            id: id.to_owned(),
            actions: Mutex::new(VecDeque::new()),
            seen_plans: Mutex::new(Vec::new()),
        })
    }

    fn push_text(&self, text: &str) {
        let owned = text.to_owned();
        self.push_action(move |_plan, tx| {
            let _ = tx.try_send(ProviderEvent::TextDelta {
                delta: owned.clone(),
            });
            Ok(ProviderTurnResult {
                response_id: Some("resp-ok".to_owned()),
                assistant_content: vec![ContentBlock::Text {
                    text: owned.clone(),
                }],
                tool_calls: Vec::new(),
                finish_reason: ProviderFinishReason::Stop,
                usage: TokenUsage {
                    input_tokens: 120,
                    output_tokens: 40,
                    cached_input_tokens: 0,
                    reasoning_tokens: 0,
                },
                replay_attachments: Vec::new(),
                continuation: None,
            })
        });
    }

    fn push_error_pre_delta(&self, err: SdkError) {
        self.push_action(move |_plan, _tx| Err(err.clone()));
    }

    fn push_error_after_delta(&self, partial: &str, err: SdkError) {
        let partial_owned = partial.to_owned();
        self.push_action(move |_plan, tx| {
            let _ = tx.try_send(ProviderEvent::TextDelta {
                delta: partial_owned.clone(),
            });
            Err(err.clone())
        });
    }

    fn push_tool_call(&self, call_id: u64, tool_name: &str, args: serde_json::Value) {
        let name = tool_name.to_owned();
        self.push_action(move |_plan, _tx| {
            let spec = ToolCallSpec {
                logical_call_id: LogicalCallId::new(call_id),
                provider_call_id: Some(ProviderCallId::new(format!("call_{call_id}")).unwrap()),
                provider_item_id: None,
                execution_owner: ExecutionOwner::Host,
                tool_name: name.clone(),
                arguments_json: args.clone(),
            };
            Ok(ProviderTurnResult {
                response_id: Some(format!("resp-tool-{call_id}")),
                assistant_content: vec![ContentBlock::ToolCall(spec.clone())],
                tool_calls: vec![spec],
                finish_reason: ProviderFinishReason::ToolCalls,
                usage: TokenUsage {
                    input_tokens: 150,
                    output_tokens: 30,
                    cached_input_tokens: 0,
                    reasoning_tokens: 0,
                },
                replay_attachments: Vec::new(),
                continuation: None,
            })
        });
    }

    fn push_action<F>(&self, action: F)
    where
        F: Fn(
                &ProviderRequestPlan,
                &mpsc::Sender<ProviderEvent>,
            ) -> Result<ProviderTurnResult, SdkError>
            + Send
            + Sync
            + 'static,
    {
        self.actions.lock().unwrap().push_back(Box::new(action));
    }

    fn seen_plans(&self) -> Vec<ProviderRequestPlan> {
        self.seen_plans.lock().unwrap().clone()
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn provider_id(&self) -> &str {
        &self.id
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
        self.seen_plans.lock().unwrap().push(plan.clone());
        let action = self.actions.lock().unwrap().pop_front().ok_or_else(|| {
            SdkError::Internal(format!(
                "provider `{}` had no scripted action remaining",
                self.id
            ))
        })?;
        action(&plan, &event_tx)
    }
}

struct EchoTool;

#[async_trait]
impl Tool for EchoTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "echo_tool".to_owned(),
            description: "Echoes a payload".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": { "msg": { "type": "string" } },
                "required": ["msg"]
            }),
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
            conflict_footprint: None,
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let msg = invocation
            .arguments_json
            .get("msg")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("ok");
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("echo:{msg}"),
            }],
            details_json: json!({ "echoed": msg }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

struct TestCompactionHook {
    decision: HandoffCompactionDecision,
    seen_modes: Mutex<Vec<CompactionMode>>,
}

#[async_trait]
impl HandoffCompactionHook for TestCompactionHook {
    async fn before_commit_compaction(
        &self,
        ctx: &HandoffCompactionContext,
    ) -> Result<HandoffCompactionDecision, RuntimeError> {
        self.seen_modes.lock().unwrap().push(ctx.mode);
        Ok(self.decision.clone())
    }
}

struct HangingCompactionHook;

#[async_trait]
impl HandoffCompactionHook for HangingCompactionHook {
    async fn before_commit_compaction(
        &self,
        _ctx: &HandoffCompactionContext,
    ) -> Result<HandoffCompactionDecision, RuntimeError> {
        std::future::pending().await
    }
}

fn base_config(session_id: u64) -> SessionCoordinatorConfig {
    SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(session_id),
        BranchId::initial(),
        "test-model-primary",
    )
}

#[tokio::test]
async fn provider_compaction_summarizer_and_handoff_hook_redact_and_enforce_veto() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let main_provider = ScriptedProvider::new("main-provider");
    let summary_provider = ScriptedProvider::new("summary-provider");

    main_provider.push_text(&"alpha work ".repeat(40));
    main_provider.push_text(&"beta work ".repeat(40));
    main_provider.push_text("post handoff ack");

    // Summarizer returns text containing a secret to prove redaction applies to summaries too.
    let secret = "sk-compaction-secret-99887766";
    summary_provider.push_text(&format!(
        "## Handoff Brief\nFocus honored. Avoid leaking {secret}."
    ));

    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "compaction_key",
        secret.as_bytes().to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();

    let hook = Arc::new(TestCompactionHook {
        decision: HandoffCompactionDecision::ReplaceSummary {
            summary_text: format!("Hook refined brief without {secret}"),
            structured_artifact: Some(json!({ "owner": "hook", "leaked": secret })),
        },
        seen_modes: Mutex::new(Vec::new()),
    });

    let summarizer = Arc::new(
        ProviderCompactionSummarizer::new(Arc::clone(&summary_provider) as Arc<dyn Provider>)
            .with_model_override("summary-model")
            .with_redactor(redactor.clone()),
    );

    let mut coord = SessionCoordinator::builder(
        base_config(1),
        store.clone(),
        Arc::clone(&main_provider) as Arc<dyn Provider>,
    )
    .with_redactor(redactor)
    .with_provider_compaction_strategy(summarizer)
    .with_handoff_compaction_hook(Arc::clone(&hook) as Arc<dyn HandoffCompactionHook>)
    .create_session()
    .await
    .unwrap();

    coord.run_turn("start task alpha").await.unwrap();
    coord.run_turn("continue task beta").await.unwrap();

    // Manual handoff compaction with focus BELOW hysteresis (`allow_manual_below_hysteresis = true`).
    let handoff_res = coord
        .compact_session_with_options(
            CompactionRequest::handoff(50_000).with_focus("preserve migration decisions"),
        )
        .await
        .unwrap();
    assert_eq!(handoff_res.mode, CompactionMode::Handoff);
    let summary_text = handoff_res
        .summary_text
        .as_deref()
        .expect("summary text present");
    assert!(summary_text.contains("Hook refined brief"));
    assert!(!summary_text.contains(secret));
    assert!(summary_text.contains("[REDACTED]"));
    let artifact = handoff_res
        .structured_artifact
        .expect("structured handoff artifact");
    assert_eq!(artifact["leaked"], json!("[REDACTED]"));
    assert_eq!(
        *hook.seen_modes.lock().unwrap(),
        vec![CompactionMode::Handoff]
    );

    // Verify summary provider received the focus directive and dedicated model override!
    let sum_plans = summary_provider.seen_plans();
    assert_eq!(sum_plans.len(), 1);
    assert_eq!(sum_plans[0].model, "summary-model");
    let prompt_json = serde_json::to_string(&sum_plans[0].messages).unwrap();
    assert!(prompt_json.contains("preserve migration decisions"));

    // Verify `/handoff --local` runs offline with ZERO calls to `summary_provider`!
    let local_res = coord
        .compact_session_with_options(
            CompactionRequest::local_handoff(50_000).with_focus("offline snapshot"),
        )
        .await
        .unwrap();
    assert_eq!(local_res.mode, CompactionMode::LocalHandoff);
    assert_eq!(
        summary_provider.seen_plans().len(),
        1,
        "LocalHandoff must never invoke remote summarizer provider"
    );

    // Verify Abort hook vetoes compaction cleanly without mutating transcript.
    let abort_hook = Arc::new(TestCompactionHook {
        decision: HandoffCompactionDecision::Abort {
            reason: "policy vetoed handoff".to_owned(),
        },
        seen_modes: Mutex::new(Vec::new()),
    });
    let abort_provider = ScriptedProvider::new("abort-prov");
    abort_provider.push_text("one");
    abort_provider.push_text("two");
    let mut abort_coord = SessionCoordinator::builder(
        base_config(2),
        store,
        Arc::clone(&abort_provider) as Arc<dyn Provider>,
    )
    .with_handoff_compaction_hook(abort_hook)
    .create_session()
    .await
    .unwrap();
    abort_coord.run_turn("first").await.unwrap();
    abort_coord.run_turn("second").await.unwrap();
    let len_before = abort_coord.transcript().len();
    let err = abort_coord
        .compact_session_with_options(CompactionRequest::local_handoff(50_000))
        .await
        .unwrap_err();
    assert!(matches!(err, RuntimeError::CapabilityDenied(_)));
    assert_eq!(abort_coord.transcript().len(), len_before);
}

#[tokio::test]
async fn manual_compaction_respects_allow_manual_below_hysteresis_flag() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("hyst-prov");
    provider.push_text("short answer one");
    provider.push_text("short answer two");

    let policy = CompactionPolicyConfig {
        allow_manual_below_hysteresis: false,
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        base_config(3),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_compaction_policy(policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    coord.run_turn("hello").await.unwrap();
    coord.run_turn("world").await.unwrap();

    // Below hysteresis with `allow_manual_below_hysteresis = false` -> Stage 0 no-op!
    let noop = coord
        .compact_session_with_options(
            CompactionRequest::soft(100_000).with_force_below_hysteresis(true),
        )
        .await
        .unwrap();
    assert_eq!(noop.stage_applied, 0);
    assert_eq!(noop.messages_after, noop.messages_before);
}

#[tokio::test]
async fn auto_compaction_triggers_mid_turn_tool_loop_preserving_atomic_exchange_and_overflow_recovers()
 {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("auto-prov");

    // Seed two long turns, then trigger a tool-call turn whose mid-turn step compacts safely,
    // and then simulate a pre-delta context-overflow error that auto-recovers via `compact_on_overflow`!
    provider.push_text(&"historical padding ".repeat(45));
    provider.push_tool_call(1, "echo_tool", json!({ "msg": "atomic-payload" }));
    // Next step after tool result: first attempt reports structured context overflow pre-delta, second succeeds!
    provider.push_error_pre_delta(SdkError::ProviderRejected {
        status: 400,
        retryable: false,
        retry_after: None,
        context_overflow: true,
        message: "context_length_exceeded: prompt exceeds maximum context length".to_owned(),
    });
    provider.push_text("recovered after overflow compaction");

    let mut tools = ToolRegistry::new();
    tools.register_static(Arc::new(EchoTool)).unwrap();

    let policy = CompactionPolicyConfig {
        auto_enabled: true,
        threshold_ratio: 0.75,
        reserve_tokens: 40,
        allow_manual_below_hysteresis: true,
        mid_turn_tool_loop_enabled: true,
        overflow_recovery_enabled: true,
        context_window_tokens: Some(420),
        default_mode: CompactionMode::LocalHandoff,
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        base_config(4),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_tools(tools)
    .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
    .with_compaction_policy(policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    coord.run_turn("first long turn").await.unwrap();
    let summary = coord
        .run_turn("invoke tool and survive overflow")
        .await
        .unwrap();
    assert_eq!(summary.final_text, "recovered after overflow compaction");
    assert_eq!(summary.tool_results.len(), 1);
    assert!(coord.active_compacted_transcript().is_some());

    // Confirm the atomic `ToolCall <-> ToolResult` pair stayed paired in the projected plan!
    let last_plan = provider.seen_plans().pop().unwrap();
    let has_tool_call = last_plan.messages.iter().any(|msg| {
        msg.content
            .iter()
            .any(|block| matches!(block, ContentBlock::ToolCall(_)))
    });
    let has_tool_result = last_plan.messages.iter().any(|msg| {
        msg.content
            .iter()
            .any(|block| matches!(block, ContentBlock::ToolResult(_)))
    });
    assert_eq!(
        has_tool_call, has_tool_result,
        "mid-turn & overflow compaction must never split ToolCall from its ToolResult"
    );
}

#[tokio::test]
async fn retry_controller_and_fallback_chain_retry_pre_delta_and_refuse_retry_after_delta() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let primary = ScriptedProvider::new("primary-prov");
    let fallback = ScriptedProvider::new("fallback-prov");

    // Primary fails twice with transient 503 pre-delta (exhausting its 2 attempts: 1 initial + 1 retry),
    // then RetryController advances to fallback which succeeds!
    primary.push_error_pre_delta(SdkError::ProviderRejected {
        status: 503,
        retryable: true,
        retry_after: None,
        context_overflow: false,
        message: "service unavailable".to_owned(),
    });
    primary.push_error_pre_delta(SdkError::TimedOut("upstream timed out".to_owned()));
    fallback.push_text("answered by fallback model");

    // Second turn: primary emits a partial TextDelta THEN errors -> MUST NOT retry or fall back (`R9`/`R13`)!
    primary.push_error_after_delta(
        "partial visible output",
        SdkError::TimedOut("mid-stream disconnect".to_owned()),
    );

    let chain = RetryFallbackChain::new(
        RetryPolicy::default()
            .with_max_attempts(2)
            .with_base_delay(Duration::ZERO),
    )
    .with_fallback(FallbackTarget::new(
        "fallback-model-v2",
        Arc::clone(&fallback) as Arc<dyn Provider>,
    ))
    .unwrap();

    let mut coord = SessionCoordinator::builder(
        base_config(5),
        store,
        Arc::clone(&primary) as Arc<dyn Provider>,
    )
    .with_retry_fallback_chain(chain)
    .create_session()
    .await
    .unwrap();

    let first = coord.run_turn("hello with fallback").await.unwrap();
    assert_eq!(first.final_text, "answered by fallback model");
    assert_eq!(primary.seen_plans().len(), 2);
    assert_eq!(fallback.seen_plans().len(), 1);
    assert_eq!(fallback.seen_plans()[0].model, "fallback-model-v2");

    // Turn 2 fails post-delta: neither retried on primary nor sent to fallback!
    let post_delta_err = coord
        .run_turn("mid-stream failure")
        .await
        .expect_err("mid-stream error after delta must fail closed without retry");
    assert!(matches!(
        post_delta_err,
        RuntimeError::Sdk(SdkError::TimedOut(_))
    ));
    assert_eq!(primary.seen_plans().len(), 3);
    assert_eq!(
        fallback.seen_plans().len(),
        1,
        "fallback must NEVER be invoked after primary emitted visible delta"
    );
}

#[tokio::test]
async fn checkpoints_rewind_and_clear_context_preserve_canonical_audit_history() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("ckpt-prov");
    provider.push_text("answer one");
    provider.push_text("answer two");
    provider.push_text("answer after rewind");
    provider.push_text("answer after clear");

    let mut coord = SessionCoordinator::builder(
        base_config(6),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();

    coord.run_turn("question one").await.unwrap();
    let cp = coord.create_checkpoint("after-turn-one").await.unwrap();
    assert_eq!(cp.name, "after-turn-one");
    assert_eq!(cp.entry_id, 2);
    assert_eq!(coord.list_checkpoints().await.unwrap().len(), 1);

    coord.run_turn("question two").await.unwrap();
    assert_eq!(coord.transcript().len(), 4);

    // Rewind to named checkpoint creates and activates branch 2 without modifying branch 1!
    let rewound = coord.rewind_to_checkpoint("after-turn-one").await.unwrap();
    assert_eq!(rewound.previous_branch_id, BranchId::initial());
    assert_eq!(rewound.new_branch_id, BranchId::new(2));
    assert_eq!(rewound.rewound_to_entry_id, 2);
    assert_eq!(rewound.checkpoint_name.as_deref(), Some("after-turn-one"));
    assert_eq!(rewound.retained_messages, 2);
    assert_eq!(coord.branch_id(), BranchId::new(2));

    // Original branch 1 still holds all 4 canonical audit messages intact!
    assert_eq!(
        store
            .load_transcript(SessionId::new(6), BranchId::initial())
            .await
            .unwrap()
            .len(),
        4
    );

    // Next turn continues cleanly on rewound branch 2!
    coord.run_turn("branch two question").await.unwrap();
    let plan_after_rewind = provider.seen_plans().pop().unwrap();
    assert_eq!(plan_after_rewind.messages.len(), 3);

    // `/clear` inserts durable context-reset boundary in place without deleting audit rows!
    let boundary = coord.clear_context("user /clear").await.unwrap();
    assert_eq!(boundary.after_entry_id, 4);

    coord.run_turn("fresh context prompt").await.unwrap();
    let plan_after_clear = provider.seen_plans().pop().unwrap();
    assert_eq!(
        plan_after_clear.messages.len(),
        1,
        "after /clear only post-boundary messages enter provider context"
    );
    // All canonical audit rows on branch 2 remain durably persisted!
    assert_eq!(
        store
            .load_transcript(SessionId::new(6), BranchId::new(2))
            .await
            .unwrap()
            .len(),
        6
    );
}

struct OversizedSummarizer {
    summary: String,
    seen_budgets: Mutex<Vec<SummaryTokenBudget>>,
}

#[async_trait]
impl CompactionSummarizer for OversizedSummarizer {
    async fn summarize(
        &self,
        req: CompactionSummaryRequest,
        _cancel: CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        self.seen_budgets
            .lock()
            .unwrap()
            .push(req.target_token_budget);
        Ok(CompactionSummaryOutput {
            summary_text: self.summary.clone(),
            mode: req.mode,
            structured_artifact: None,
            usage: None,
        })
    }
}

struct FailingSummarizer;

#[async_trait]
impl CompactionSummarizer for FailingSummarizer {
    async fn summarize(
        &self,
        _request: CompactionSummaryRequest,
        _cancel: CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        Err(RuntimeError::Sdk(SdkError::TimedOut(
            "summarizer upstream offline".to_owned(),
        )))
    }
}

struct HangingSummarizer;

#[async_trait]
impl CompactionSummarizer for HangingSummarizer {
    async fn summarize(
        &self,
        _request: CompactionSummaryRequest,
        mut cancel: CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        cancel.cancelled().await;
        Err(RuntimeError::Cancelled)
    }
}

struct HangingProvider {
    id: String,
}

#[async_trait]
impl Provider for HangingProvider {
    fn provider_id(&self) -> &str {
        &self.id
    }

    async fn projection_constraints(
        &self,
        _plan: &ProviderRequestPlan,
    ) -> Result<ProjectionConstraints, SdkError> {
        Ok(ProjectionConstraints::default())
    }

    async fn stream_turn(
        &self,
        _plan: ProviderRequestPlan,
        _event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError> {
        std::future::pending::<Result<ProviderTurnResult, SdkError>>().await
    }
}

#[tokio::test]
async fn oversized_compaction_summary_is_shortened_or_falls_back_and_never_silently_dropped() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("oversized-sum-prov");
    provider.push_text(&"early context payload ".repeat(35));
    provider.push_text(&"middle context payload ".repeat(35));
    provider.push_text("short final tail");

    let summarizer = Arc::new(OversizedSummarizer {
        summary: "VERY LONG VERBOSE SUMMARY ".repeat(400),
        seen_budgets: Mutex::new(Vec::new()),
    });

    let mut coord = SessionCoordinator::builder(
        base_config(7),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_compaction_summarizer(Arc::clone(&summarizer) as Arc<dyn CompactionSummarizer>)
    .create_session()
    .await
    .unwrap();

    coord.run_turn("turn one").await.unwrap();
    coord.run_turn("turn two").await.unwrap();
    coord.run_turn("turn three").await.unwrap();

    let res = coord
        .compact_session_with_options(CompactionRequest::soft(240))
        .await
        .unwrap();
    assert!(
        res.after_tokens * 5 <= 240 * 4,
        "after_tokens ({}) must satisfy 80% hysteresis budget for limit 240",
        res.after_tokens
    );
    let summary_text = res
        .summary_text
        .as_deref()
        .expect("dropped messages must NEVER lose their summary silently");
    assert_ne!(summary_text.trim(), "");
    let projected = coord
        .active_compacted_transcript()
        .expect("active compacted projection");
    assert_eq!(projected[0].role, oms_contracts::MessageRole::Developer);

    // Verify `SummaryTokenBudget::MaxTokens(0)` is bounded to 0 (not treated as unbounded).
    let local_out = LocalHandoffSummarizer
        .summarize(
            CompactionSummaryRequest {
                session_id: SessionId::new(7),
                branch_id: BranchId::initial(),
                model: "test-model".to_owned(),
                mode: CompactionMode::LocalHandoff,
                dropped_messages: coord.transcript().to_vec(),
                retained_messages: Vec::new(),
                focus: None,
                target_token_budget: SummaryTokenBudget::MaxTokens(0),
                context_limit_tokens: 240,
            },
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert!(
        local_out.summary_text.len() <= 256,
        "MaxTokens(0) must stay tightly bounded, got {} bytes",
        local_out.summary_text.len()
    );

    // When limit is too small to fit even the minimal notice alongside protected tail, fail closed!
    let tiny_err = coord
        .compact_session_with_options(CompactionRequest::soft(10))
        .await
        .expect_err("impossible budget must return CompactionBudgetInfeasible");
    assert!(matches!(
        tiny_err,
        RuntimeError::Kernel(KernelError::CompactionBudgetInfeasible)
    ));
}

#[tokio::test]
async fn small_context_window_caps_reserve_and_builder_rejects_invalid_compaction_policy() {
    let default_policy = CompactionPolicyConfig::default();
    // 4096-token window caps reserve at 4096/4 = 1024 -> trigger = min(3276, 3072) = 3072 (not 1!).
    assert_eq!(default_policy.effective_trigger_tokens(4_096), 3_072);
    // 8192-token window caps reserve at 8192/4 = 2048 -> trigger = min(6553, 6144) = 6144 (not 1!).
    assert_eq!(default_policy.effective_trigger_tokens(8_192), 6_144);

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("invalid-policy-prov");

    let zero_window_err = SessionCoordinator::builder(
        base_config(8),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_compaction_policy(CompactionPolicyConfig {
        context_window_tokens: Some(0),
        ..CompactionPolicyConfig::default()
    });
    assert!(matches!(
        zero_window_err,
        Err(RuntimeError::InvalidArgument(_))
    ));

    let nan_ratio_err = SessionCoordinator::builder(
        base_config(9),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_compaction_policy(CompactionPolicyConfig {
        threshold_ratio: f64::NAN,
        ..CompactionPolicyConfig::default()
    });
    assert!(matches!(
        nan_ratio_err,
        Err(RuntimeError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn pre_turn_and_mid_turn_auto_compaction_failures_warn_and_continue_turn() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("warn-continue-prov");
    provider.push_text(&"historical padding ".repeat(45));
    provider.push_tool_call(1, "echo_tool", json!({ "msg": "continue" }));
    provider.push_text("turn succeeded despite summarizer outage");

    let mut tools = ToolRegistry::new();
    tools.register_static(Arc::new(EchoTool)).unwrap();

    let (event_tx, mut event_rx) = broadcast::channel::<EngineEvent>(64);
    let policy = CompactionPolicyConfig {
        auto_enabled: true,
        threshold_ratio: 0.70,
        reserve_tokens: 40,
        allow_manual_below_hysteresis: true,
        mid_turn_tool_loop_enabled: true,
        overflow_recovery_enabled: false,
        context_window_tokens: Some(360),
        default_mode: CompactionMode::Soft,
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        base_config(10),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_tools(tools)
    .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
    .with_event_sender(event_tx)
    .with_compaction_summarizer(Arc::new(FailingSummarizer))
    .with_compaction_policy(policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    coord.run_turn("seed long history").await.unwrap();
    let summary = coord.run_turn("user prompt must still run").await.unwrap();
    assert_eq!(
        summary.final_text,
        "turn succeeded despite summarizer outage"
    );
    assert_eq!(summary.tool_results.len(), 1);

    let mut warning_codes = Vec::new();
    while let Ok(ev) = event_rx.try_recv() {
        if let EngineEvent::Warning { code, .. } = ev {
            warning_codes.push(code);
        }
    }
    assert!(
        warning_codes
            .iter()
            .any(|code| code == "PRE_TURN_AUTO_COMPACTION_FAILED"),
        "expected PRE_TURN_AUTO_COMPACTION_FAILED warning, got {warning_codes:?}"
    );
    assert!(
        warning_codes
            .iter()
            .any(|code| code == "MID_TURN_AUTO_COMPACTION_FAILED"),
        "expected MID_TURN_AUTO_COMPACTION_FAILED warning, got {warning_codes:?}"
    );
}

#[tokio::test]
async fn compaction_summarization_honors_cancel_signal_and_summary_timeout() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("cancel-compact-prov");
    provider.push_text(&"background context ".repeat(40));

    let policy = CompactionPolicyConfig {
        auto_enabled: true,
        threshold_ratio: 0.50,
        reserve_tokens: 20,
        context_window_tokens: Some(320),
        default_mode: CompactionMode::Soft,
        summary_timeout: Duration::from_secs(5),
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        base_config(11),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_compaction_summarizer(Arc::new(HangingSummarizer))
    .with_compaction_policy(policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    coord.run_turn("seed turn").await.unwrap();

    let (cancel_tx, cancel) = CancelSignal::channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = cancel_tx.send(true);
    });
    let cancelled = coord
        .run_turn_cancellable("cancelled during pre-turn compaction", cancel)
        .await
        .expect_err("hung pre-turn compaction must abort promptly on CancelSignal");
    assert!(matches!(cancelled, RuntimeError::Cancelled));

    // Sub-case B: hung provider-backed summarizer hits `summary_timeout` cleanly!
    let provider_b = ScriptedProvider::new("timeout-main-prov");
    provider_b.push_text("turn one");
    provider_b.push_text("turn two");
    let hanging_sum = Arc::new(HangingProvider {
        id: "hanging-summary-prov".to_owned(),
    });
    let timeout_policy = CompactionPolicyConfig {
        summary_timeout: Duration::from_millis(35),
        ..CompactionPolicyConfig::default()
    };
    let mut coord_b = SessionCoordinator::builder(
        base_config(12),
        store.clone(),
        Arc::clone(&provider_b) as Arc<dyn Provider>,
    )
    .with_provider_compaction_summarizer(
        Some(FallbackTarget::new(
            "hanging-summary-model",
            hanging_sum as Arc<dyn Provider>,
        )),
        None,
    )
    .with_compaction_policy(timeout_policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();
    coord_b.run_turn("alpha").await.unwrap();
    coord_b.run_turn("beta").await.unwrap();

    let timed_out = coord_b
        .compact_session_with_options(CompactionRequest::handoff(50_000))
        .await
        .expect_err("hung provider summarizer must hit summary_timeout");
    assert!(matches!(
        timed_out,
        RuntimeError::Sdk(SdkError::TimedOut(_))
    ));
    let journal = store.load_journal(SessionId::new(12)).await.unwrap();
    assert!(
        journal
            .iter()
            .any(|entry| entry.payload_json["kind"] == json!("compaction_summary"))
    );
}

#[tokio::test]
async fn cancelling_a_compaction_does_not_wait_for_its_hook() {
    let provider = ScriptedProvider::new("hanging-hook-prov");
    provider.push_text("one");
    provider.push_text("two");
    let mut coord = SessionCoordinator::builder(
        base_config(40),
        SqliteSessionStore::open_in_memory().unwrap(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_handoff_compaction_hook(Arc::new(HangingCompactionHook))
    .create_session()
    .await
    .unwrap();
    coord.run_turn("alpha").await.unwrap();
    coord.run_turn("beta").await.unwrap();

    let (cancel_tx, cancel) = CancelSignal::channel();
    let compaction = coord
        .compact_session_with_options_cancellable(CompactionRequest::local_handoff(50_000), cancel);
    let cancel_soon = async {
        tokio::time::sleep(Duration::from_millis(25)).await;
        cancel_tx.send(true).unwrap();
    };
    let (outcome, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(compaction, cancel_soon)
    })
    .await
    .expect("the cancellation must end the compaction");
    assert!(matches!(outcome, Err(RuntimeError::Cancelled)));
}

#[tokio::test]
async fn no_summary_is_bought_if_the_protected_messages_leave_no_room_for_it() {
    let provider = ScriptedProvider::new("no-room-main");
    let summary_provider = ScriptedProvider::new("no-room-sum");
    provider.push_text("short answer");
    provider.push_text(&"protected tail ".repeat(100));
    summary_provider.push_text("a summary that nobody can use");
    let mut coord = SessionCoordinator::builder(
        base_config(41),
        SqliteSessionStore::open_in_memory().unwrap(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_provider_compaction_summarizer(
        Some(FallbackTarget::new(
            "summary-model",
            Arc::clone(&summary_provider) as Arc<dyn Provider>,
        )),
        None,
    )
    .create_session()
    .await
    .unwrap();
    coord.run_turn("alpha").await.unwrap();
    coord.run_turn("beta").await.unwrap();

    let refused = coord
        .compact_session_with_options(CompactionRequest::handoff(100))
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            RuntimeError::Kernel(KernelError::CompactionBudgetInfeasible)
        ),
        "{refused:?}"
    );
    assert_eq!(summary_provider.seen_plans().len(), 0);
}

/// A session of four short messages, of which only the last one is protected.
async fn short_session(session_id: u64) -> SessionCoordinator {
    let provider = ScriptedProvider::new("short-session");
    provider.push_text("one");
    provider.push_text("two");
    let mut coord = SessionCoordinator::builder(
        base_config(session_id),
        SqliteSessionStore::open_in_memory().unwrap(),
        provider as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();
    coord.run_turn("alpha").await.unwrap();
    coord.run_turn("beta").await.unwrap();
    coord
}

/// A handoff drops everything that is not protected. If that fits, the last stage of a normal
/// compaction fits too, so the stage before it must not end the compaction.
#[tokio::test]
async fn a_compaction_goes_on_to_the_last_stage_if_the_one_before_does_not_fit() {
    let mut handoff = short_session(42).await;
    let mut tightest_limit = 1;
    while handoff
        .compact_session_with_options(CompactionRequest::local_handoff(tightest_limit))
        .await
        .is_err()
    {
        tightest_limit += 1;
        assert!(tightest_limit < 1_000, "a handoff must fit at some point");
    }

    let compacted = short_session(43)
        .await
        .compact_session_with_options(CompactionRequest::soft(tightest_limit))
        .await
        .unwrap();
    assert_eq!(compacted.stage_applied, 4);
    assert_eq!(compacted.messages_after, 2);
}

#[tokio::test]
async fn a_handoff_without_anything_to_drop_stores_no_epoch() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("nothing-to-drop");
    provider.push_error_pre_delta(SdkError::Internal("offline".to_owned()));
    let mut coord = SessionCoordinator::builder(
        base_config(44),
        store.clone(),
        provider as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();
    coord.run_turn("only message").await.unwrap_err();

    let unchanged = coord
        .compact_session_with_options(CompactionRequest::local_handoff(50_000))
        .await
        .unwrap();
    assert_eq!(unchanged.stage_applied, 0);
    assert!(!unchanged.continuation_invalidated);
    assert_eq!(coord.transcript().len(), 1);
    let journal = store.load_journal(SessionId::new(44)).await.unwrap();
    assert!(
        journal
            .iter()
            .all(|entry| entry.payload_json["kind"] != json!("compaction_epoch"))
    );
}

#[tokio::test]
async fn provider_compaction_summary_journals_frozen_plan_fresh_ids_and_accounts_usage() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let main_provider = ScriptedProvider::new("usage-main-prov");
    let summary_provider = ScriptedProvider::new("usage-sum-prov");

    main_provider.push_text(&"long history block ".repeat(45));
    main_provider.push_text("reply after auto compact");
    summary_provider.push_action(|_plan, _tx| {
        Ok(ProviderTurnResult {
            response_id: Some("sum-resp-1".to_owned()),
            assistant_content: vec![ContentBlock::Text {
                text: "Concise compaction summary".to_owned(),
            }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage {
                input_tokens: 77,
                output_tokens: 33,
                cached_input_tokens: 11,
                reasoning_tokens: 5,
            },
            replay_attachments: Vec::new(),
            continuation: None,
        })
    });

    let policy = CompactionPolicyConfig {
        auto_enabled: true,
        threshold_ratio: 0.60,
        reserve_tokens: 30,
        context_window_tokens: Some(320),
        default_mode: CompactionMode::Handoff,
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        base_config(13),
        store.clone(),
        Arc::clone(&main_provider) as Arc<dyn Provider>,
    )
    .with_provider_compaction_summarizer(
        Some(FallbackTarget::new(
            "summary-fast-model",
            Arc::clone(&summary_provider) as Arc<dyn Provider>,
        )),
        // A blank override is none, so the model of the target stays.
        Some(" ".to_owned()),
    )
    .with_compaction_policy(policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    coord.run_turn("first heavy turn").await.unwrap();
    let turn2 = coord
        .run_turn("second turn triggers pre-turn compaction")
        .await
        .unwrap();

    // Summary provider received fresh allocated non-initial IDs (never hardcoded initial IDs!).
    let sum_plans = summary_provider.seen_plans();
    assert_eq!(sum_plans.len(), 1);
    assert!(sum_plans[0].run_id > RunId::initial());
    assert!(sum_plans[0].turn_id > TurnId::initial());
    assert!(sum_plans[0].attempt_id > AttemptId::initial());

    // TurnSummary::usage accounts for BOTH pre-turn compaction summary tokens (77+33) AND main turn (120+40)!
    assert_eq!(turn2.usage.input_tokens, 120 + 77);
    assert_eq!(turn2.usage.output_tokens, 40 + 33);
    assert_eq!(turn2.usage.cached_input_tokens, 11);
    assert_eq!(turn2.usage.reasoning_tokens, 5);

    // Journal records `compaction_summary` dispatch with stored frozen plan + completed usage!
    let journal = store.load_journal(SessionId::new(13)).await.unwrap();
    let dispatch_entry = journal
        .iter()
        .find(|entry| entry.payload_json["kind"] == json!("compaction_summary"))
        .expect("compaction_summary DispatchCommitted entry must exist");
    let sum_effect_id = dispatch_entry
        .effect_id
        .expect("compaction_summary must carry effect_id");
    let rebuilt = coord
        .load_submitted_plan(sum_effect_id)
        .await
        .unwrap()
        .expect("frozen compaction summary plan must rebuild from blob store");
    assert_eq!(rebuilt.model, "summary-fast-model");
    assert_eq!(rebuilt.plan_digest, sum_plans[0].plan_digest);

    let completed_entry = journal
        .iter()
        .find(|entry| entry.payload_json["kind"] == json!("compaction_summary_completed"))
        .expect("compaction_summary_completed journal entry must exist");
    assert_eq!(
        completed_entry.payload_json["usage"]["input_tokens"],
        json!(77)
    );
    assert_eq!(
        completed_entry.payload_json["usage"]["output_tokens"],
        json!(33)
    );
}

#[tokio::test]
async fn structured_provider_errors_avoid_text_scraping_and_respect_retry_after_fallback() {
    // 1. Free-form text containing "500" or "429" must NOT be classified as retryable!
    assert!(!is_retryable_provider_error(&SdkError::Internal(
        "prompt limit is 4,500 tokens for request req-429-abc".to_owned(),
    )));
    // 2. TPM rate-limit messages without structured `context_overflow: true` must NOT trigger overflow compaction!
    assert!(!is_context_overflow_error(&SdkError::Internal(
        "Too many tokens, please wait".to_owned(),
    )));
    assert!(!is_context_overflow_error(&SdkError::Internal(
        "Request too large for model on tokens per min (TPM): Limit 30000".to_owned(),
    )));
    assert!(is_context_overflow_error(&SdkError::ProviderRejected {
        status: 400,
        retryable: false,
        retry_after: None,
        context_overflow: true,
        message: "context window exceeded".to_owned(),
    }));

    // 3. Server Retry-After exceeding policy max_delay skips same-candidate retries and falls back immediately!
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let primary = ScriptedProvider::new("throttled-primary");
    let fallback = ScriptedProvider::new("healthy-fallback");

    primary.push_error_pre_delta(SdkError::ProviderRejected {
        status: 429,
        retryable: true,
        retry_after: Some(Duration::from_secs(3_600)),
        context_overflow: false,
        message: "rate limited for one hour".to_owned(),
    });
    fallback.push_text("immediate fallback answer");

    let chain = RetryFallbackChain::new(
        RetryPolicy::default()
            .with_max_attempts(3)
            .with_base_delay(Duration::ZERO)
            .with_max_delay(Duration::from_secs(10)),
    )
    .with_fallback(FallbackTarget::new(
        "fallback-model",
        Arc::clone(&fallback) as Arc<dyn Provider>,
    ))
    .unwrap();

    let mut coord = SessionCoordinator::builder(
        base_config(14),
        store,
        Arc::clone(&primary) as Arc<dyn Provider>,
    )
    .with_retry_fallback_chain(chain)
    .create_session()
    .await
    .unwrap();

    let summary = coord
        .run_turn("route around long Retry-After")
        .await
        .unwrap();
    assert_eq!(summary.final_text, "immediate fallback answer");
    assert_eq!(
        primary.seen_plans().len(),
        1,
        "primary must NOT be retried when server Retry-After exceeds max_delay"
    );
    assert_eq!(fallback.seen_plans().len(), 1);
}

#[tokio::test]
async fn checkpoints_survive_rewind_coexist_at_same_entry_and_stay_separate_from_bookmarks() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("ckpt-table-prov");
    provider.push_text("answer one");
    provider.push_text("answer two");
    provider.push_text("answer three");

    let mut coord = SessionCoordinator::builder(
        base_config(15),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();

    coord.run_turn("turn one").await.unwrap();
    let early = coord.create_checkpoint("early").await.unwrap();
    assert_eq!(early.entry_id, 2);

    // User bookmark starting with "checkpoint:" MUST NOT masquerade as a checkpoint!
    let header = store
        .load_header(SessionId::new(15))
        .await
        .unwrap()
        .unwrap();
    let fence = StorageFence {
        session_id: SessionId::new(15),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_lease_epoch: header.lease_epoch,
        expected_rev: header.revision,
    };
    let _ = store
        .set_entry_label(&fence, 2, "checkpoint:not-a-checkpoint")
        .unwrap();
    // Re-sync coordinator revision via resume after out-of-band bookmark write.
    let (mut coord, _) = SessionCoordinator::builder(
        base_config(15),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .recover_session(false)
    .await
    .unwrap();

    let cps = coord.list_checkpoints().await.unwrap();
    assert_eq!(cps.len(), 1);
    assert_eq!(cps[0].name, "early");

    // Two distinct checkpoints at the SAME entry coexist AND leave user bookmark intact!
    coord
        .create_checkpoint_at_entry("early-alias", 2)
        .await
        .unwrap();
    let cps_same = coord.list_checkpoints().await.unwrap();
    assert_eq!(cps_same.len(), 2);
    let labels = store
        .list_entry_labels(&SessionId::new(15), &BranchId::initial())
        .unwrap();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].label, "checkpoint:not-a-checkpoint");

    coord.run_turn("turn two").await.unwrap();
    coord.create_checkpoint("mid").await.unwrap();
    coord.run_turn("turn three").await.unwrap();

    // Rewinding to "mid" copies checkpoints <= 4 ("early", "early-alias", "mid") AND bookmarks!
    let first_rewind = coord.rewind_to_checkpoint("mid").await.unwrap();
    assert_eq!(first_rewind.rewound_to_entry_id, 4);
    let rewound_cps = coord.list_checkpoints().await.unwrap();
    let names: Vec<&str> = rewound_cps.iter().map(|cp| cp.name.as_str()).collect();
    assert_eq!(names, vec!["early", "early-alias", "mid"]);

    let rewound_labels = store
        .list_entry_labels(&SessionId::new(15), &first_rewind.new_branch_id)
        .unwrap();
    assert_eq!(rewound_labels.len(), 1);
    assert_eq!(rewound_labels[0].label, "checkpoint:not-a-checkpoint");

    // Rewinding a second time to the earlier checkpoint on the rewound branch succeeds!
    let second_rewind = coord.rewind_to_checkpoint("early").await.unwrap();
    assert_eq!(second_rewind.rewound_to_entry_id, 2);
    assert_eq!(coord.list_checkpoints().await.unwrap().len(), 2);
}

#[test]
fn seal_envelope_binds_non_default_model_request_options_into_plan_digest() {
    let base_plan = ProviderRequestPlan {
        session_id: SessionId::new(20),
        branch_id: BranchId::initial(),
        run_id: RunId::new(1),
        turn_id: TurnId::new(1),
        attempt_id: AttemptId::new(1),
        model: "gpt-test".to_owned(),
        messages: Vec::new(),
        tools: Vec::new(),
        rendered_contributions: Vec::new(),
        replay_attachments: Vec::new(),
        continuation: None,
        projection_constraints: None,
        cache_routing_key: None,
        prefix_fingerprint: None,
        authorization_domain: base_config(20).authorization_domain,
        plan_digest: oms_contracts::ContentDigest::sha256_of(b"pending"),
    };

    let mut default_env = ProviderRequestEnvelope::from_plan(base_plan.clone());
    let default_json = seal_envelope(&mut default_env).unwrap();
    assert!(default_json.get("options").is_none());

    let mut temp_env = ProviderRequestEnvelope::new(
        base_plan.clone(),
        ModelRequestOptions::new()
            .with_sampling(SamplingParams::default().with_temperature(0.25).unwrap())
            .unwrap(),
    );
    let temp_json = seal_envelope(&mut temp_env).unwrap();
    assert!(temp_json.get("options").is_some());
    assert_ne!(
        default_env.plan.plan_digest, temp_env.plan.plan_digest,
        "changing temperature must change plan_digest"
    );

    let mut tier_env = ProviderRequestEnvelope::new(
        base_plan,
        ModelRequestOptions::new().with_service_tier(ServiceTier::Fast),
    );
    let _ = seal_envelope(&mut tier_env).unwrap();
    assert_ne!(
        temp_env.plan.plan_digest, tier_env.plan.plan_digest,
        "changing service_tier must change plan_digest"
    );
    let _ = EffectId::new(1);
}

#[tokio::test]
async fn empty_provider_compaction_summary_records_failure_usage_and_unblocks_rewind() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let main_provider = ScriptedProvider::new("empty-sum-main");
    let summary_provider = ScriptedProvider::new("empty-sum-prov");

    main_provider.push_text(&"long context payload ".repeat(45));
    main_provider.push_text("main turn succeeds despite failed pre-turn compaction");
    summary_provider.push_action(|_plan, _tx| {
        Ok(ProviderTurnResult {
            response_id: Some("empty-sum-resp".to_owned()),
            assistant_content: vec![ContentBlock::Text {
                text: "   ".to_owned(),
            }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage {
                input_tokens: 91,
                output_tokens: 4,
                cached_input_tokens: 12,
                reasoning_tokens: 0,
            },
            replay_attachments: Vec::new(),
            continuation: None,
        })
    });

    let policy = CompactionPolicyConfig {
        auto_enabled: true,
        threshold_ratio: 0.60,
        reserve_tokens: 30,
        context_window_tokens: Some(320),
        default_mode: CompactionMode::Handoff,
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        base_config(21),
        store.clone(),
        Arc::clone(&main_provider) as Arc<dyn Provider>,
    )
    .with_provider_compaction_summarizer(
        Some(FallbackTarget::new(
            "summary-model",
            Arc::clone(&summary_provider) as Arc<dyn Provider>,
        )),
        None,
    )
    .with_compaction_policy(policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    coord.run_turn("first heavy turn").await.unwrap();
    // Pre-turn compaction fails because summary text is empty, while the turn itself proceeds!
    let turn2 = coord.run_turn("second turn").await.unwrap();
    assert_eq!(
        turn2.final_text,
        "main turn succeeds despite failed pre-turn compaction"
    );
    // The provider bills the useless summary too.
    assert_eq!(turn2.usage.input_tokens, 120 + 91);
    assert_eq!(turn2.usage.output_tokens, 40 + 4);
    assert_eq!(turn2.usage.cached_input_tokens, 12);

    // 1. Journal MUST have NO open `DispatchCommitted` left in `load_pending_dispatches`!
    let pending = store.load_pending_dispatches(SessionId::new(21)).unwrap();
    assert!(
        pending.is_empty(),
        "empty summary failure must record a terminal journal outcome; pending={pending:?}"
    );

    // 2. Journal MUST record `compaction_summary_error` (NOT `side_question_error`) WITH billed usage!
    let journal = store.load_journal(SessionId::new(21)).await.unwrap();
    let failure = journal
        .iter()
        .find(|entry| entry.payload_json["kind"] == json!("compaction_summary_error"))
        .expect("compaction_summary_error journal entry must exist");
    assert_eq!(failure.payload_json["usage"]["input_tokens"], json!(91));
    assert_eq!(failure.payload_json["usage"]["output_tokens"], json!(4));
    assert!(
        !journal
            .iter()
            .any(|entry| entry.payload_json["kind"] == json!("side_question_error")),
        "compaction summary failure must not masquerade as side_question_error"
    );

    // 3. Rewinding right after MUST succeed (previously failed with "has unfinished work")!
    let rewound = coord
        .rewind_to_entry(2, Some("after-empty-summary"))
        .await
        .unwrap();
    assert_eq!(rewound.rewound_to_entry_id, 2);
}

#[tokio::test]
async fn side_question_enforces_cancel_timeout_and_records_token_usage() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("btw-usage-prov");
    provider.push_text("initial turn reply");
    provider.push_action(|_plan, _tx| {
        Ok(ProviderTurnResult {
            response_id: Some("btw-resp-1".to_owned()),
            assistant_content: vec![ContentBlock::Text {
                text: "side answer".to_owned(),
            }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage {
                input_tokens: 55,
                output_tokens: 17,
                cached_input_tokens: 3,
                reasoning_tokens: 2,
            },
            replay_attachments: Vec::new(),
            continuation: None,
        })
    });

    let mut coord = SessionCoordinator::builder(
        base_config(22),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();
    coord.run_turn("hello").await.unwrap();

    // 1. Pre-cancelled signal fails cleanly before provider I/O.
    let (cancel_tx, cancel_sig) = CancelSignal::channel();
    cancel_tx.send(true).unwrap();
    assert!(matches!(
        coord
            .run_side_question_cancellable("cancelled btw", cancel_sig)
            .await,
        Err(RuntimeError::Cancelled)
    ));

    // 2. Normal side question records token usage in `side_question_completed`.
    let answer = coord.run_side_question("quick question").await.unwrap();
    assert_eq!(answer, "side answer");
    let journal = store.load_journal(SessionId::new(22)).await.unwrap();
    let completed = journal
        .iter()
        .find(|entry| entry.payload_json["kind"] == json!("side_question_completed"))
        .expect("side_question_completed entry must exist");
    assert_eq!(completed.payload_json["usage"]["input_tokens"], json!(55));
    assert_eq!(completed.payload_json["usage"]["output_tokens"], json!(17));

    // 3. Hung side question hits `summary_timeout` cleanly and leaves zero pending dispatches.
    let hanging = Arc::new(HangingProvider {
        id: "hanging-btw".to_owned(),
    });
    let mut coord_timeout =
        SessionCoordinator::builder(base_config(23), store.clone(), hanging as Arc<dyn Provider>)
            .with_compaction_policy(CompactionPolicyConfig {
                summary_timeout: Duration::from_millis(30),
                ..CompactionPolicyConfig::default()
            })
            .unwrap()
            .create_session()
            .await
            .unwrap();
    let timed_out = coord_timeout
        .run_side_question("will hang")
        .await
        .expect_err("hung /btw must time out");
    assert!(matches!(
        timed_out,
        RuntimeError::Sdk(SdkError::TimedOut(_))
    ));
    assert_eq!(
        store
            .load_pending_dispatches(SessionId::new(23))
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test]
async fn post_turn_auto_compaction_accounts_summary_usage_in_turn_summary() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let main_provider = ScriptedProvider::new("post-turn-main");
    let summary_provider = ScriptedProvider::new("post-turn-sum");

    // Turn 1 stays under threshold; Turn 2 returns high usage (250 + 60 = 310 >= trigger) so
    // post-turn auto-compaction fires right after adopting the final answer!
    main_provider.push_text("short reply one");
    main_provider.push_action(|_plan, _tx| {
        Ok(ProviderTurnResult {
            response_id: Some("main-turn-2".to_owned()),
            assistant_content: vec![ContentBlock::Text {
                text: "second reply pushing context over post-turn threshold".to_owned(),
            }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage {
                input_tokens: 250,
                output_tokens: 60,
                cached_input_tokens: 0,
                reasoning_tokens: 0,
            },
            replay_attachments: Vec::new(),
            continuation: None,
        })
    });
    summary_provider.push_action(|_plan, _tx| {
        Ok(ProviderTurnResult {
            response_id: Some("post-turn-sum-1".to_owned()),
            assistant_content: vec![ContentBlock::Text {
                text: "Post-turn summary".to_owned(),
            }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage {
                input_tokens: 44,
                output_tokens: 19,
                cached_input_tokens: 6,
                reasoning_tokens: 3,
            },
            replay_attachments: Vec::new(),
            continuation: None,
        })
    });

    let policy = CompactionPolicyConfig {
        auto_enabled: true,
        threshold_ratio: 0.75,
        reserve_tokens: 50,
        context_window_tokens: Some(360),
        default_mode: CompactionMode::Handoff,
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        base_config(24),
        store,
        Arc::clone(&main_provider) as Arc<dyn Provider>,
    )
    .with_provider_compaction_summarizer(
        Some(FallbackTarget::new(
            "summary-model",
            Arc::clone(&summary_provider) as Arc<dyn Provider>,
        )),
        None,
    )
    .with_compaction_policy(policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    coord.run_turn("first short turn").await.unwrap();
    let turn2 = coord
        .run_turn("second turn triggering post-turn compaction")
        .await
        .unwrap();
    assert_eq!(summary_provider.seen_plans().len(), 1);
    assert_eq!(turn2.usage.input_tokens, 250 + 44);
    assert_eq!(turn2.usage.output_tokens, 60 + 19);
    assert_eq!(turn2.usage.cached_input_tokens, 6);
    assert_eq!(turn2.usage.reasoning_tokens, 3);
}

#[tokio::test]
async fn timeout_never_repeats_primary_provider_but_fails_over_to_fallback_candidate() {
    assert!(!is_retryable_provider_error(&SdkError::TimedOut(
        "upstream timeout".to_owned()
    )));
    assert!(is_fallback_eligible_provider_error(&SdkError::TimedOut(
        "upstream timeout".to_owned()
    )));

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let primary = ScriptedProvider::new("timeout-primary");
    let fallback = ScriptedProvider::new("timeout-fallback");
    primary.push_error_pre_delta(SdkError::TimedOut("slow primary".to_owned()));
    fallback.push_text("served by fallback after primary timeout");

    let chain = RetryFallbackChain::new(
        RetryPolicy::default()
            .with_max_attempts(4)
            .with_base_delay(Duration::ZERO),
    )
    .with_fallback(FallbackTarget::new(
        "fallback-model",
        Arc::clone(&fallback) as Arc<dyn Provider>,
    ))
    .unwrap();

    let mut coord = SessionCoordinator::builder(
        base_config(25),
        store,
        Arc::clone(&primary) as Arc<dyn Provider>,
    )
    .with_retry_fallback_chain(chain)
    .create_session()
    .await
    .unwrap();

    let summary = coord.run_turn("hello timeout").await.unwrap();
    assert_eq!(
        summary.final_text,
        "served by fallback after primary timeout"
    );
    assert_eq!(
        primary.seen_plans().len(),
        1,
        "timed-out request must NEVER be repeated at the same primary provider"
    );
    assert_eq!(fallback.seen_plans().len(), 1);
}

#[tokio::test]
async fn coordinator_wires_model_request_options_into_sealed_envelope_and_provider_dispatch() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("options-prov");
    provider.push_text("tier accepted");

    // 1. Advisory options (`ServiceTier::Fast`) pass default `stream_turn_with_options` and are
    //    persisted inside the sealed stored envelope (`load_submitted_envelope`)!
    let advisory_options = ModelRequestOptions::new().with_service_tier(ServiceTier::Fast);
    let mut coord = SessionCoordinator::builder(
        base_config(26),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_model_request_options(advisory_options.clone())
    .unwrap()
    .create_session()
    .await
    .unwrap();

    let summary = coord.run_turn("use fast tier").await.unwrap();
    assert_eq!(summary.final_text, "tier accepted");

    let journal = store.load_journal(SessionId::new(26)).await.unwrap();
    let dispatch_entry = journal
        .iter()
        .find(|entry| entry.payload_json["kind"] == json!("provider_turn"))
        .unwrap();
    let effect_id = dispatch_entry.effect_id.unwrap();
    let loaded_envelope = coord
        .load_submitted_envelope(effect_id)
        .await
        .unwrap()
        .expect("stored envelope must rebuild");
    assert_eq!(loaded_envelope.options, advisory_options);

    // 2. Non-empty sampling options are rejected fail-closed by providers that do not override
    //    `stream_turn_with_options`, proving the coordinator routes through `stream_turn_with_options`!
    let sampling_options = ModelRequestOptions::new()
        .with_sampling(SamplingParams::default().with_temperature(0.2).unwrap())
        .unwrap();
    coord.set_model_request_options(sampling_options).unwrap();
    let rejected = coord
        .run_turn("request unsupported temperature")
        .await
        .expect_err("default stream_turn_with_options must reject unsupported sampling");
    assert!(matches!(
        rejected,
        RuntimeError::Sdk(SdkError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn checkpoints_can_be_moved_and_deleted_after_rewind() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("ckpt-move-del");
    provider.push_text("answer one");
    provider.push_text("answer two");
    provider.push_text("answer three");

    let mut coord = SessionCoordinator::builder(
        base_config(27),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();

    coord.run_turn("first").await.unwrap();
    coord.create_checkpoint("alpha").await.unwrap();
    coord.run_turn("second").await.unwrap();

    coord.rewind_to_checkpoint("alpha").await.unwrap();
    coord.run_turn("new work after rewind").await.unwrap();
    let tip_entry = coord.transcript().last().unwrap().entry_id;

    // `alpha` was copied to the rewound branch; moving it to the new tip succeeds!
    let moved = coord.move_checkpoint("alpha", tip_entry).await.unwrap();
    assert_eq!(moved.entry_id, tip_entry);
    assert_eq!(
        coord.list_checkpoints().await.unwrap()[0].entry_id,
        tip_entry
    );

    // Deleting `alpha` removes it cleanly so creating `alpha` again succeeds!
    assert!(coord.delete_checkpoint("alpha").await.unwrap());
    assert!(!coord.delete_checkpoint("alpha").await.unwrap());
    let recreated = coord.create_checkpoint("alpha").await.unwrap();
    assert_eq!(recreated.entry_id, tip_entry);
}

/// A session with two answered prompts, and `hook` before every compaction.
async fn session_with_hook(
    session_id: u64,
    policy: CompactionPolicyConfig,
    hook: Arc<dyn HandoffCompactionHook>,
) -> SessionCoordinator {
    let provider = ScriptedProvider::new("session-with-hook");
    provider.push_text("one");
    provider.push_text("two");
    let mut coord = SessionCoordinator::builder(
        base_config(session_id),
        SqliteSessionStore::open_in_memory().unwrap(),
        provider as Arc<dyn Provider>,
    )
    .with_compaction_policy(policy)
    .unwrap()
    .with_handoff_compaction_hook(hook)
    .create_session()
    .await
    .unwrap();
    coord.run_turn("alpha").await.unwrap();
    coord.run_turn("beta").await.unwrap();
    coord
}

#[tokio::test]
async fn a_dropped_overflow_recovery_does_not_allow_manual_compaction() {
    let policy = CompactionPolicyConfig {
        allow_manual_below_hysteresis: false,
        ..CompactionPolicyConfig::default()
    };
    let mut coord = session_with_hook(50, policy, Arc::new(HangingCompactionHook)).await;

    let recovery = coord.compact_on_overflow(50_000, None);
    tokio::time::timeout(Duration::from_millis(25), recovery)
        .await
        .expect_err("the hook never answers");

    // A compaction that the policy allows would hang in the hook as well.
    let manual = coord.compact_session_with_options(CompactionRequest::local_handoff(50_000));
    let refused = tokio::time::timeout(Duration::from_secs(5), manual)
        .await
        .expect("the policy forbids this compaction")
        .unwrap();
    assert_eq!(refused.stage_applied, 0);
}

#[tokio::test]
async fn a_blank_local_summary_is_replaced_by_one_that_names_the_dropped_messages() {
    let hook = Arc::new(TestCompactionHook {
        decision: HandoffCompactionDecision::Accept,
        seen_modes: Mutex::new(Vec::new()),
    });
    let mut coord = session_with_hook(51, CompactionPolicyConfig::default(), hook).await;
    let blank = OversizedSummarizer {
        summary: " \n ".to_owned(),
        seen_budgets: Mutex::new(Vec::new()),
    };

    let compacted = coord
        .compact_session_with_summarizer(CompactionRequest::handoff(50_000), &blank)
        .await
        .unwrap();
    assert_eq!(blank.seen_budgets.lock().unwrap().len(), 1);
    assert_ne!(compacted.summary_text.unwrap().trim(), "");
    let projection = coord.active_compacted_transcript().unwrap();
    assert!(
        matches!(&projection[0].content[0], ContentBlock::Text { text } if !text.trim().is_empty()),
        "{projection:?}"
    );
}

#[test]
fn a_low_threshold_ratio_that_is_valid_is_used_as_it_is() {
    let policy = CompactionPolicyConfig {
        threshold_ratio: 0.01,
        reserve_tokens: 0,
        ..CompactionPolicyConfig::default()
    };
    policy.validate().unwrap();
    assert_eq!(policy.effective_trigger_tokens(100_000), 1_000);
}
