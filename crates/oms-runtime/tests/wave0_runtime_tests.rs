//! Wave 0 (`[P0-08, P0-09]`) runtime integration tests covering:
//! - Real LLM `ProviderCompactionSummarizer` (Soft & Handoff modes + focus + secret redaction)
//! - Deterministic offline `LocalHandoffSummarizer` JSON/Markdown continuation artifacts
//! - `HandoffCompactionHook` (`Accept`, `ReplaceSummary` with redaction, `Abort` veto)
//! - Manual compaction honoring `allow_manual_below_hysteresis`
//! - Automatic pre-turn, mid-turn tool-loop (exchange-atomic), and post-turn compaction
//! - Context-overflow recovery (`compact_on_overflow` + automatic pre-delta recovery)
//! - Verus-verified `RetryController` + `RetryFallbackChain` (pre-delta retry, ordered fallback,
//!   strict no-retry after delta emitted)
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
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, BranchId, CompactionMode, ContentBlock, EngineId, ExecutionOwner,
    LogicalCallId, MountMode, ProjectionConstraints, ProviderCallId, ProviderEvent,
    ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult, SchedulingClass, SessionId,
    SpeculationClass, TokenUsage, ToolCallSpec, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_provider_support::RetryPolicy;
use oms_runtime::{
    AutoApproveTrustedChannel, CompactionPolicyConfig, CompactionRequest, FallbackTarget,
    HandoffCompactionContext, HandoffCompactionDecision, HandoffCompactionHook,
    ProviderCompactionSummarizer, RetryDelayMode, RetryFallbackChain, RuntimeError,
    SessionCoordinator, SessionCoordinatorConfig, ToolRegistry,
};
use oms_sdk::{Provider, SdkError, SessionStore, Tool, ToolExecutionContext};
use oms_security_runtime::{ProtectedSecret, StreamingLiteralRedactor};
use oms_storage_sqlite::SqliteSessionStore;
use serde_json::json;
use tokio::sync::mpsc;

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
        ProviderCompactionSummarizer::new(
            Arc::clone(&summary_provider) as Arc<dyn Provider>,
            base_config(1).authorization_domain,
        )
        .with_model_override("summary-model")
        .with_redactor(redactor.clone()),
    );

    let mut coord = SessionCoordinator::builder(
        base_config(1),
        store.clone(),
        Arc::clone(&main_provider) as Arc<dyn Provider>,
    )
    .with_redactor(redactor)
    .with_compaction_summarizer(summarizer)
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
    // Next step after tool result: first attempt reports context overflow pre-delta, second succeeds!
    provider.push_error_pre_delta(SdkError::InvalidArgument(
        "context_length_exceeded: prompt exceeds maximum context length".to_owned(),
    ));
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
    };

    let mut coord = SessionCoordinator::builder(
        base_config(4),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_tools(tools)
    .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
    .with_compaction_policy(policy)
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
    primary.push_error_pre_delta(SdkError::Internal(
        "HTTP 503 service unavailable".to_owned(),
    ));
    primary.push_error_pre_delta(SdkError::TimedOut("upstream timed out".to_owned()));
    fallback.push_text("answered by fallback model");

    // Second turn: primary emits a partial TextDelta THEN errors -> MUST NOT retry or fall back (`R9`/`R13`)!
    primary.push_error_after_delta(
        "partial visible output",
        SdkError::TimedOut("mid-stream disconnect".to_owned()),
    );

    let chain = RetryFallbackChain::new(RetryPolicy::default().with_max_attempts(2))
        .with_fallback(FallbackTarget::new(
            "fallback-model-v2",
            Arc::clone(&fallback) as Arc<dyn Provider>,
        ))
        .unwrap()
        .with_delay_mode(RetryDelayMode::NoDelay);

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
