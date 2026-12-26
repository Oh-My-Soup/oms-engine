//! Integration tests covering turn recovery (`TurnRecoveryPolicy`, `retry_last_turn`,
//! stream-stall timeouts, `ThinkingLoopDetector`, `StreamMarkupHealer`), idle/speculative
//! compaction (`IdleCompactionGate`, `SpeculativeCompactionHandle`), compaction-surviving
//! `/notes` (`SessionNotesStore`), and runtime-remembered session approvals
//! (`SessionApprovalMemory`).

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, BranchId, CapabilitySpec, CompactionMode,
    ContentBlock, EngineEvent, EngineId, ExecutionContextScope, ExecutionOwner, LogicalCallId,
    MountMode, PolicyEpoch, ProjectionConstraints, ProviderCallId, ProviderEvent,
    ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult, ResourceHandleId,
    SchedulingClass, SessionId, SessionNote, SessionNoteId, SpeculationClass, TokenUsage,
    ToolCallSpec, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_memory_local::LocalMemorySystem;
use oms_provider_support::{stream_heal::StreamHealConfig, thinking_loop::ThinkingLoopConfig};
use oms_runtime::{
    ApprovalPolicyConfig, CompactionPolicyConfig, CompactionRequest, DEFAULT_EMPTY_STOP_NUDGE,
    DEFAULT_STREAM_STALL_NUDGE, IdleCompactionGate, RuntimeError, SessionCoordinator,
    SessionCoordinatorConfig, ToolRegistry, TurnRecoveryPolicy,
};
use oms_sdk::{Provider, SdkError, Tool, ToolExecutionContext, TrustedApprovalChannel};
use oms_security_runtime::{LiveEpochFence, ProtectedSecret, StreamingLiteralRedactor};
use oms_storage_sqlite::SqliteSessionStore;
use serde_json::json;
use tokio::sync::{broadcast, mpsc};

enum ScriptedStep {
    Text {
        streamed_deltas: Vec<String>,
        final_blocks: Vec<ContentBlock>,
        finish_reason: ProviderFinishReason,
    },
    ToolCall {
        call_id: u64,
        tool_name: String,
        arguments: serde_json::Value,
    },
    HangForever,
    DelayedThenText {
        delay: Duration,
        text: String,
    },
    PartialTextThenHang {
        prefix: String,
    },
    FailWith(SdkError),
    RunawayThinkingThenHang {
        thinking_chunks: Vec<String>,
    },
    NonStreamingRunawayThinking {
        reasoning: String,
    },
}

struct MockProvider {
    steps: Mutex<VecDeque<ScriptedStep>>,
    plans: Mutex<Vec<ProviderRequestPlan>>,
}

impl MockProvider {
    fn new(steps: Vec<ScriptedStep>) -> Arc<Self> {
        Arc::new(Self {
            steps: Mutex::new(steps.into()),
            plans: Mutex::new(Vec::new()),
        })
    }

    fn plans(&self) -> Vec<ProviderRequestPlan> {
        self.plans.lock().unwrap().clone()
    }
}

#[async_trait]
impl Provider for MockProvider {
    fn provider_id(&self) -> &'static str {
        "mock-recovery-provider"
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
        let step = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted provider step available");

        match step {
            ScriptedStep::Text {
                streamed_deltas,
                final_blocks,
                finish_reason,
            } => {
                let _ = event_tx
                    .send(ProviderEvent::RequestAcknowledged {
                        response_id: Some("resp-text".to_owned()),
                        acknowledged_at_unix_ms: 1_750_000_000_000,
                    })
                    .await;
                for delta in streamed_deltas {
                    let _ = event_tx.send(ProviderEvent::TextDelta { delta }).await;
                }
                Ok(ProviderTurnResult {
                    response_id: Some("resp-text".to_owned()),
                    assistant_content: final_blocks,
                    tool_calls: Vec::new(),
                    finish_reason,
                    usage: TokenUsage {
                        input_tokens: 180,
                        output_tokens: 45,
                        cached_input_tokens: 0,
                        reasoning_tokens: 0,
                    },
                    replay_attachments: Vec::new(),
                    continuation: None,
                })
            }
            ScriptedStep::ToolCall {
                call_id,
                tool_name,
                arguments,
            } => {
                let spec = ToolCallSpec {
                    logical_call_id: LogicalCallId::new(call_id),
                    provider_call_id: Some(ProviderCallId::new(format!("call_{call_id}")).unwrap()),
                    provider_item_id: None,
                    execution_owner: ExecutionOwner::Host,
                    tool_name,
                    arguments_json: arguments,
                };
                Ok(ProviderTurnResult {
                    response_id: Some(format!("resp-tool-{call_id}")),
                    assistant_content: vec![ContentBlock::ToolCall(spec.clone())],
                    tool_calls: vec![spec],
                    finish_reason: ProviderFinishReason::ToolCalls,
                    usage: TokenUsage {
                        input_tokens: 140,
                        output_tokens: 30,
                        cached_input_tokens: 0,
                        reasoning_tokens: 0,
                    },
                    replay_attachments: Vec::new(),
                    continuation: None,
                })
            }
            ScriptedStep::HangForever => std::future::pending().await,
            ScriptedStep::DelayedThenText { delay, text } => {
                tokio::time::sleep(delay).await;
                let _ = event_tx
                    .send(ProviderEvent::TextDelta {
                        delta: text.clone(),
                    })
                    .await;
                Ok(ProviderTurnResult {
                    response_id: Some("resp-delayed".to_owned()),
                    assistant_content: vec![ContentBlock::Text { text }],
                    tool_calls: Vec::new(),
                    finish_reason: ProviderFinishReason::Stop,
                    usage: TokenUsage {
                        input_tokens: 60,
                        output_tokens: 15,
                        cached_input_tokens: 0,
                        reasoning_tokens: 0,
                    },
                    replay_attachments: Vec::new(),
                    continuation: None,
                })
            }
            ScriptedStep::PartialTextThenHang { prefix } => {
                let _ = event_tx
                    .send(ProviderEvent::TextDelta { delta: prefix })
                    .await;
                std::future::pending().await
            }
            ScriptedStep::FailWith(err) => Err(err),
            ScriptedStep::RunawayThinkingThenHang { thinking_chunks } => {
                for chunk in thinking_chunks {
                    let _ = event_tx
                        .send(ProviderEvent::ReasoningDelta { delta: chunk })
                        .await;
                }
                std::future::pending().await
            }
            ScriptedStep::NonStreamingRunawayThinking { reasoning } => Ok(ProviderTurnResult {
                response_id: Some("resp-nonstream-loop".to_owned()),
                assistant_content: vec![
                    ContentBlock::Reasoning {
                        text: reasoning,
                        signature: None,
                    },
                    ContentBlock::Text {
                        text: "stuck".to_owned(),
                    },
                ],
                tool_calls: Vec::new(),
                finish_reason: ProviderFinishReason::Stop,
                usage: TokenUsage {
                    input_tokens: 120,
                    output_tokens: 40,
                    cached_input_tokens: 0,
                    reasoning_tokens: 40,
                },
                replay_attachments: Vec::new(),
                continuation: None,
            }),
        }
    }
}

fn plain_text_step(text: &str) -> ScriptedStep {
    ScriptedStep::Text {
        streamed_deltas: vec![text.to_owned()],
        final_blocks: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        finish_reason: ProviderFinishReason::Stop,
    }
}

fn empty_stop_step() -> ScriptedStep {
    ScriptedStep::Text {
        streamed_deltas: Vec::new(),
        final_blocks: Vec::new(),
        finish_reason: ProviderFinishReason::Stop,
    }
}

fn drain_events(rx: &mut broadcast::Receiver<EngineEvent>) -> Vec<EngineEvent> {
    let mut events = Vec::new();
    while let Ok(event) = rx.try_recv() {
        events.push(event);
    }
    events
}

struct WorkspaceWriteTool;

#[async_trait]
impl Tool for WorkspaceWriteTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "workspace_write".to_owned(),
            description: "Writes text to a workspace-relative path".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "body": { "type": "string" }
                },
                "required": ["path", "body"]
            }),
            scheduling_class: SchedulingClass::Write,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace").unwrap(),
                subpath: None,
                max_write_bytes: Some(64 * 1024),
            }],
            conflict_footprint: None,
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let path = invocation
            .arguments_json
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("wrote {path}"),
            }],
            details_json: json!({ "path": path }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

struct CountingScopeApprovalChannel {
    prompt_count: AtomicUsize,
}

impl CountingScopeApprovalChannel {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            prompt_count: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.prompt_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl TrustedApprovalChannel for CountingScopeApprovalChannel {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        self.prompt_count.fetch_add(1, Ordering::SeqCst);
        Ok(ApprovalDecision::ApprovedForScope {
            scope: ExecutionContextScope::Session {
                session_id: req.binding.session_id,
                branch_id: req.binding.branch_id,
            },
            binding: req.binding,
            decided_at_unix_ms: 1_750_000_000_100,
        })
    }
}

#[tokio::test]
async fn explicit_retry_last_turn_replays_last_user_prompt_and_fails_on_empty_session() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = MockProvider::new(vec![
        plain_text_step("first attempt answer"),
        plain_text_step("retried improved answer"),
    ]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(10),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .create_session()
            .await
            .unwrap();

    // Empty session fails closed.
    let err = coord.retry_last_turn().await.unwrap_err();
    assert!(matches!(err, RuntimeError::InvalidArgument(_)));

    let first = coord.run_turn("explain ownership lifetimes").await.unwrap();
    assert_eq!(first.final_text, "first attempt answer");

    let retried = coord.retry_last_turn().await.unwrap();
    assert_eq!(retried.final_text, "retried improved answer");

    let plans = provider.plans();
    assert_eq!(plans.len(), 2);
    let last_msg = plans[1].messages.last().unwrap();
    assert_eq!(
        last_msg.content,
        vec![ContentBlock::Text {
            text: "explain ownership lifetimes".to_owned()
        }]
    );
}

#[tokio::test]
async fn empty_stop_recovery_nudges_within_bounded_budget_and_succeeds() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (event_tx, mut event_rx) = broadcast::channel(64);
    let provider = MockProvider::new(vec![
        empty_stop_step(),
        plain_text_step("Recovered non-empty answer"),
        empty_stop_step(),
        empty_stop_step(),
    ]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(11),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_event_sender(event_tx)
            .with_turn_recovery_policy(TurnRecoveryPolicy::disabled().with_empty_stop_retries(1))
            .create_session()
            .await
            .unwrap();

    // Turn 1: empty stop on attempt 1 -> nudged recovery -> succeeds on attempt 2.
    let summary = coord.run_turn("summarize logs").await.unwrap();
    assert_eq!(summary.final_text, "Recovered non-empty answer");

    let plans = provider.plans();
    assert_eq!(plans.len(), 2);
    let retry_tail = plans[1].messages.last().unwrap();
    assert_eq!(
        retry_tail.content,
        vec![ContentBlock::Text {
            text: DEFAULT_EMPTY_STOP_NUDGE.to_owned()
        }]
    );
    // Ephemeral recovery nudge must NOT pollute canonical transcript!
    assert!(coord.transcript().iter().all(|msg| {
        !msg.content.iter().any(|block| match block {
            ContentBlock::Text { text } => text == DEFAULT_EMPTY_STOP_NUDGE,
            _ => false,
        })
    }));

    let events = drain_events(&mut event_rx);
    assert!(events.iter().any(|ev| matches!(
        ev,
        EngineEvent::Warning { code, .. } if code == "EMPTY_STOP_RECOVERY"
    )));

    // Turn 2: budget exhaustion (1 retry allowed) terminates after 2 attempts without looping.
    let exhausted = coord.run_turn("still empty").await.unwrap();
    assert_eq!(exhausted.final_text, "");
    assert_eq!(provider.plans().len(), 4);
}

#[tokio::test]
async fn stream_stall_timeout_cancels_hung_stream_and_recovers_within_budget() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (event_tx, mut event_rx) = broadcast::channel(64);
    let provider = MockProvider::new(vec![
        ScriptedStep::HangForever,
        plain_text_step("Recovered after stall"),
    ]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(12),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_event_sender(event_tx)
            .with_turn_recovery_policy(
                TurnRecoveryPolicy::disabled()
                    .with_first_event_timeout(Some(Duration::from_millis(80)))
                    .with_stream_stall_timeout(Some(Duration::from_millis(80)))
                    .with_stream_stall_retries(1),
            )
            .create_session()
            .await
            .unwrap();

    let summary = coord.run_turn("stream long output").await.unwrap();
    assert_eq!(summary.final_text, "Recovered after stall");

    let plans = provider.plans();
    assert_eq!(plans.len(), 2);
    assert_eq!(
        plans[1].messages.last().unwrap().content,
        vec![ContentBlock::Text {
            text: DEFAULT_STREAM_STALL_NUDGE.to_owned()
        }]
    );

    let events = drain_events(&mut event_rx);
    assert!(events.iter().any(|ev| matches!(
        ev,
        EngineEvent::Warning { code, .. } if code == "STREAM_STALL_DETECTED"
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        EngineEvent::Warning { code, .. } if code == "STREAM_STALL_RECOVERY"
    )));
}

#[tokio::test]
async fn thinking_loop_detector_interrupts_runaway_reasoning_and_recovers_pre_delta_only() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (event_tx, mut event_rx) = broadcast::channel(64);
    let repeated_unit = "Wait let me double-check the exact same line again. ";
    let loop_chunks: Vec<String> = (0..12).map(|_| repeated_unit.to_owned()).collect();
    let non_streaming_loop = loop_chunks.concat();
    let provider = MockProvider::new(vec![
        // Turn 1: non-streaming runaway reasoning (pre-delta!) -> nudged recovery succeeds!
        ScriptedStep::NonStreamingRunawayThinking {
            reasoning: non_streaming_loop,
        },
        plain_text_step("Direct final answer"),
        // Turn 2: streaming runaway reasoning (already emitted deltas!) -> aborts & fails closed
        // without violating R9/R13 by retrying post-delta!
        ScriptedStep::RunawayThinkingThenHang {
            thinking_chunks: loop_chunks,
        },
    ]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(13),
        BranchId::new(1),
        "deepseek-reasoner",
    );
    let detector_cfg = ThinkingLoopConfig::new()
        .with_short_cycle_thresholds(60, 4, 120)
        .with_exact_check_stride_bytes(16);
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_event_sender(event_tx)
            .with_turn_recovery_policy(
                TurnRecoveryPolicy::disabled()
                    .with_thinking_loop_config(Some(detector_cfg))
                    .with_thinking_loop_retries(1),
            )
            .create_session()
            .await
            .unwrap();

    let summary = coord.run_turn("solve carefully").await.unwrap();
    assert_eq!(summary.final_text, "Direct final answer");
    assert_eq!(provider.plans().len(), 2);

    let events = drain_events(&mut event_rx);
    assert!(events.iter().any(|ev| matches!(
        ev,
        EngineEvent::Warning { code, .. } if code == "THINKING_LOOP_RECOVERY"
    )));

    // Streaming post-delta runaway loop MUST abort and return Err without issuing a 2nd attempt.
    let post_delta_err = coord.run_turn("stream runaway").await;
    assert!(post_delta_err.is_err());
    assert_eq!(provider.plans().len(), 3);
    let events2 = drain_events(&mut event_rx);
    assert!(events2.iter().any(|ev| matches!(
        ev,
        EngineEvent::Warning { code, .. } if code == "THINKING_LOOP_DETECTED"
    )));
}

#[tokio::test]
async fn stream_markup_healer_strips_leaked_dsml_and_harmony_and_routes_think_blocks() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (event_tx, mut event_rx) = broadcast::channel(64);
    let leaked_payload = "<think>private chain of thought</think><|start|>assistant<|channel|>final<|message|>Clean visible answer<｜DSML｜function_calls><｜DSML｜invoke name=\"bash\"></｜DSML｜invoke></｜DSML｜function_calls>";
    // Split mid-tag to test streaming holdback healing as well.
    let split_deltas = vec![
        "<thi".to_owned(),
        "nk>private chain of thought</th".to_owned(),
        "ink><|start|>assistant<|channel|>final<|message|>Clean ".to_owned(),
        "visible answer<｜DSML｜function_calls><｜DSML｜invoke name=\"bash\"></｜DSML｜invoke></｜DSML｜function_calls>".to_owned(),
    ];
    let provider = MockProvider::new(vec![ScriptedStep::Text {
        streamed_deltas: split_deltas,
        final_blocks: vec![ContentBlock::Text {
            text: leaked_payload.to_owned(),
        }],
        finish_reason: ProviderFinishReason::Stop,
    }]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(14),
        BranchId::new(1),
        "deepseek-r1",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_event_sender(event_tx)
            .with_turn_recovery_policy(
                TurnRecoveryPolicy::disabled()
                    .with_stream_heal_config(Some(StreamHealConfig::default())),
            )
            .create_session()
            .await
            .unwrap();

    let summary = coord.run_turn("answer cleanly").await.unwrap();
    assert_eq!(summary.final_text, "Clean visible answer");
    assert!(!summary.final_text.contains("<think>"));
    assert!(!summary.final_text.contains("DSML"));
    assert!(!summary.final_text.contains("<|start|>"));

    let events = drain_events(&mut event_rx);
    let streamed_text: String = events
        .iter()
        .filter_map(|ev| match ev {
            EngineEvent::AssistantTextDelta { delta, .. } => Some(delta.as_str()),
            _ => None,
        })
        .collect();
    let streamed_reasoning: String = events
        .iter()
        .filter_map(|ev| match ev {
            EngineEvent::AssistantReasoningDelta { delta, .. } => Some(delta.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(streamed_text, "Clean visible answer");
    assert_eq!(streamed_reasoning, "private chain of thought");

    let assistant_msg = coord.transcript().last().unwrap();
    assert!(assistant_msg.content.iter().any(|block| matches!(
        block,
        ContentBlock::Reasoning { text, .. } if text == "private chain of thought"
    )));
}

#[tokio::test]
async fn idle_compaction_gate_respects_warm_prefix_window_and_speculative_handle_invalidates_on_new_turn()
 {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = MockProvider::new(vec![
        plain_text_step(&"alpha details ".repeat(35)),
        plain_text_step(&"beta details ".repeat(35)),
        plain_text_step(&"gamma details ".repeat(35)),
        plain_text_step(&"delta details ".repeat(35)),
        plain_text_step(&"epsilon details ".repeat(35)),
        plain_text_step(&"zeta details ".repeat(35)),
        plain_text_step(&"eta details ".repeat(35)),
    ]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(15),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let compaction_policy = CompactionPolicyConfig {
        allow_manual_below_hysteresis: true,
        ..CompactionPolicyConfig::default()
    };

    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_compaction_policy(compaction_policy)
            .unwrap()
            .with_idle_compaction_gate(IdleCompactionGate::new(60_000, 10))
            .create_session()
            .await
            .unwrap();

    coord.run_turn("first topic").await.unwrap();
    coord.run_turn("second topic").await.unwrap();
    coord.run_turn("third topic").await.unwrap();
    coord.run_turn("fourth topic").await.unwrap();

    // Immediately after turn activity, warm-prefix window has not elapsed -> no-op.
    let now_approx = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    assert!(
        coord
            .maybe_idle_compact(now_approx.saturating_add(5_000), 450)
            .await
            .unwrap()
            .is_none()
    );

    // After warm-prefix idle window expires, idle compaction runs once and suppresses repeat runs
    // on the same revision.
    let idle_result = coord
        .maybe_idle_compact(now_approx.saturating_add(120_000), 450)
        .await
        .unwrap();
    assert!(idle_result.is_some());
    assert!(
        coord
            .maybe_idle_compact(now_approx.saturating_add(240_000), 450)
            .await
            .unwrap()
            .is_none()
    );

    // Launch speculative compaction on fresh turns and verify valid apply.
    coord.run_turn("fifth topic").await.unwrap();
    coord.run_turn("sixth topic").await.unwrap();
    let valid_handle = coord
        .start_speculative_compaction(CompactionRequest {
            context_limit_tokens: 4_000,
            mode: CompactionMode::LocalHandoff,
            focus: Some("preserve topic history".to_owned()),
            force_below_hysteresis: true,
        })
        .await
        .unwrap()
        .expect("non-empty history produces speculative handle");
    let applied = coord
        .apply_speculative_compaction(valid_handle)
        .await
        .unwrap();
    assert!(applied.is_some());

    // Launch another speculative handle, then advance transcript -> handle must invalidate!
    let stale_handle = coord
        .start_speculative_compaction(CompactionRequest {
            context_limit_tokens: 4_000,
            mode: CompactionMode::LocalHandoff,
            focus: None,
            force_below_hysteresis: true,
        })
        .await
        .unwrap()
        .expect("speculative handle created");
    coord
        .run_turn("seventh topic advances revision")
        .await
        .unwrap();
    let live_fence = coord.current_speculative_fence().unwrap();
    assert!(!stale_handle.is_valid_for(&live_fence));
    let skipped = coord
        .apply_speculative_compaction(stale_handle)
        .await
        .unwrap();
    assert!(skipped.is_none());
}

#[tokio::test]
async fn session_notes_survive_compaction_redact_secrets_and_inject_into_provider_plan() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let local_memory = Arc::new(LocalMemorySystem::open_in_memory().unwrap());
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "secret-api-key",
        b"sk-live-supersecret99999".to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();
    let provider = MockProvider::new(vec![
        plain_text_step(&"long response body ".repeat(60)),
        plain_text_step("post compaction response"),
        plain_text_step("post clear response"),
    ]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(16),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let compaction_policy = CompactionPolicyConfig {
        allow_manual_below_hysteresis: true,
        ..CompactionPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        cfg,
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_local_memory(local_memory)
    .with_redactor(redactor)
    .with_compaction_policy(compaction_policy)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    let note_id = SessionNoteId::new("build-rule").unwrap();
    let saved = coord
        .add_session_note(SessionNote {
            id: note_id.clone(),
            body: "Always run cargo test; never leak sk-live-supersecret99999 or Bearer secret_token_abcdef".to_owned(),
            created_at_unix_ms: 1_750_000_000_000,
            pinned: true,
        })
        .await
        .unwrap();
    assert!(!saved.body.contains("sk-live-supersecret99999"));
    assert!(!saved.body.contains("secret_token_abcdef"));
    assert!(saved.body.contains("Always run cargo test"));

    // Turn 1 sees the session notes contribution even with LocalMemorySystem as contribution loader.
    coord.run_turn("start work").await.unwrap();
    let plan1 = &provider.plans()[0];
    let notes_receipt_1 = plan1
        .rendered_contributions
        .iter()
        .find(|receipt| receipt.ordering_key.contains("session_notes:"))
        .expect("turn 1 provider plan includes session_notes contribution");
    let notes_bytes = store
        .load_receipt_content(&notes_receipt_1.injection_id, SessionId::new(16))
        .unwrap();
    let notes_text = String::from_utf8(notes_bytes).unwrap();
    assert!(notes_text.contains("Always run cargo test"));
    assert!(!notes_text.contains("sk-live-supersecret99999"));

    // Force compaction and verify notes persist AND are still injected into Turn 2.
    let _compacted = coord
        .compact_session_with_options(CompactionRequest {
            context_limit_tokens: 4_000,
            mode: CompactionMode::LocalHandoff,
            focus: None,
            force_below_hysteresis: true,
        })
        .await
        .unwrap();
    assert_eq!(coord.list_session_notes().unwrap().len(), 1);

    coord.run_turn("continue after compaction").await.unwrap();
    let plan2 = &provider.plans()[1];
    assert!(
        plan2
            .rendered_contributions
            .iter()
            .any(|receipt| receipt.ordering_key.contains("session_notes:")),
        "session notes must survive compaction and be injected into subsequent turns"
    );

    // Clear notes and confirm Turn 3 omits session_notes.
    assert!(coord.remove_session_note(&note_id).await.unwrap());
    assert_eq!(coord.clear_session_notes().await.unwrap(), 0);
    coord.run_turn("after notes cleared").await.unwrap();
    let plan3 = &provider.plans()[2];
    assert!(
        !plan3
            .rendered_contributions
            .iter()
            .any(|receipt| receipt.ordering_key.contains("session_notes:"))
    );
}

struct IsolatedWorkspaceWriteTool;

#[async_trait]
impl Tool for IsolatedWorkspaceWriteTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "isolated_workspace_write".to_owned(),
            description: "Writes text to an isolated workspace path".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "body": { "type": "string" }
                },
                "required": ["path", "body"]
            }),
            scheduling_class: SchedulingClass::Write,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::Isolated,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace").unwrap(),
                subpath: None,
                max_write_bytes: Some(64 * 1024),
            }],
            conflict_footprint: None,
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let path = invocation
            .arguments_json
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("wrote isolated {path}"),
            }],
            details_json: json!({ "path": path }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

#[tokio::test]
async fn session_approval_memory_reuses_cacheable_scope_approval_but_never_bypasses_denials_restricted_paths_or_epoch_bumps()
 {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let epochs = LiveEpochFence::initial();
    let channel = CountingScopeApprovalChannel::new();

    let mut tools = ToolRegistry::new();
    tools
        .register_static(Arc::new(IsolatedWorkspaceWriteTool))
        .unwrap();

    let provider = MockProvider::new(vec![
        // Turn 1: first call -> prompts & remembers (`S`).
        ScriptedStep::ToolCall {
            call_id: 1,
            tool_name: "isolated_workspace_write".to_owned(),
            arguments: json!({ "path": "notes/a.txt", "body": "v1" }),
        },
        plain_text_step("turn 1 done"),
        // Turn 2: identical capability + path + arguments fingerprint -> reuses remembered approval.
        ScriptedStep::ToolCall {
            call_id: 2,
            tool_name: "isolated_workspace_write".to_owned(),
            arguments: json!({ "path": "notes/a.txt", "body": "v1" }),
        },
        plain_text_step("turn 2 done"),
        // Turn 3: after policy epoch bump -> must prompt again!
        ScriptedStep::ToolCall {
            call_id: 3,
            tool_name: "isolated_workspace_write".to_owned(),
            arguments: json!({ "path": "notes/a.txt", "body": "v1" }),
        },
        plain_text_step("turn 3 done"),
        // Turn 4: after forget_all_session_approvals -> must prompt again!
        ScriptedStep::ToolCall {
            call_id: 4,
            tool_name: "isolated_workspace_write".to_owned(),
            arguments: json!({ "path": "notes/a.txt", "body": "v1" }),
        },
        plain_text_step("turn 4 done"),
        // Turn 5 & 6: restricted `.ssh` path (`cacheable == false`) -> prompts EVERY time!
        ScriptedStep::ToolCall {
            call_id: 5,
            tool_name: "isolated_workspace_write".to_owned(),
            arguments: json!({ "path": ".ssh/config", "body": "host a" }),
        },
        plain_text_step("turn 5 done"),
        ScriptedStep::ToolCall {
            call_id: 6,
            tool_name: "isolated_workspace_write".to_owned(),
            arguments: json!({ "path": ".ssh/config", "body": "host a" }),
        },
        plain_text_step("turn 6 done"),
    ]);

    let mut cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(17),
        BranchId::new(1),
        "gpt-5-mini",
    );
    cfg.approval_policy = ApprovalPolicyConfig {
        restricted_paths: vec![".ssh".to_owned()],
        ..ApprovalPolicyConfig::default()
    };

    let mut coord = SessionCoordinator::builder(
        cfg,
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_epochs(epochs.clone())
    .with_tools(tools)
    .with_approval_channel(Arc::clone(&channel) as Arc<dyn TrustedApprovalChannel>)
    .create_session()
    .await
    .unwrap();

    coord.run_turn("write v1").await.unwrap();
    assert_eq!(channel.count(), 1);

    // Same capability fingerprint in same session & epoch -> cached!
    coord.run_turn("write v2").await.unwrap();
    assert_eq!(channel.count(), 1);

    // Bump policy epoch -> invalidates remembered approval!
    epochs.advance_policy(PolicyEpoch::new(2));
    coord.run_turn("write v3").await.unwrap();
    assert_eq!(channel.count(), 2);

    // Forget all session approvals -> forces fresh prompt!
    assert_eq!(coord.forget_all_session_approvals(), 1);
    coord.run_turn("write v4").await.unwrap();
    assert_eq!(channel.count(), 3);

    // Restricted folder security floor (`cacheable == false`) -> NEVER cached!
    coord.run_turn("write ssh 1").await.unwrap();
    assert_eq!(channel.count(), 4);
    coord.run_turn("write ssh 2").await.unwrap();
    assert_eq!(channel.count(), 5);

    // Explicit ToolDeny NEVER bypassed even if capability fingerprint is pre-seeded in memory!
    let deny_store = SqliteSessionStore::open_in_memory().unwrap();
    let deny_channel = CountingScopeApprovalChannel::new();
    let mut deny_tools = ToolRegistry::new();
    deny_tools
        .register_static(Arc::new(WorkspaceWriteTool))
        .unwrap();
    let deny_provider = MockProvider::new(vec![
        ScriptedStep::ToolCall {
            call_id: 1,
            tool_name: "workspace_write".to_owned(),
            arguments: json!({ "path": "notes/a.txt", "body": "blocked" }),
        },
        plain_text_step("handled denial"),
    ]);
    let mut denied_tools = BTreeSet::new();
    denied_tools.insert("workspace_write".to_owned());
    let mut deny_cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(18),
        BranchId::new(1),
        "gpt-5-mini",
    );
    deny_cfg.approval_policy = ApprovalPolicyConfig {
        denied_tools,
        ..ApprovalPolicyConfig::default()
    };
    let mut deny_coord = SessionCoordinator::builder(
        deny_cfg,
        deny_store,
        Arc::clone(&deny_provider) as Arc<dyn Provider>,
    )
    .with_tools(deny_tools)
    .with_approval_channel(Arc::clone(&deny_channel) as Arc<dyn TrustedApprovalChannel>)
    .create_session()
    .await
    .unwrap();

    let deny_summary = deny_coord.run_turn("attempt denied tool").await.unwrap();
    assert_eq!(deny_channel.count(), 0);
    assert_eq!(deny_summary.tool_results.len(), 1);
    assert!(matches!(
        deny_summary.tool_results[0].outcome,
        oms_contracts::ToolOutcome::Denied {
            hard_denial: true,
            ..
        }
    ));
}

struct ShellExecTool;

#[async_trait]
impl Tool for ShellExecTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "shell_exec".to_owned(),
            description: "Executes a command".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "properties": { "cmd": { "type": "string" } },
                "required": ["cmd"]
            }),
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::Effectful,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![ResourceHandleId::new("sh").unwrap()],
                allow_network: false,
            }],
            conflict_footprint: None,
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let cmd = invocation
            .arguments_json
            .get("cmd")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("ran {cmd}"),
            }],
            details_json: json!({}),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

#[tokio::test]
async fn prompt_all_and_process_spawn_never_cache_session_approvals() {
    // 1. ApprovalMode::PromptAll MUST prompt on every call even when channel returns ApprovedForScope.
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let channel = CountingScopeApprovalChannel::new();
    let mut tools = ToolRegistry::new();
    tools.register_static(Arc::new(WorkspaceWriteTool)).unwrap();
    let provider = MockProvider::new(vec![
        ScriptedStep::ToolCall {
            call_id: 1,
            tool_name: "workspace_write".to_owned(),
            arguments: json!({ "path": "notes/a.txt", "body": "1" }),
        },
        plain_text_step("done 1"),
        ScriptedStep::ToolCall {
            call_id: 2,
            tool_name: "workspace_write".to_owned(),
            arguments: json!({ "path": "notes/a.txt", "body": "2" }),
        },
        plain_text_step("done 2"),
    ]);
    let mut cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(21),
        BranchId::new(1),
        "gpt-5-mini",
    );
    cfg.approval_policy = ApprovalPolicyConfig {
        mode: oms_kernel::ApprovalMode::PromptAll,
        ..ApprovalPolicyConfig::default()
    };
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_tools(tools)
            .with_approval_channel(Arc::clone(&channel) as Arc<dyn TrustedApprovalChannel>)
            .create_session()
            .await
            .unwrap();
    coord.run_turn("first").await.unwrap();
    coord.run_turn("second").await.unwrap();
    assert_eq!(
        channel.count(),
        2,
        "PromptAll must NEVER cache session approvals"
    );

    // 2. ProcessSpawn / High / Effectful tools MUST NEVER cache under ApprovedForScope.
    let store2 = SqliteSessionStore::open_in_memory().unwrap();
    let channel2 = CountingScopeApprovalChannel::new();
    let mut tools2 = ToolRegistry::new();
    tools2.register_static(Arc::new(ShellExecTool)).unwrap();
    let provider2 = MockProvider::new(vec![
        ScriptedStep::ToolCall {
            call_id: 1,
            tool_name: "shell_exec".to_owned(),
            arguments: json!({ "cmd": "ls" }),
        },
        plain_text_step("ok 1"),
        ScriptedStep::ToolCall {
            call_id: 2,
            tool_name: "shell_exec".to_owned(),
            arguments: json!({ "cmd": "rm -rf /" }),
        },
        plain_text_step("ok 2"),
    ]);
    let cfg2 = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(22),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord2 =
        SessionCoordinator::builder(cfg2, store2, Arc::clone(&provider2) as Arc<dyn Provider>)
            .with_tools(tools2)
            .with_approval_channel(Arc::clone(&channel2) as Arc<dyn TrustedApprovalChannel>)
            .create_session()
            .await
            .unwrap();
    coord2.run_turn("run ls").await.unwrap();
    coord2.run_turn("run second cmd").await.unwrap();
    assert_eq!(
        channel2.count(),
        2,
        "ProcessSpawn/High/Effectful tools must prompt on every invocation"
    );
}

#[tokio::test]
async fn post_delta_stall_refuses_retry_and_retry_last_turn_avoids_duplicate_user_and_non_idempotent_replay()
 {
    // 1. Post-delta stream stall MUST NOT retry (R9/R13).
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = MockProvider::new(vec![
        ScriptedStep::PartialTextThenHang {
            prefix: "already streamed text".to_owned(),
        },
        plain_text_step("must never be reached"),
    ]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(23),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_turn_recovery_policy(
                TurnRecoveryPolicy::disabled()
                    .with_stream_stall_timeout(Some(Duration::from_millis(60)))
                    .with_stream_stall_retries(2),
            )
            .create_session()
            .await
            .unwrap();
    assert!(coord.run_turn("generate").await.is_err());
    assert_eq!(
        provider.plans().len(),
        1,
        "post-delta stream stall must NEVER retry"
    );

    // 2. retry_last_turn after a failed turn reuses the trailing User message (zero duplicate User rows!).
    let store2 = SqliteSessionStore::open_in_memory().unwrap();
    let provider2 = MockProvider::new(vec![
        ScriptedStep::FailWith(SdkError::Internal("temporary outage".to_owned())),
        plain_text_step("recovered cleanly"),
    ]);
    let cfg2 = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(24),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord2 =
        SessionCoordinator::builder(cfg2, store2, Arc::clone(&provider2) as Arc<dyn Provider>)
            .create_session()
            .await
            .unwrap();
    assert!(coord2.run_turn("do task").await.is_err());
    let retried = coord2.retry_last_turn().await.unwrap();
    assert_eq!(retried.final_text, "recovered cleanly");
    let user_count = coord2
        .transcript()
        .iter()
        .filter(|msg| msg.role == oms_contracts::MessageRole::User)
        .count();
    assert_eq!(
        user_count, 1,
        "retry_last_turn after failed turn must reuse trailing User message instead of duplicating it"
    );

    // 3. retry_last_turn MUST fail closed after a non-idempotent Write tool batch (R13).
    let store3 = SqliteSessionStore::open_in_memory().unwrap();
    let channel3 = CountingScopeApprovalChannel::new();
    let mut tools3 = ToolRegistry::new();
    tools3
        .register_static(Arc::new(WorkspaceWriteTool))
        .unwrap();
    let provider3 = MockProvider::new(vec![
        ScriptedStep::ToolCall {
            call_id: 1,
            tool_name: "workspace_write".to_owned(),
            arguments: json!({ "path": "notes/a.txt", "body": "mutated" }),
        },
        plain_text_step("wrote file"),
    ]);
    let cfg3 = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(25),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord3 =
        SessionCoordinator::builder(cfg3, store3, Arc::clone(&provider3) as Arc<dyn Provider>)
            .with_tools(tools3)
            .with_approval_channel(Arc::clone(&channel3) as Arc<dyn TrustedApprovalChannel>)
            .create_session()
            .await
            .unwrap();
    coord3.run_turn("write once").await.unwrap();
    assert!(
        coord3.retry_last_turn().await.is_err(),
        "retry_last_turn must refuse replaying after a non-idempotent Write tool batch"
    );
}

#[tokio::test]
async fn speculative_compaction_invalidates_on_policy_epoch_or_note_mutation_and_redacts_focus() {
    use oms_runtime::{CompactionSummarizer, CompactionSummaryOutput, CompactionSummaryRequest};
    use tokio::sync::Notify;

    struct FocusCaptureSummarizer {
        captured_focus: Mutex<Vec<Option<String>>>,
        called: Notify,
    }

    #[async_trait]
    impl CompactionSummarizer for FocusCaptureSummarizer {
        async fn summarize(
            &self,
            req: CompactionSummaryRequest,
            _cancel: oms_sdk::CancelSignal,
        ) -> Result<CompactionSummaryOutput, RuntimeError> {
            self.captured_focus.lock().unwrap().push(req.focus.clone());
            self.called.notify_one();
            Ok(CompactionSummaryOutput {
                summary_text: "verified cut summary".to_owned(),
                mode: req.mode,
                structured_artifact: None,
                usage: Some(TokenUsage::default()),
            })
        }
    }

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let epochs = LiveEpochFence::initial();
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "focus-secret",
        b"sk-focus-secret-987654321".to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();
    let summarizer = Arc::new(FocusCaptureSummarizer {
        captured_focus: Mutex::new(Vec::new()),
        called: Notify::new(),
    });
    let provider = MockProvider::new(vec![
        plain_text_step(&"topic one details ".repeat(40)),
        plain_text_step(&"topic two details ".repeat(40)),
        plain_text_step(&"topic three details ".repeat(40)),
    ]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(26),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_epochs(epochs.clone())
            .with_redactor(redactor)
            .with_compaction_policy(CompactionPolicyConfig {
                allow_manual_below_hysteresis: true,
                ..CompactionPolicyConfig::default()
            })
            .unwrap()
            .with_compaction_summarizer(Arc::clone(&summarizer) as Arc<dyn CompactionSummarizer>)
            .create_session()
            .await
            .unwrap();

    coord.run_turn("first").await.unwrap();
    coord.run_turn("second").await.unwrap();
    coord.run_turn("third").await.unwrap();

    let notified = summarizer.called.notified();
    let handle_policy = coord
        .start_speculative_compaction(CompactionRequest {
            context_limit_tokens: 4_000,
            mode: CompactionMode::Handoff,
            focus: Some("keep sk-focus-secret-987654321 out".to_owned()),
            force_below_hysteresis: true,
        })
        .await
        .unwrap()
        .expect("speculative handle created");
    notified.await;
    {
        let recorded = summarizer.captured_focus.lock().unwrap();
        let last = recorded
            .last()
            .and_then(|val| val.as_deref())
            .expect("focus passed to summarizer");
        assert!(
            !last.contains("sk-focus-secret-987654321"),
            "focus must be redacted before outbound summarizer call: {last}"
        );
    }

    // PolicyEpoch bump must invalidate the handle.
    epochs.advance_policy(PolicyEpoch::new(2));
    assert!(
        coord
            .apply_speculative_compaction(handle_policy)
            .await
            .unwrap()
            .is_none(),
        "PolicyEpoch bump must invalidate speculative compaction handle"
    );

    // Note mutation must also invalidate a fresh speculative handle.
    let handle_notes = coord
        .start_speculative_compaction(CompactionRequest {
            context_limit_tokens: 4_000,
            mode: CompactionMode::LocalHandoff,
            focus: None,
            force_below_hysteresis: true,
        })
        .await
        .unwrap()
        .expect("speculative handle created");
    coord
        .add_session_note(SessionNote {
            id: SessionNoteId::new("post-spec-note").unwrap(),
            body: "Added after speculative compaction started".to_owned(),
            created_at_unix_ms: 1_750_000_000_001,
            pinned: true,
        })
        .await
        .unwrap();
    assert!(
        coord
            .apply_speculative_compaction(handle_notes)
            .await
            .unwrap()
            .is_none(),
        "session note mutation must invalidate speculative compaction handle"
    );
}

#[tokio::test]
async fn connection_lost_after_partial_delta_never_flushes_healer_or_misclassifies_as_thinking_loop()
 {
    struct PartialThenErrorProvider;

    #[async_trait]
    impl Provider for PartialThenErrorProvider {
        fn provider_id(&self) -> &'static str {
            "partial-err-provider"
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
            event_tx: mpsc::Sender<ProviderEvent>,
        ) -> Result<ProviderTurnResult, SdkError> {
            // Send incomplete tag holdback `<thi` and then fail with ConnectionLost.
            let _ = event_tx
                .send(ProviderEvent::TextDelta {
                    delta: "<thi".to_owned(),
                })
                .await;
            Err(SdkError::ConnectionLost(oms_wire::WireError::Io(
                "socket reset".to_owned(),
            )))
        }
    }

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (event_tx, mut event_rx) = broadcast::channel(64);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(27),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord = SessionCoordinator::builder(
        cfg,
        store,
        Arc::new(PartialThenErrorProvider) as Arc<dyn Provider>,
    )
    .with_event_sender(event_tx)
    .with_turn_recovery_policy(
        TurnRecoveryPolicy::disabled()
            .with_stream_heal_config(Some(StreamHealConfig::default()))
            .with_thinking_loop_config(Some(ThinkingLoopConfig::new())),
    )
    .create_session()
    .await
    .unwrap();

    let err = coord.run_turn("stream then fail").await.unwrap_err();
    assert!(
        !err.to_string()
            .to_ascii_lowercase()
            .contains("thinking loop"),
        "ConnectionLost must never be misclassified as ThinkingLoop: {err}"
    );
    let events = drain_events(&mut event_rx);
    assert!(
        !events.iter().any(|ev| matches!(
            ev,
            EngineEvent::AssistantTextDelta { delta, .. } if delta.contains("<thi")
        )),
        "errored stream must never flush held-back healer markup to client"
    );
    assert!(
        !events.iter().any(|ev| matches!(
            ev,
            EngineEvent::Warning { code, .. } if code == "THINKING_LOOP_DETECTED"
        )),
        "ConnectionLost must not emit THINKING_LOOP_DETECTED"
    );
}

#[tokio::test]
async fn image_and_artifact_only_assistant_stops_are_accepted_without_empty_retry() {
    use oms_contracts::{BlobRef, ContentDigest};

    let digest = ContentDigest::sha256_of(b"rendered-diagram");
    let blob_ref = BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).unwrap();
    let image_block = ContentBlock::ImageRef {
        blob_ref: blob_ref.clone(),
        media_type: "image/png".to_owned(),
    };
    let artifact_block = ContentBlock::ArtifactRef {
        blob_ref,
        media_type: "application/pdf".to_owned(),
        label: Some("architecture-report".to_owned()),
    };

    for (idx, block) in [image_block, artifact_block].into_iter().enumerate() {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let provider = MockProvider::new(vec![
            ScriptedStep::Text {
                streamed_deltas: Vec::new(),
                final_blocks: vec![block],
                finish_reason: ProviderFinishReason::Stop,
            },
            plain_text_step("must never trigger empty-stop retry"),
        ]);
        let cfg = SessionCoordinatorConfig::new(
            EngineId::new(1),
            SessionId::new(300 + u64::try_from(idx).unwrap()),
            BranchId::new(1),
            "gpt-5-mini",
        );
        let mut coord =
            SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
                .with_turn_recovery_policy(TurnRecoveryPolicy::standard())
                .create_session()
                .await
                .unwrap();

        let summary = coord.run_turn("generate visual output").await.unwrap();
        assert_eq!(summary.finish_reason, ProviderFinishReason::Stop);
        assert_eq!(
            provider.plans().len(),
            1,
            "image/artifact-only answer must NOT be discarded as empty stop"
        );
    }
}

#[tokio::test]
async fn slow_first_event_succeeds_under_separate_first_event_timeout_while_mid_stream_stall_aborts()
 {
    let standard = TurnRecoveryPolicy::standard();
    assert!(
        standard.first_event_timeout > standard.stream_stall_timeout,
        "standard policy must give pre-first-event thinking a longer budget than mid-stream stall"
    );

    // 1. Pre-first-event delay (120ms) exceeds `stream_stall_timeout` (40ms) but is well within
    //    `first_event_timeout` (500ms) -> must complete cleanly without triggering a stall!
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = MockProvider::new(vec![ScriptedStep::DelayedThenText {
        delay: Duration::from_millis(120),
        text: "Finished deep reasoning cleanly".to_owned(),
    }]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(310),
        BranchId::new(1),
        "o3-reasoning",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_turn_recovery_policy(
                TurnRecoveryPolicy::disabled()
                    .with_first_event_timeout(Some(Duration::from_millis(500)))
                    .with_stream_stall_timeout(Some(Duration::from_millis(40)))
                    .with_stream_stall_retries(1),
            )
            .create_session()
            .await
            .unwrap();
    let summary = coord.run_turn("think carefully").await.unwrap();
    assert_eq!(summary.final_text, "Finished deep reasoning cleanly");
    assert_eq!(provider.plans().len(), 1);

    // 2. Once the first event arrives, a pause longer than `stream_stall_timeout` (40ms) must
    //    still abort cleanly even though `first_event_timeout` (5s) has not elapsed.
    let store2 = SqliteSessionStore::open_in_memory().unwrap();
    let provider2 = MockProvider::new(vec![ScriptedStep::PartialTextThenHang {
        prefix: "first token".to_owned(),
    }]);
    let cfg2 = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(311),
        BranchId::new(1),
        "o3-reasoning",
    );
    let mut coord2 =
        SessionCoordinator::builder(cfg2, store2, Arc::clone(&provider2) as Arc<dyn Provider>)
            .with_turn_recovery_policy(
                TurnRecoveryPolicy::disabled()
                    .with_first_event_timeout(Some(Duration::from_secs(5)))
                    .with_stream_stall_timeout(Some(Duration::from_millis(40))),
            )
            .create_session()
            .await
            .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(2), coord2.run_turn("stream then stall"))
        .await
        .expect("mid-stream stall must abort promptly under stream_stall_timeout")
        .unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("aborted")
            || err.to_string().to_ascii_lowercase().contains("timed out"),
        "expected stream stall timeout error, got: {err}"
    );
}

#[tokio::test]
async fn session_notes_scrubs_short_sk_ghr_and_standalone_basic_uniformly() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = MockProvider::new(vec![plain_text_step("ok")]);
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(320),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .create_session()
            .await
            .unwrap();

    let note = SessionNote::new(
        SessionNoteId::new("creds-note").unwrap(),
        "tokens: sk-abcdefgh ghr_1234567890ab Basic dXNlcjpwYXNzMTIz",
        1_750_000_000_000,
        true,
    )
    .unwrap();
    let stored = coord.add_session_note(note).await.unwrap();
    for secret in ["sk-abcdefgh", "ghr_1234567890ab", "dXNlcjpwYXNzMTIz"] {
        assert!(
            !stored.body.contains(secret),
            "session note leaked `{secret}`: {}",
            stored.body
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn session_coordinator_claims_heartbeats_and_releases_daemon_session_lease() {
    use oms_daemon::{DaemonClient, DaemonServer, DaemonServices, LeaseHolder};

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("runtime-lease.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = MockProvider::new(vec![plain_text_step("leased turn ok")]);
    let sid = SessionId::new(330);
    let cfg = SessionCoordinatorConfig::new(EngineId::new(1), sid, BranchId::new(1), "gpt-5-mini");
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_daemon_socket(handle.socket_path())
            .with_daemon_lease_ttl_ms(60_000)
            .create_session()
            .await
            .unwrap();

    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    let (leases, server_now) = client.list_leases_with_server_time().await.unwrap();
    let now = server_now.unwrap_or(0);
    assert!(
        leases
            .iter()
            .any(|lease| lease.session_id == sid && lease.is_held_and_valid(now)),
        "daemon must show active held lease while SessionCoordinator is open: {leases:?}"
    );

    // A competing engine must fail closed while the coordinator holds the lease.
    let conflict = client
        .claim_lease(
            sid,
            LeaseHolder {
                engine_id: EngineId::new(2),
                pid: 99999,
                started_at_unix_ms: now,
            },
            60_000,
        )
        .await;
    assert!(
        conflict.is_err(),
        "competing engine must be blocked while session is open: {conflict:?}"
    );

    let summary = coord.run_turn("hello with daemon lease").await.unwrap();
    assert_eq!(summary.final_text, "leased turn ok");

    coord.release_daemon_lease().await.unwrap();
    let (leases_after, server_now_after) = client.list_leases_with_server_time().await.unwrap();
    let now_after = server_now_after.unwrap_or(0);
    assert!(
        !leases_after
            .iter()
            .any(|lease| lease.session_id == sid && lease.is_held_and_valid(now_after)),
        "releasing daemon lease must clear held status: {leases_after:?}"
    );

    drop(client);
    handle.shutdown().await;
}

#[tokio::test]
async fn failed_session_recovery_releases_acquired_daemon_lease_immediately() {
    use oms_contracts::{
        CanonicalMessage, ContentDigest, EffectLifecycleState, ExecutionOwner, JournalEntry,
        LeaseEpoch, LogicalCallId, MessageRole, ProviderCallId, StorageFence, ToolCallSpec, TurnId,
    };
    use oms_daemon::{DaemonClient, DaemonServer, DaemonServices, LeaseHolder};
    use oms_sdk::SessionStore;

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("recovery-failure-lease.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(331);
    let bid = BranchId::new(1);
    let engine1 = EngineId::new(1);

    // Create a persisted session without a daemon lease, then append a transcript message whose
    // `LogicalCallId(u64::MAX)` triggers `KernelError::IdExhausted` inside `raise_above_transcript`
    // AFTER `load_header` and `take_over_lease` have already succeeded.
    let init_provider = MockProvider::new(Vec::new());
    let init_cfg = SessionCoordinatorConfig::new(engine1, sid, bid, "gpt-5-mini");
    let _coord = SessionCoordinator::builder(
        init_cfg,
        store.clone(),
        Arc::clone(&init_provider) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();

    let header = store.load_header(sid).await.unwrap().unwrap();
    let fence = StorageFence {
        session_id: sid,
        branch_id: bid,
        writer_id: engine1,
        expected_rev: header.revision,
        expected_lease_epoch: header.lease_epoch,
    };
    let bad_msg = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::new(1),
        role: MessageRole::Assistant,
        content: vec![ContentBlock::ToolCall(ToolCallSpec {
            logical_call_id: LogicalCallId::new(u64::MAX),
            provider_call_id: Some(ProviderCallId::new("call-max").unwrap()),
            provider_item_id: None,
            execution_owner: ExecutionOwner::Host,
            tool_name: "read_file".to_owned(),
            arguments_json: json!({}),
        })],
        created_at_unix_ms: 1_750_000_000_000,
        injection_receipts: Vec::new(),
    };
    let journal_entry = JournalEntry {
        journal_seq: 1,
        session_id: sid,
        branch_id: bid,
        turn_id: TurnId::new(1),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Completed,
        payload_digest: ContentDigest::sha256_of(b"{}"),
        payload_json: json!({}),
        recorded_at_unix_ms: 1_750_000_000_000,
    };
    store
        .commit_exchange_atomic(&fence, bad_msg, journal_entry, Vec::new())
        .await
        .unwrap();

    // Recovering with a live daemon socket acquires the daemon lease, advances the store epoch,
    // fails in `raise_above_transcript`, and MUST release the daemon lease before returning Err.
    let recover_provider = MockProvider::new(Vec::new());
    let recover_cfg = SessionCoordinatorConfig::new(EngineId::new(2), sid, bid, "gpt-5-mini");
    let Err(err) = SessionCoordinator::builder(
        recover_cfg,
        store,
        Arc::clone(&recover_provider) as Arc<dyn Provider>,
    )
    .with_daemon_socket(handle.socket_path())
    .with_daemon_lease_ttl_ms(60_000)
    .recover_session(true)
    .await
    else {
        panic!("recovery must fail on LogicalCallId::MAX overflow");
    };
    assert!(
        matches!(
            err,
            RuntimeError::Kernel(oms_kernel::KernelError::IdExhausted)
        ),
        "expected IdExhausted from post-acquire recovery step, got {err:?}"
    );

    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    let (leases, server_now) = client.list_leases_with_server_time().await.unwrap();
    let now = server_now.unwrap_or(0);
    assert!(
        !leases
            .iter()
            .any(|lease| lease.session_id == sid && lease.is_held_and_valid(now)),
        "failed post-acquire recovery must release daemon lease immediately: {leases:?}"
    );

    // Another engine must be able to claim the session lease immediately without waiting 60s.
    let claimed = client
        .claim_lease(
            sid,
            LeaseHolder {
                engine_id: EngineId::new(3),
                pid: 4242,
                started_at_unix_ms: now,
            },
            60_000,
        )
        .await
        .expect("competing engine must claim immediately once failed recovery releases lease");
    assert!(
        claimed.lease_epoch > LeaseEpoch::initial(),
        "reclaimed lease epoch must advance monotonically: {claimed:?}"
    );

    drop(client);
    handle.shutdown().await;
}

#[tokio::test]
async fn erase_memory_scope_propagates_future_clamped_deletion_timestamp_floor_to_next_exchange() {
    use oms_contracts::{BlobRef, ContentDigest, IdempotencyKey, RetentionRecord, RetentionStatus};
    use oms_sdk::MemorySystem;

    let store = SqliteSessionStore::open_in_memory().unwrap();
    let memory = Arc::new(LocalMemorySystem::open_in_memory().unwrap());
    let sid = SessionId::new(340);
    let bid = BranchId::new(1);
    let scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/work/future-clock-project"),
        label: Some("/work/future-clock-project".to_owned()),
    };

    // Seed a retained exchange stamped 60 seconds in the future (simulating prior ahead clock).
    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let future_ts = now_ms.saturating_add(60_000);
    let old_payload = b"future-clock-exchange-before-erasure";
    let old_digest = ContentDigest::sha256_of(old_payload);
    let old_record = RetentionRecord {
        idempotency_key: IdempotencyKey::new("future-clock-old-key").unwrap(),
        session_id: sid,
        branch_id: bid,
        exchange_entry_id: 1,
        module_id: memory.module_identity().module_id.clone(),
        payload_ref: BlobRef::new(format!("blob:sha256:{}", old_digest.as_hex())).unwrap(),
        status: RetentionStatus::RetentionRequested,
        created_at_unix_ms: future_ts,
        acknowledged_at_unix_ms: None,
    };
    memory
        .retain_exchange(old_record, old_payload, &scope)
        .await
        .unwrap();

    let provider = MockProvider::new(vec![plain_text_step("fresh post-erasure answer")]);
    let mut cfg = SessionCoordinatorConfig::new(EngineId::new(1), sid, bid, "gpt-5-mini");
    cfg.context_scope = scope.clone();
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_local_memory(Arc::clone(&memory))
            .create_session()
            .await
            .unwrap();

    // Erase the scope; `scope_erasures.erased_at` is clamped >= `future_ts`.
    coord.erase_memory_scope(&scope).await.unwrap();
    let erased_at = memory.latest_scope_erasure_ms(&scope).unwrap().unwrap();
    assert!(
        erased_at >= future_ts,
        "erased_at ({erased_at}) should clamp >= future exchange timestamp ({future_ts})"
    );

    // Run a new turn immediately while wall clock is still 60s behind `erased_at`.
    let summary = coord.run_turn("new post-erasure prompt").await.unwrap();
    assert_eq!(summary.final_text, "fresh post-erasure answer");
    coord.drain_pending_retention().await.unwrap();

    let retained = memory.retained_records(sid).unwrap();
    assert!(
        !retained.is_empty(),
        "new post-erasure exchange must be accepted immediately instead of discarded until wall clock passes future erased_at"
    );
    assert!(
        retained[0].created_at_unix_ms > erased_at,
        "new exchange timestamp ({}) must strictly exceed future-clamped erased_at ({erased_at})",
        retained[0].created_at_unix_ms
    );
}

#[tokio::test]
async fn compaction_mode_remote_fails_closed_across_policy_coordinator_speculative_and_summarizers()
{
    use oms_contracts::{CanonicalMessage, MessageRole, TurnId};
    use oms_runtime::{
        CompactionPolicyConfig, CompactionRequest, CompactionSummarizer, CompactionSummaryRequest,
        LocalHandoffSummarizer, ProviderCompactionStrategy, ProviderCompactionSummarizer,
        SummaryTokenBudget,
    };

    // 1. Policy validation rejects CompactionMode::Remote fail-closed.
    let remote_policy = CompactionPolicyConfig {
        default_mode: CompactionMode::Remote,
        ..CompactionPolicyConfig::default()
    };
    let policy_err = remote_policy
        .validate()
        .expect_err("CompactionPolicyConfig::validate must reject CompactionMode::Remote");
    assert!(
        matches!(policy_err, RuntimeError::InvalidArgument(_)),
        "expected InvalidArgument from policy validate, got {policy_err:?}"
    );

    // 2. Both summarizers reject CompactionMode::Remote without invoking the provider.
    let summary_provider = MockProvider::new(vec![plain_text_step("must never be called")]);
    let provider_summarizer =
        ProviderCompactionSummarizer::new(Arc::clone(&summary_provider) as Arc<dyn Provider>);
    let dropped_msg = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::initial(),
        role: MessageRole::User,
        content: vec![ContentBlock::Text {
            text: "earlier exchange".to_owned(),
        }],
        created_at_unix_ms: 1_750_000_000_000,
        injection_receipts: Vec::new(),
    };
    let summary_req = CompactionSummaryRequest {
        session_id: SessionId::new(341),
        branch_id: BranchId::new(1),
        model: "gpt-5-mini".to_owned(),
        mode: CompactionMode::Remote,
        focus: None,
        dropped_messages: vec![dropped_msg],
        retained_messages: Vec::new(),
        context_limit_tokens: 4_096,
        target_token_budget: SummaryTokenBudget::MaxTokens(256),
    };

    let local_err = LocalHandoffSummarizer
        .summarize(summary_req.clone(), oms_sdk::CancelSignal::never())
        .await
        .expect_err("LocalHandoffSummarizer must reject CompactionMode::Remote");
    assert!(
        matches!(local_err, RuntimeError::InvalidArgument(_)),
        "expected InvalidArgument from LocalHandoffSummarizer, got {local_err:?}"
    );

    let prov_err = provider_summarizer
        .provider_summary_dispatch(&summary_req)
        .err()
        .expect("ProviderCompactionSummarizer must reject CompactionMode::Remote");
    assert!(
        matches!(prov_err, RuntimeError::InvalidArgument(_)),
        "expected InvalidArgument from ProviderCompactionSummarizer, got {prov_err:?}"
    );
    assert!(
        summary_provider.plans().is_empty(),
        "ProviderCompactionSummarizer must not call provider for CompactionMode::Remote"
    );

    // 3. Coordinator compaction (with options + explicit summarizer) and speculative compaction
    //    all fail closed without mutating transcript/revision or invoking the provider.
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(342);
    let bid = BranchId::new(1);
    let coord_provider = MockProvider::new(vec![
        plain_text_step("initial answer"),
        plain_text_step("must never be called during remote compaction"),
    ]);
    let cfg = SessionCoordinatorConfig::new(EngineId::new(1), sid, bid, "gpt-5-mini");
    let mut coord = SessionCoordinator::builder(
        cfg,
        store.clone(),
        Arc::clone(&coord_provider) as Arc<dyn Provider>,
    )
    .with_provider_compaction_summarizer(None, None)
    .create_session()
    .await
    .unwrap();
    coord.run_turn("hello before remote compact").await.unwrap();

    let plans_before = coord_provider.plans().len();
    let transcript_before = coord.transcript().len();
    let rev_before = coord.observed_rev();

    let remote_request = CompactionRequest {
        context_limit_tokens: 4_096,
        mode: CompactionMode::Remote,
        focus: Some("keep decisions".to_owned()),
        force_below_hysteresis: true,
    };

    let opt_err = coord
        .compact_session_with_options(remote_request.clone())
        .await
        .expect_err("compact_session_with_options must reject CompactionMode::Remote");
    assert!(
        matches!(opt_err, RuntimeError::InvalidArgument(_)),
        "expected InvalidArgument from compact_session_with_options, got {opt_err:?}"
    );

    let custom_err = coord
        .compact_session_with_summarizer(remote_request.clone(), &LocalHandoffSummarizer)
        .await
        .expect_err("compact_session_with_summarizer must reject CompactionMode::Remote");
    assert!(
        matches!(custom_err, RuntimeError::InvalidArgument(_)),
        "expected InvalidArgument from compact_session_with_summarizer, got {custom_err:?}"
    );

    let spec_err = coord
        .start_speculative_compaction(remote_request)
        .await
        .expect_err("start_speculative_compaction must reject CompactionMode::Remote");
    assert!(
        matches!(spec_err, RuntimeError::InvalidArgument(_)),
        "expected InvalidArgument from start_speculative_compaction, got {spec_err:?}"
    );

    assert_eq!(coord_provider.plans().len(), plans_before);
    assert_eq!(coord.transcript().len(), transcript_before);
    assert_eq!(coord.observed_rev(), rev_before);
}

#[cfg(unix)]
#[tokio::test]
async fn session_coordinators_in_distinct_data_dirs_hold_non_colliding_daemon_leases() {
    use oms_daemon::{DaemonClient, DaemonServer, DaemonServices, SessionLeaseKey};

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("runtime-scoped-lease.sock");
    let dir_a = tmp.path().join("profile-a");
    let dir_b = tmp.path().join("profile-b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let sid = SessionId::new(1);
    let store_a = SqliteSessionStore::open_in_memory().unwrap();
    let store_b = SqliteSessionStore::open_in_memory().unwrap();
    let provider_a = MockProvider::new(vec![plain_text_step("profile A ok")]);
    let provider_b = MockProvider::new(vec![plain_text_step("profile B ok")]);

    let mut coord_a = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(1), sid, BranchId::new(1), "gpt-5-mini"),
        store_a,
        Arc::clone(&provider_a) as Arc<dyn Provider>,
    )
    .with_daemon_socket(handle.socket_path())
    .with_daemon_lease_data_dir(&dir_a)
    .with_daemon_lease_ttl_ms(60_000)
    .create_session()
    .await
    .unwrap();

    let mut coord_b = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(2), sid, BranchId::new(1), "gpt-5-mini"),
        store_b,
        Arc::clone(&provider_b) as Arc<dyn Provider>,
    )
    .with_daemon_socket(handle.socket_path())
    .with_daemon_lease_data_dir(&dir_b)
    .with_daemon_lease_ttl_ms(60_000)
    .create_session()
    .await
    .unwrap();

    // A competing coordinator in `dir_a` with the same `session_id = 1` MUST fail closed.
    let competing = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(3), sid, BranchId::new(1), "gpt-5-mini"),
        SqliteSessionStore::open_in_memory().unwrap(),
        MockProvider::new(Vec::new()) as Arc<dyn Provider>,
    )
    .with_daemon_socket(handle.socket_path())
    .with_daemon_lease_data_dir(&dir_a)
    .with_daemon_lease_ttl_ms(60_000)
    .create_session()
    .await;
    assert!(
        matches!(competing, Err(RuntimeError::FenceConflict(_))),
        "competing coordinator in the same data_dir must hit FenceConflict"
    );

    assert_eq!(
        coord_a.run_turn("hi A").await.unwrap().final_text,
        "profile A ok"
    );
    assert_eq!(
        coord_b.run_turn("hi B").await.unwrap().final_text,
        "profile B ok"
    );

    // Releasing A leaves B's scoped lease intact.
    coord_a.release_daemon_lease().await.unwrap();
    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    let key_a = SessionLeaseKey::for_dir(&dir_a, sid).unwrap();
    let key_b = SessionLeaseKey::for_dir(&dir_b, sid).unwrap();
    let (rec_a, now_a) = client
        .inspect_lease_for_key_with_server_time(&key_a)
        .await
        .unwrap();
    let (rec_b, now_b) = client
        .inspect_lease_for_key_with_server_time(&key_b)
        .await
        .unwrap();
    assert!(!rec_a.unwrap().is_held_and_valid(now_a.unwrap()));
    assert!(rec_b.unwrap().is_held_and_valid(now_b.unwrap()));

    coord_b.release_daemon_lease().await.unwrap();
    drop(client);
    handle.shutdown().await;
}
