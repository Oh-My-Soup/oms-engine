//! Behavior-named regression tests covering session note secret redaction and rotation truncation,
//! lease-fenced session approvals and speculative compaction, and fail-closed `retry_last_turn`.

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
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, BranchId, CapabilitySpec, ContentBlock,
    EngineId, ExecutionContextScope, ExecutionOwner, FsConstraints, LeaseEpoch, LogicalCallId,
    MAX_BOUNDED_ID_LEN, MAX_SESSION_NOTE_BODY_BYTES, MessageRole, MountMode, NetworkProtocol,
    ProjectionConstraints, ProviderCallId, ProviderEvent, ProviderFinishReason,
    ProviderRequestPlan, ProviderTurnResult, RedirectPolicy, ResourceHandleId, SchedulingClass,
    SessionId, SessionNote, SessionNoteId, SpeculationClass, StorageFence, TokenUsage,
    ToolCallSpec, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_kernel::{AuthorityLayers, CapFlags, CapabilitySet, ResourceScope};
use oms_runtime::{
    CompactionPolicyConfig, CompactionRequest, CompactionSummarizer, CompactionSummaryOutput,
    CompactionSummaryRequest, CrashFaultPoint, HandoffCompactionContext, HandoffCompactionDecision,
    HandoffCompactionHook, ProviderCompactionSummarizer, RuntimeError, SessionCoordinator,
    SessionCoordinatorConfig, SessionNotesStore, ToolRegistry, TurnRecoveryPolicy,
};
use oms_sdk::{
    CancelSignal, Provider, SdkError, Tool, ToolExecutionContext, TrustedApprovalChannel,
};
use oms_security_runtime::{LiveEpochFence, ProtectedSecret, StreamingLiteralRedactor};
use oms_storage_sqlite::SqliteSessionStore;
use serde_json::json;
use tokio::sync::{Notify, mpsc};

enum Step {
    Text {
        ack: bool,
        deltas: Vec<String>,
        blocks: Vec<ContentBlock>,
    },
    ToolCall {
        call_id: u64,
        tool_name: String,
        arguments: serde_json::Value,
    },
    PartialDeltaThenHang {
        prefix: String,
    },
    FailWith {
        ack: bool,
        error: SdkError,
    },
    WaitForCancelWithoutAck {
        entered: Arc<Notify>,
    },
}

struct ScriptedProvider {
    id: &'static str,
    steps: Mutex<VecDeque<Step>>,
    plans: Mutex<Vec<ProviderRequestPlan>>,
}

impl ScriptedProvider {
    fn new(id: &'static str, steps: Vec<Step>) -> Arc<Self> {
        Arc::new(Self {
            id,
            steps: Mutex::new(steps.into()),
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
        self.id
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
            .expect("scripted step available");
        match step {
            Step::Text {
                ack,
                deltas,
                blocks,
            } => {
                if ack {
                    let _ = event_tx
                        .send(ProviderEvent::RequestAcknowledged {
                            response_id: Some("resp-ok".to_owned()),
                            acknowledged_at_unix_ms: 1_760_000_000_000,
                        })
                        .await;
                }
                for delta in deltas {
                    let _ = event_tx.send(ProviderEvent::TextDelta { delta }).await;
                }
                Ok(ProviderTurnResult {
                    response_id: Some("resp-ok".to_owned()),
                    assistant_content: blocks,
                    tool_calls: Vec::new(),
                    finish_reason: ProviderFinishReason::Stop,
                    usage: TokenUsage {
                        input_tokens: 100,
                        output_tokens: 20,
                        cached_input_tokens: 0,
                        reasoning_tokens: 0,
                    },
                    replay_attachments: Vec::new(),
                    continuation: None,
                })
            }
            Step::ToolCall {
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
                        input_tokens: 120,
                        output_tokens: 25,
                        cached_input_tokens: 0,
                        reasoning_tokens: 0,
                    },
                    replay_attachments: Vec::new(),
                    continuation: None,
                })
            }
            Step::PartialDeltaThenHang { prefix } => {
                let _ = event_tx
                    .send(ProviderEvent::TextDelta { delta: prefix })
                    .await;
                std::future::pending().await
            }
            Step::FailWith { ack, error } => {
                if ack {
                    let _ = event_tx
                        .send(ProviderEvent::RequestAcknowledged {
                            response_id: Some("resp-fail".to_owned()),
                            acknowledged_at_unix_ms: 1_760_000_000_000,
                        })
                        .await;
                }
                Err(error)
            }
            Step::WaitForCancelWithoutAck { entered } => {
                entered.notify_one();
                std::future::pending().await
            }
        }
    }
}

fn ok_text_step(text: &str) -> Step {
    Step::Text {
        ack: true,
        deltas: vec![text.to_owned()],
        blocks: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
    }
}

fn empty_acked_stop_step() -> Step {
    Step::Text {
        ack: true,
        deltas: Vec::new(),
        blocks: Vec::new(),
    }
}

struct ScopeApproveCounter {
    prompts: AtomicUsize,
}

impl ScopeApproveCounter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            prompts: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.prompts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl TrustedApprovalChannel for ScopeApproveCounter {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        self.prompts.fetch_add(1, Ordering::SeqCst);
        Ok(ApprovalDecision::ApprovedForScope {
            scope: ExecutionContextScope::Session {
                session_id: req.binding.session_id,
                branch_id: req.binding.branch_id,
            },
            binding: req.binding,
            decided_at_unix_ms: 1_760_000_000_100,
        })
    }
}

struct ConfigurableTool {
    descriptor: ToolDescriptor,
}

#[async_trait]
impl Tool for ConfigurableTool {
    fn descriptor(&self) -> ToolDescriptor {
        self.descriptor.clone()
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("ok:{}", invocation.tool_id),
            }],
            details_json: invocation.arguments_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

fn path_schema() -> serde_json::Value {
    json!({
        "type": "object",
        "properties": {
            "path": { "type": "string" },
            "body": { "type": "string" }
        },
        "required": ["path"]
    })
}

#[tokio::test]
async fn session_notes_redacts_pem_blocks_auth_headers_underscore_secrets_and_truncates_on_rotation()
 {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new(
        "notes-provider",
        vec![ok_text_step("turn completed with rotated notes")],
    );
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(501),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord = SessionCoordinator::builder(
        cfg,
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();

    // 1. Terminated PEM private key, trailing-space PEM header, and unterminated PEM block.
    let rsa_pem = "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAt0pS3cr3tK3yData\n-----END RSA PRIVATE KEY-----\nsuffix";
    let saved_rsa = coord
        .add_session_note(SessionNote {
            id: SessionNoteId::new("pem-terminated").unwrap(),
            body: rsa_pem.to_owned(),
            created_at_unix_ms: 1_760_000_000_001,
            pinned: true,
        })
        .await
        .unwrap();
    assert!(!saved_rsa.body.contains("MIIEpAIBAAKCAQEAt0pS3cr3tK3yData"));
    assert!(!saved_rsa.body.contains("BEGIN RSA PRIVATE KEY"));
    assert!(saved_rsa.body.contains("prefix"));
    assert!(saved_rsa.body.contains("suffix"));

    let unterminated_pem =
        "leaked:\n-----BEGIN EC PRIVATE KEY----- \nMHcCAQEEIPartialKeyMaterialWithoutEndMarker";
    let saved_unterm = coord
        .add_session_note(SessionNote {
            id: SessionNoteId::new("pem-unterminated").unwrap(),
            body: unterminated_pem.to_owned(),
            created_at_unix_ms: 1_760_000_000_002,
            pinned: false,
        })
        .await
        .unwrap();
    assert!(
        !saved_unterm
            .body
            .contains("MHcCAQEEIPartialKeyMaterialWithoutEndMarker")
    );
    assert!(saved_unterm.body.contains("[REDACTED]"));

    // 2. Authorization headers must redact the ENTIRE credential, never only "Bearer"/"Basic".
    let auth_body = concat!(
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.superSecretJwtPayload.sig12345\n",
        "Authorization: Basic dXNlcjpzdXBlclNlY3JldFBhc3M=\n",
        "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, Signature=deadbeefcafebabe12345678\n",
    );
    let saved_auth = coord
        .add_session_note(SessionNote {
            id: SessionNoteId::new("auth-headers").unwrap(),
            body: auth_body.to_owned(),
            created_at_unix_ms: 1_760_000_000_003,
            pinned: false,
        })
        .await
        .unwrap();
    assert!(!saved_auth.body.contains("superSecretJwtPayload"));
    assert!(!saved_auth.body.contains("dXNlcjpzdXBlclNlY3JldFBhc3M="));
    assert!(!saved_auth.body.contains("deadbeefcafebabe12345678"));
    assert!(!saved_auth.body.contains("[REDACTED] eyJ"));

    // 3. Underscore-prefixed env vars and underscore-prefixed known token prefixes.
    let env_body = "OPENAI_API_KEY=live_openai_val_9999 DB_PASSWORD=p@ss!word1234 GITHUB_TOKEN=gh_tok_secret_8888 note_sk-1234567890abcdef1234";
    let saved_env = coord
        .add_session_note(SessionNote {
            id: SessionNoteId::new("env-secrets").unwrap(),
            body: env_body.to_owned(),
            created_at_unix_ms: 1_760_000_000_004,
            pinned: false,
        })
        .await
        .unwrap();
    assert!(!saved_env.body.contains("live_openai_val_9999"));
    assert!(!saved_env.body.contains("p@ss!word1234"));
    assert!(!saved_env.body.contains("gh_tok_secret_8888"));
    assert!(!saved_env.body.contains("sk-1234567890abcdef1234"));

    // 4. Key rotation length expansion: write a max-length ID and max-length body containing an
    //    8-byte secret BEFORE registering it in the literal redactor; afterwards list_notes,
    //    render_notes_block, and run_turn must all succeed without failing validation.
    let rotated_secret = "rot8sec!";
    let raw_id_str = format!(
        "{}{}",
        "n".repeat(MAX_BOUNDED_ID_LEN - rotated_secret.len()),
        rotated_secret
    );
    let raw_body_str = format!(
        "{}{}",
        "b".repeat(MAX_SESSION_NOTE_BODY_BYTES - rotated_secret.len()),
        rotated_secret
    );
    assert_eq!(raw_id_str.len(), MAX_BOUNDED_ID_LEN);
    assert_eq!(raw_body_str.len(), MAX_SESSION_NOTE_BODY_BYTES);

    let fence = StorageFence {
        session_id: SessionId::new(501),
        branch_id: BranchId::new(1),
        writer_id: EngineId::new(1),
        expected_lease_epoch: coord.writer_lease_epoch(),
        expected_rev: coord.observed_rev(),
    };
    let raw_note = SessionNote::new(
        SessionNoteId::new(raw_id_str).unwrap(),
        raw_body_str,
        1_760_000_000_005,
        true,
    )
    .unwrap();
    store.add_session_note(&fence, &raw_note).unwrap();

    let rotated_redactor =
        StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
            "rotated-key",
            rotated_secret.as_bytes().to_vec(),
            b"[REDACTED]".to_vec(),
        )])
        .unwrap();
    let notes_store = SessionNotesStore::new(store.clone()).with_redactor(rotated_redactor.clone());
    let listed = notes_store.list_notes(SessionId::new(501)).unwrap();
    for note in &listed {
        assert!(!note.id.as_str().contains(rotated_secret));
        assert!(!note.body.contains(rotated_secret));
        assert!(note.id.as_str().len() <= MAX_BOUNDED_ID_LEN);
        assert!(note.body.len() <= MAX_SESSION_NOTE_BODY_BYTES);
    }
    let block = notes_store
        .render_notes_block(SessionId::new(501))
        .unwrap()
        .expect("rendered notes block");
    assert!(!block.contains(rotated_secret));

    // Reopen coordinator with the rotated redactor and confirm `run_turn` succeeds cleanly.
    let cfg_reopen = SessionCoordinatorConfig::new(
        EngineId::new(2),
        SessionId::new(501),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let (mut reopened, _) = SessionCoordinator::builder(
        cfg_reopen,
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_redactor(rotated_redactor)
    .recover_session(true)
    .await
    .unwrap();
    let summary = reopened
        .run_turn("proceed after key rotation")
        .await
        .unwrap();
    assert_eq!(summary.final_text, "turn completed with rotated notes");
}

#[tokio::test]
async fn session_approvals_exclude_exec_and_default_mutating_bind_path_and_invalidate_on_lease_advance()
 {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let epochs = LiveEpochFence::initial();
    let channel = ScopeApproveCounter::new();

    let mut tools = ToolRegistry::new();
    // 1. SchedulingClass::Exec with Medium severity & no ProcessSpawn -> MUST NOT cache!
    tools
        .register_static(Arc::new(ConfigurableTool {
            descriptor: ToolDescriptor {
                tool_id: "exec_low".to_owned(),
                description: "Exec scheduled tool".to_owned(),
                input_schema_json: path_schema(),
                scheduling_class: SchedulingClass::Exec,
                approval_severity: ApprovalSeverity::Medium,
                speculation_class: SpeculationClass::Isolated,
                mount_mode: MountMode::TopLevel,
                required_capabilities: Vec::new(),
                conflict_footprint: None,
            },
        }))
        .unwrap();
    // 2. Default SpeculationClass::None FsWrite -> MUST NOT cache!
    tools
        .register_static(Arc::new(ConfigurableTool {
            descriptor: ToolDescriptor {
                tool_id: "default_write".to_owned(),
                description: "Default none-speculation write".to_owned(),
                input_schema_json: path_schema(),
                scheduling_class: SchedulingClass::Write,
                approval_severity: ApprovalSeverity::Medium,
                speculation_class: SpeculationClass::None,
                mount_mode: MountMode::TopLevel,
                required_capabilities: vec![CapabilitySpec::FsWrite {
                    root_handle: ResourceHandleId::new("workspace").unwrap(),
                    subpath: None,
                    max_write_bytes: Some(1024),
                }],
                conflict_footprint: None,
            },
        }))
        .unwrap();
    // 3. Default SpeculationClass::None NetworkConnect -> MUST NOT cache!
    tools
        .register_static(Arc::new(ConfigurableTool {
            descriptor: ToolDescriptor {
                tool_id: "default_net".to_owned(),
                description: "Default none-speculation network".to_owned(),
                input_schema_json: path_schema(),
                scheduling_class: SchedulingClass::Read,
                approval_severity: ApprovalSeverity::Medium,
                speculation_class: SpeculationClass::None,
                mount_mode: MountMode::TopLevel,
                required_capabilities: vec![CapabilitySpec::NetworkConnect {
                    origin: "https://example.test".to_owned(),
                    protocol: NetworkProtocol::Https,
                    redirect_policy: RedirectPolicy::DenyAll,
                }],
                conflict_footprint: None,
            },
        }))
        .unwrap();
    // 4. Default SpeculationClass::None SessionAppend -> MUST NOT cache!
    tools
        .register_static(Arc::new(ConfigurableTool {
            descriptor: ToolDescriptor {
                tool_id: "default_append".to_owned(),
                description: "Default none-speculation session append".to_owned(),
                input_schema_json: path_schema(),
                scheduling_class: SchedulingClass::Read,
                approval_severity: ApprovalSeverity::Medium,
                speculation_class: SpeculationClass::None,
                mount_mode: MountMode::TopLevel,
                required_capabilities: vec![CapabilitySpec::SessionAppend {
                    session_scope: None,
                }],
                conflict_footprint: None,
            },
        }))
        .unwrap();
    // 5. Explicitly Isolated FsWrite -> cacheable ONLY for identical path + arguments.
    tools
        .register_static(Arc::new(ConfigurableTool {
            descriptor: ToolDescriptor {
                tool_id: "isolated_write".to_owned(),
                description: "Isolated workspace write".to_owned(),
                input_schema_json: path_schema(),
                scheduling_class: SchedulingClass::Write,
                approval_severity: ApprovalSeverity::Medium,
                speculation_class: SpeculationClass::Isolated,
                mount_mode: MountMode::TopLevel,
                required_capabilities: vec![CapabilitySpec::FsWrite {
                    root_handle: ResourceHandleId::new("workspace").unwrap(),
                    subpath: None,
                    max_write_bytes: Some(1024),
                }],
                conflict_footprint: None,
            },
        }))
        .unwrap();

    let provider = ScriptedProvider::new(
        "approvals-provider",
        vec![
            // exec_low twice -> prompts twice
            Step::ToolCall {
                call_id: 1,
                tool_name: "exec_low".to_owned(),
                arguments: json!({ "path": "a.txt" }),
            },
            ok_text_step("d1"),
            Step::ToolCall {
                call_id: 2,
                tool_name: "exec_low".to_owned(),
                arguments: json!({ "path": "a.txt" }),
            },
            ok_text_step("d2"),
            // default_write twice -> prompts twice
            Step::ToolCall {
                call_id: 3,
                tool_name: "default_write".to_owned(),
                arguments: json!({ "path": "a.txt", "body": "x" }),
            },
            ok_text_step("d3"),
            Step::ToolCall {
                call_id: 4,
                tool_name: "default_write".to_owned(),
                arguments: json!({ "path": "a.txt", "body": "x" }),
            },
            ok_text_step("d4"),
            // default_net twice -> prompts twice
            Step::ToolCall {
                call_id: 5,
                tool_name: "default_net".to_owned(),
                arguments: json!({ "path": "a.txt" }),
            },
            ok_text_step("d5"),
            Step::ToolCall {
                call_id: 6,
                tool_name: "default_net".to_owned(),
                arguments: json!({ "path": "a.txt" }),
            },
            ok_text_step("d6"),
            // default_append twice -> prompts twice
            Step::ToolCall {
                call_id: 7,
                tool_name: "default_append".to_owned(),
                arguments: json!({ "path": "a.txt" }),
            },
            ok_text_step("d7"),
            Step::ToolCall {
                call_id: 8,
                tool_name: "default_append".to_owned(),
                arguments: json!({ "path": "a.txt" }),
            },
            ok_text_step("d8"),
            // isolated_write on a.txt -> prompts once, caches
            Step::ToolCall {
                call_id: 9,
                tool_name: "isolated_write".to_owned(),
                arguments: json!({ "path": "a.txt", "body": "same" }),
            },
            ok_text_step("d9"),
            // isolated_write on a.txt with identical args -> cached (0 new prompts)
            Step::ToolCall {
                call_id: 10,
                tool_name: "isolated_write".to_owned(),
                arguments: json!({ "path": "a.txt", "body": "same" }),
            },
            ok_text_step("d10"),
            // isolated_write on DIFFERENT file b.txt -> MUST prompt (path bound!)
            Step::ToolCall {
                call_id: 11,
                tool_name: "isolated_write".to_owned(),
                arguments: json!({ "path": "b.txt", "body": "same" }),
            },
            ok_text_step("d11"),
            // isolated_write on a.txt with DIFFERENT body -> MUST prompt (args bound!)
            Step::ToolCall {
                call_id: 12,
                tool_name: "isolated_write".to_owned(),
                arguments: json!({ "path": "a.txt", "body": "different" }),
            },
            ok_text_step("d12"),
        ],
    );

    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(502),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_epochs(epochs.clone())
            .with_tools(tools)
            .with_approval_channel(Arc::clone(&channel) as Arc<dyn TrustedApprovalChannel>)
            .create_session()
            .await
            .unwrap();

    coord.run_turn("exec 1").await.unwrap();
    coord.run_turn("exec 2").await.unwrap();
    assert_eq!(channel.count(), 2, "SchedulingClass::Exec must never cache");

    coord.run_turn("write 1").await.unwrap();
    coord.run_turn("write 2").await.unwrap();
    assert_eq!(
        channel.count(),
        4,
        "FsWrite with SpeculationClass::None must never cache"
    );

    coord.run_turn("net 1").await.unwrap();
    coord.run_turn("net 2").await.unwrap();
    assert_eq!(
        channel.count(),
        6,
        "NetworkConnect with SpeculationClass::None must never cache"
    );

    coord.run_turn("append 1").await.unwrap();
    coord.run_turn("append 2").await.unwrap();
    assert_eq!(
        channel.count(),
        8,
        "SessionAppend with SpeculationClass::None must never cache"
    );

    coord.run_turn("iso a 1").await.unwrap();
    assert_eq!(channel.count(), 9);
    coord.run_turn("iso a 2").await.unwrap();
    assert_eq!(
        channel.count(),
        9,
        "identical isolated write call should hit session approval cache"
    );
    coord.run_turn("iso b").await.unwrap();
    assert_eq!(
        channel.count(),
        10,
        "different target path must not reuse cached FsWrite approval"
    );
    coord.run_turn("iso a modified").await.unwrap();
    assert_eq!(
        channel.count(),
        11,
        "different arguments must not reuse cached approval"
    );

    // Compute the exact cached fingerprint for `isolated_write` on `a.txt` with `"same"`.
    let reg = coord.tools().get("isolated_write").unwrap();
    let fp = oms_runtime::compute_capability_fingerprint(
        "isolated_write",
        &reg.module_digest,
        &reg.descriptor.required_capabilities,
        &[ResourceHandleId::new("workspace").unwrap()],
        Some("a.txt"),
        &json!({ "path": "a.txt", "body": "same" }),
    );
    assert!(coord.is_approved_for_session(&fp));

    // Advancing LiveEpochFence lease epoch MUST immediately invalidate SessionApprovalMemory!
    epochs.advance_lease(LeaseEpoch::new(2));
    assert!(
        !coord.is_approved_for_session(&fp),
        "LiveEpochFence::advance_lease must invalidate SessionApprovalMemory"
    );
}

#[tokio::test]
async fn speculative_compaction_fences_lease_advance_redacts_artifact_runs_hook_and_gates_secondary_provider()
 {
    struct ArtifactSummarizer {
        secret: String,
    }

    #[async_trait]
    impl CompactionSummarizer for ArtifactSummarizer {
        async fn summarize(
            &self,
            req: CompactionSummaryRequest,
            _cancel: CancelSignal,
        ) -> Result<CompactionSummaryOutput, RuntimeError> {
            Ok(CompactionSummaryOutput {
                summary_text: format!("summary containing {}", self.secret),
                mode: req.mode,
                structured_artifact: Some(json!({
                    "note": format!("artifact secret {}", self.secret),
                    "nested": { "token": self.secret }
                })),
                usage: Some(TokenUsage::default()),
            })
        }
    }

    struct RecordingHook {
        seen_artifacts: Mutex<Vec<Option<serde_json::Value>>>,
        abort_next: Mutex<bool>,
    }

    #[async_trait]
    impl HandoffCompactionHook for RecordingHook {
        async fn before_commit_compaction(
            &self,
            ctx: &HandoffCompactionContext,
        ) -> Result<HandoffCompactionDecision, RuntimeError> {
            self.seen_artifacts
                .lock()
                .unwrap()
                .push(ctx.summary.structured_artifact.clone());
            if *self.abort_next.lock().unwrap() {
                return Ok(HandoffCompactionDecision::Abort {
                    reason: "hook vetoed speculative compaction".to_owned(),
                });
            }
            Ok(HandoffCompactionDecision::Accept)
        }
    }

    let secret = "sk-spec-artifact-secret-99887766";
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "spec-secret",
        secret.as_bytes().to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();

    // 1. Lease advance invalidates SpeculativeCompactionHandle and fails apply_speculative_compaction.
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let epochs = LiveEpochFence::initial();
    let hook = Arc::new(RecordingHook {
        seen_artifacts: Mutex::new(Vec::new()),
        abort_next: Mutex::new(false),
    });
    let provider = ScriptedProvider::new(
        "primary-spec-provider",
        vec![
            ok_text_step(&"turn alpha details ".repeat(30)),
            ok_text_step(&"turn beta details ".repeat(30)),
            ok_text_step(&"turn gamma details ".repeat(30)),
        ],
    );
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(503),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord = SessionCoordinator::builder(
        cfg,
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_epochs(epochs.clone())
    .with_redactor(redactor.clone())
    .with_compaction_policy(CompactionPolicyConfig {
        allow_manual_below_hysteresis: true,
        ..CompactionPolicyConfig::default()
    })
    .unwrap()
    .with_compaction_summarizer(Arc::new(ArtifactSummarizer {
        secret: secret.to_owned(),
    }))
    .with_handoff_compaction_hook(Arc::clone(&hook) as Arc<dyn HandoffCompactionHook>)
    .create_session()
    .await
    .unwrap();

    coord.run_turn("alpha").await.unwrap();
    coord.run_turn("beta").await.unwrap();
    coord.run_turn("gamma").await.unwrap();

    // Apply valid speculative compaction -> must redact structured_artifact AND invoke HandoffCompactionHook.
    let handle_ok = coord
        .start_speculative_compaction(CompactionRequest::handoff(4_000))
        .await
        .unwrap()
        .expect("speculative handle started");
    let applied = coord
        .apply_speculative_compaction(handle_ok)
        .await
        .unwrap()
        .expect("speculative compaction applied");
    let artifact_json = serde_json::to_string(&applied.structured_artifact).unwrap();
    assert!(!artifact_json.contains(secret));
    assert!(artifact_json.contains("[REDACTED]"));
    assert_eq!(hook.seen_artifacts.lock().unwrap().len(), 1);
    let hook_seen_json = serde_json::to_string(&hook.seen_artifacts.lock().unwrap()[0]).unwrap();
    assert!(
        !hook_seen_json.contains(secret),
        "structured_artifact must already be redacted before reaching HandoffCompactionHook"
    );

    // Hook abort vetoes speculative adoption.
    *hook.abort_next.lock().unwrap() = true;
    let handle_veto = coord
        .start_speculative_compaction(CompactionRequest::handoff(4_000))
        .await
        .unwrap()
        .expect("second speculative handle started");
    let veto_err = coord
        .apply_speculative_compaction(handle_veto)
        .await
        .expect_err("HandoffCompactionHook::Abort must block speculative adoption");
    assert!(matches!(veto_err, RuntimeError::CapabilityDenied(_)));
    *hook.abort_next.lock().unwrap() = false;

    // LiveEpochFence::advance_lease MUST invalidate handle AND fail apply_speculative_compaction!
    let handle_lease = coord
        .start_speculative_compaction(CompactionRequest::handoff(4_000))
        .await
        .unwrap()
        .expect("third speculative handle started");
    epochs.advance_lease(LeaseEpoch::new(2));
    let current_fence = coord.current_speculative_fence().unwrap();
    assert!(
        !handle_lease.is_valid_for(&current_fence),
        "advance_lease must invalidate SpeculativeCompactionHandle fence"
    );
    let stale_err = coord
        .apply_speculative_compaction(handle_lease)
        .await
        .expect_err("advance_lease must fail apply_speculative_compaction with StaleEpoch");
    assert!(matches!(stale_err, RuntimeError::StaleEpoch(_)));

    // 2. Secondary provider summarizer with EMPTY declared_caps MUST NOT bypass NetworkConnect /
    //    SecretUse admin admission!
    let primary_2 = ScriptedProvider::new(
        "primary-provider-2",
        vec![
            ok_text_step(&"message one ".repeat(30)),
            ok_text_step(&"message two ".repeat(30)),
        ],
    );
    let secondary_provider = ScriptedProvider::new(
        "secondary-summary-provider",
        vec![ok_text_step("must never be called")],
    );
    let cfg_2 = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(504),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let summarizer_empty_caps =
        ProviderCompactionSummarizer::new(Arc::clone(&secondary_provider) as Arc<dyn Provider>);
    let mut coord_2 =
        SessionCoordinator::builder(cfg_2, store, Arc::clone(&primary_2) as Arc<dyn Provider>)
            .with_compaction_policy(CompactionPolicyConfig {
                allow_manual_below_hysteresis: true,
                ..CompactionPolicyConfig::default()
            })
            .unwrap()
            .with_provider_compaction_strategy(Arc::new(summarizer_empty_caps))
            .create_session()
            .await
            .unwrap();

    coord_2.run_turn("first").await.unwrap();
    coord_2.run_turn("second").await.unwrap();

    let no_network_admin = AuthorityLayers {
        admin: CapabilitySet {
            flags: CapFlags::empty(),
            resource_scope: ResourceScope::Any,
            secret_scope: ResourceScope::Any,
        },
        user: CapabilitySet::unbounded(),
        parent: CapabilitySet::unbounded(),
        session: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        invocation: CapabilitySet::unbounded(),
    };
    coord_2.set_authority_layers(no_network_admin);

    let spec_denied = coord_2
        .start_speculative_compaction(CompactionRequest::handoff(4_000))
        .await
        .expect_err("secondary provider summarizer with empty caps must be denied when NetworkConnect/SecretUse is forbidden");
    assert!(matches!(spec_denied, RuntimeError::CapabilityDenied(_)));
    assert_eq!(secondary_provider.plans().len(), 0);
}

#[tokio::test]
async fn retry_last_turn_repeats_failed_provider_calls_but_no_effectful_tools_or_user_messages() {
    // 1. A stream that stalled after its first text can be retried.
    let store1 = SqliteSessionStore::open_in_memory().unwrap();
    let prov1 = ScriptedProvider::new(
        "p-stall",
        vec![
            Step::PartialDeltaThenHang {
                prefix: "streamed partial".to_owned(),
            },
            ok_text_step("answer after the stall"),
        ],
    );
    let mut coord1 = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(1), SessionId::new(601), BranchId::new(1), "m"),
        store1,
        Arc::clone(&prov1) as Arc<dyn Provider>,
    )
    .with_turn_recovery_policy(
        TurnRecoveryPolicy::disabled()
            .with_stream_stall_timeout(Some(Duration::from_millis(50)))
            .with_stream_stall_retries(0),
    )
    .create_session()
    .await
    .unwrap();
    assert!(coord1.run_turn("prompt").await.is_err());
    let retried1 = coord1.retry_last_turn().await.unwrap();
    assert_eq!(retried1.final_text, "answer after the stall");

    // 2. So can a call whose connection was lost.
    let store2 = SqliteSessionStore::open_in_memory().unwrap();
    let prov2 = ScriptedProvider::new(
        "p-disconnect",
        vec![
            Step::FailWith {
                ack: false,
                error: SdkError::ConnectionLost(oms_wire::WireError::Io("reset".to_owned())),
            },
            ok_text_step("answer after the disconnect"),
        ],
    );
    let mut coord2 = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(1), SessionId::new(602), BranchId::new(1), "m"),
        store2,
        Arc::clone(&prov2) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();
    assert!(coord2.run_turn("prompt").await.is_err());
    let retried2 = coord2.retry_last_turn().await.unwrap();
    assert_eq!(retried2.final_text, "answer after the disconnect");

    // 3. So can a call that the user cancelled, without a second copy of the prompt.
    let store3 = SqliteSessionStore::open_in_memory().unwrap();
    let entered = Arc::new(Notify::new());
    let prov3 = ScriptedProvider::new(
        "p-cancel",
        vec![
            Step::WaitForCancelWithoutAck {
                entered: Arc::clone(&entered),
            },
            ok_text_step("answer after the cancel"),
        ],
    );
    let mut coord3 = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(1), SessionId::new(603), BranchId::new(1), "m"),
        store3,
        Arc::clone(&prov3) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();
    let (cancel_handle, cancel_signal) = CancelSignal::channel();
    let entered_wait = Arc::clone(&entered);
    let cancel_task = tokio::spawn(async move {
        entered_wait.notified().await;
        let _ = cancel_handle.send(true);
    });
    assert!(matches!(
        coord3.run_turn_cancellable("prompt", cancel_signal).await,
        Err(RuntimeError::Cancelled)
    ));
    cancel_task.await.unwrap();
    let retried3 = coord3.retry_last_turn().await.unwrap();
    assert_eq!(retried3.final_text, "answer after the cancel");
    let user_msgs3 = coord3
        .transcript()
        .iter()
        .filter(|msg| msg.role == MessageRole::User)
        .count();
    assert_eq!(user_msgs3, 1);

    // The same after the process ended during the provider call and the session was opened again.
    let crashed_store = SqliteSessionStore::open_in_memory().unwrap();
    let crashed_prov = ScriptedProvider::new("p-crash", vec![ok_text_step("answer after a crash")]);
    let mut crashed = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(1), SessionId::new(605), BranchId::new(1), "m"),
        crashed_store.clone(),
        Arc::clone(&crashed_prov) as Arc<dyn Provider>,
    )
    .with_crash_hook(CrashFaultPoint::AfterProviderDispatchCommitBeforeIo)
    .create_session()
    .await
    .unwrap();
    assert!(crashed.run_turn("prompt").await.is_err());
    drop(crashed);
    let (mut reopened, _) = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(2), SessionId::new(605), BranchId::new(1), "m"),
        crashed_store,
        Arc::clone(&crashed_prov) as Arc<dyn Provider>,
    )
    .recover_session(true)
    .await
    .unwrap();
    let retried_after_crash = reopened.retry_last_turn().await.unwrap();
    assert_eq!(retried_after_crash.final_text, "answer after a crash");

    // 4. Prior turn that recovered cleanly from an acknowledged EmptyStop -> retry_last_turn SUCCEEDS!
    let store4 = SqliteSessionStore::open_in_memory().unwrap();
    let prov4 = ScriptedProvider::new(
        "p-empty-recover",
        vec![
            empty_acked_stop_step(),
            ok_text_step("recovered clean answer"),
            ok_text_step("re-run clean answer"),
        ],
    );
    let mut coord4 = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(1), SessionId::new(604), BranchId::new(1), "m"),
        store4,
        Arc::clone(&prov4) as Arc<dyn Provider>,
    )
    .with_turn_recovery_policy(TurnRecoveryPolicy::disabled().with_empty_stop_retries(1))
    .create_session()
    .await
    .unwrap();
    let first = coord4.run_turn("answer clearly").await.unwrap();
    assert_eq!(first.final_text, "recovered clean answer");
    let retried = coord4.retry_last_turn().await.unwrap();
    assert_eq!(retried.final_text, "re-run clean answer");

    // 5. Read-scheduled tools with NetworkConnect, FsWrite, or SpeculationClass::Effectful -> MUST fail closed!
    for (idx, bad_tool) in [
        ToolDescriptor {
            tool_id: "read_net".to_owned(),
            description: "Read-scheduled network tool".to_owned(),
            input_schema_json: path_schema(),
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::SnapshotRead,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::NetworkConnect {
                origin: "https://example.test".to_owned(),
                protocol: NetworkProtocol::Https,
                redirect_policy: RedirectPolicy::DenyAll,
            }],
            conflict_footprint: None,
        },
        ToolDescriptor {
            tool_id: "read_write".to_owned(),
            description: "Read-scheduled write tool".to_owned(),
            input_schema_json: path_schema(),
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::SnapshotRead,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace").unwrap(),
                subpath: None,
                max_write_bytes: Some(1024),
            }],
            conflict_footprint: None,
        },
        ToolDescriptor {
            tool_id: "read_effectful".to_owned(),
            description: "Read-scheduled effectful tool".to_owned(),
            input_schema_json: path_schema(),
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::Effectful,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new("workspace").unwrap(),
                subpath: None,
                constraints: FsConstraints::default(),
            }],
            conflict_footprint: None,
        },
    ]
    .into_iter()
    .enumerate()
    {
        let tool_name = bad_tool.tool_id.clone();
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let mut tools = ToolRegistry::new();
        tools
            .register_static(Arc::new(ConfigurableTool {
                descriptor: bad_tool,
            }))
            .unwrap();
        let prov = ScriptedProvider::new(
            "p-bad-read",
            vec![
                Step::ToolCall {
                    call_id: 1,
                    tool_name: tool_name.clone(),
                    arguments: json!({ "path": "x.txt" }),
                },
                ok_text_step("done"),
            ],
        );
        let mut coord = SessionCoordinator::builder(
            SessionCoordinatorConfig::new(
                EngineId::new(1),
                SessionId::new(610 + idx as u64),
                BranchId::new(1),
                "m",
            ),
            store,
            Arc::clone(&prov) as Arc<dyn Provider>,
        )
        .with_tools(tools)
        .with_approval_channel(ScopeApproveCounter::new())
        .create_session()
        .await
        .unwrap();
        coord.run_turn("invoke bad read").await.unwrap();
        match coord.retry_last_turn().await {
            Err(RuntimeError::RetryRefused { reason, prompt }) => {
                assert!(reason.contains(&tool_name), "{reason}");
                assert_eq!(prompt, "invoke bad read");
            }
            other => panic!("`{tool_name}` with side effects must not be repeated: {other:?}"),
        }
    }

    // 6. Multi-step turn that ran a pure Read tool batch and failed on step 2 -> retry_last_turn
    //    succeeds WITHOUT appending a duplicate User message!
    let store6 = SqliteSessionStore::open_in_memory().unwrap();
    let mut tools6 = ToolRegistry::new();
    tools6
        .register_static(Arc::new(ConfigurableTool {
            descriptor: ToolDescriptor {
                tool_id: "pure_read".to_owned(),
                description: "Pure read tool".to_owned(),
                input_schema_json: path_schema(),
                scheduling_class: SchedulingClass::Read,
                approval_severity: ApprovalSeverity::Low,
                speculation_class: SpeculationClass::SnapshotRead,
                mount_mode: MountMode::TopLevel,
                required_capabilities: vec![CapabilitySpec::FsRead {
                    root_handle: ResourceHandleId::new("workspace").unwrap(),
                    subpath: None,
                    constraints: FsConstraints::default(),
                }],
                conflict_footprint: None,
            },
        }))
        .unwrap();
    let prov6 = ScriptedProvider::new(
        "p-read-then-fail",
        vec![
            Step::ToolCall {
                call_id: 1,
                tool_name: "pure_read".to_owned(),
                arguments: json!({ "path": "readme.md" }),
            },
            Step::FailWith {
                ack: false,
                error: SdkError::Internal("transient step 2 error".to_owned()),
            },
            ok_text_step("final answer after retry"),
        ],
    );
    let mut coord6 = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(1), SessionId::new(620), BranchId::new(1), "m"),
        store6,
        Arc::clone(&prov6) as Arc<dyn Provider>,
    )
    .with_tools(tools6)
    .create_session()
    .await
    .unwrap();
    assert!(coord6.run_turn("inspect readme").await.is_err());
    let retried6 = coord6.retry_last_turn().await.unwrap();
    assert_eq!(retried6.final_text, "final answer after retry");
    let user_msgs6 = coord6
        .transcript()
        .iter()
        .filter(|msg| msg.role == MessageRole::User)
        .count();
    assert_eq!(
        user_msgs6, 1,
        "retry_last_turn after failed multi-step Read batch must not duplicate User message"
    );

    // 7. Trailing Developer notice after an unanswered User message -> retry_last_turn reuses
    //    the User message without duplicating it.
    let store7 = SqliteSessionStore::open_in_memory().unwrap();
    let prov7 = ScriptedProvider::new(
        "p-dev-notice",
        vec![
            Step::FailWith {
                ack: false,
                error: SdkError::Internal("transient outage".to_owned()),
            },
            ok_text_step("recovered after developer notice"),
        ],
    );
    let mut coord7 = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(1), SessionId::new(621), BranchId::new(1), "m"),
        store7.clone(),
        Arc::clone(&prov7) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();
    assert!(coord7.run_turn("question with notice").await.is_err());

    // Append a Developer notice after the unanswered User message and reopen the session.
    let last_entry = coord7.transcript().last().unwrap();
    let dev_msg = oms_contracts::CanonicalMessage {
        entry_id: last_entry.entry_id + 1,
        parent_entry_id: Some(last_entry.entry_id),
        turn_id: last_entry.turn_id,
        role: MessageRole::Developer,
        content: vec![ContentBlock::Text {
            text: "recovery notice: prior provider attempt failed".to_owned(),
        }],
        created_at_unix_ms: 1_760_000_000_200,
        injection_receipts: Vec::new(),
    };
    let dev_commit = oms_storage_sqlite::GroupedExchangeCommit {
        fence: StorageFence {
            session_id: SessionId::new(621),
            branch_id: BranchId::new(1),
            writer_id: EngineId::new(1),
            expected_lease_epoch: coord7.writer_lease_epoch(),
            expected_rev: coord7.observed_rev(),
        },
        terminal_journal_entries: Vec::new(),
        canonical_messages: vec![dev_msg],
        adopted_injection_ids: Vec::new(),
        retention_records: Vec::new(),
        replay_attachments: Vec::new(),
        continuation_update: None,
        id_counters: None,
    };
    store7.commit_grouped_exchange_atomic(dev_commit).unwrap();

    let (mut reopened7, _) = SessionCoordinator::builder(
        SessionCoordinatorConfig::new(EngineId::new(2), SessionId::new(621), BranchId::new(1), "m"),
        store7,
        Arc::clone(&prov7) as Arc<dyn Provider>,
    )
    .recover_session(true)
    .await
    .unwrap();
    let retried7 = reopened7.retry_last_turn().await.unwrap();
    assert_eq!(retried7.final_text, "recovered after developer notice");
    let user_msgs7 = reopened7
        .transcript()
        .iter()
        .filter(|msg| msg.role == MessageRole::User)
        .count();
    assert_eq!(
        user_msgs7, 1,
        "retry_last_turn after a Developer recovery notice must not duplicate User message"
    );
}

#[tokio::test]
async fn session_notes_redacts_quoted_and_escaped_json_prefixed_secret_keys() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("notes-json-redaction-provider", Vec::new());
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(630),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .create_session()
            .await
            .unwrap();

    let payload = concat!(
        "{\"openai_api_key\": \"live_secret_9999\"}\n",
        "{\"db_password\": \"MyPassword1234\"}\n",
        "{\"service_token\": \"tok_secret_8888\"}\n",
        "{\"userApiKey\": \"live_secret_9999\"}\n",
        "{\"dbPassword\": \"MyPassword1234\"}\n",
        r#"{\"userApiKey\": \"live_secret_9999\"}"#,
        "\n",
        r#"{\"openai_api_key\": \"live_secret_9999\"}"#,
        "\n",
        "{'my_secret': 'val_secret_7777'}\n",
        "{\"service-api-key\": \"hyphen_secret_6666\"}\n",
        "{\"token_count\": \"12345\", \"password_hint\": \"fluffy_dog\"}",
    );

    let saved = coord
        .add_session_note(SessionNote {
            id: SessionNoteId::new("quoted-prefixed-secrets").unwrap(),
            body: payload.to_owned(),
            created_at_unix_ms: 1_760_000_000_500,
            pinned: true,
        })
        .await
        .unwrap();

    for secret in [
        "live_secret_9999",
        "MyPassword1234",
        "tok_secret_8888",
        "val_secret_7777",
        "hyphen_secret_6666",
    ] {
        assert!(
            !saved.body.contains(secret),
            "prefixed quoted/escaped JSON secret `{secret}` leaked in note body:\n{}",
            saved.body
        );
    }
    assert!(saved.body.contains("\"openai_api_key\": \"[REDACTED]\""));
    assert!(saved.body.contains("\"db_password\": \"[REDACTED]\""));
    assert!(saved.body.contains("\"service_token\": \"[REDACTED]\""));
    assert!(saved.body.contains("\"userApiKey\": \"[REDACTED]\""));
    assert!(saved.body.contains("\"dbPassword\": \"[REDACTED]\""));
    assert!(saved.body.contains(r#"\"userApiKey\": \"[REDACTED]\""#));
    assert!(saved.body.contains(r#"\"openai_api_key\": \"[REDACTED]\""#));
    assert!(saved.body.contains("'my_secret': '[REDACTED]'"));
    assert!(saved.body.contains("\"service-api-key\": \"[REDACTED]\""));
    // Non-secret control keys must remain intact.
    assert!(saved.body.contains("\"token_count\": \"12345\""));
    assert!(saved.body.contains("\"password_hint\": \"fluffy_dog\""));

    // Reading back via list_notes is idempotent and preserves clean redaction.
    let listed = coord.list_session_notes().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].body, saved.body);
}

#[tokio::test]
async fn direct_compaction_redacts_structured_artifact_before_invoking_handoff_hook() {
    struct DirectArtifactSummarizer {
        secret: String,
    }

    #[async_trait]
    impl CompactionSummarizer for DirectArtifactSummarizer {
        async fn summarize(
            &self,
            req: CompactionSummaryRequest,
            _cancel: CancelSignal,
        ) -> Result<CompactionSummaryOutput, RuntimeError> {
            Ok(CompactionSummaryOutput {
                summary_text: format!("direct summary containing {}", self.secret),
                mode: req.mode,
                structured_artifact: Some(json!({
                    "handoff": format!("carry {}", self.secret),
                    "nested": [{ "secret_val": self.secret }]
                })),
                usage: Some(TokenUsage::default()),
            })
        }
    }

    struct InspectDirectHook {
        seen_summaries: Mutex<Vec<CompactionSummaryOutput>>,
    }

    #[async_trait]
    impl HandoffCompactionHook for InspectDirectHook {
        async fn before_commit_compaction(
            &self,
            ctx: &HandoffCompactionContext,
        ) -> Result<HandoffCompactionDecision, RuntimeError> {
            self.seen_summaries
                .lock()
                .unwrap()
                .push(ctx.summary.clone());
            Ok(HandoffCompactionDecision::Accept)
        }
    }

    let secret = "sk-direct-hook-artifact-secret-44556677";
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "direct-hook-secret",
        secret.as_bytes().to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();
    let hook = Arc::new(InspectDirectHook {
        seen_summaries: Mutex::new(Vec::new()),
    });
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new(
        "direct-compaction-provider",
        vec![
            ok_text_step(&"turn one context ".repeat(30)),
            ok_text_step(&"turn two context ".repeat(30)),
            ok_text_step(&"turn three context ".repeat(30)),
        ],
    );
    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(631),
        BranchId::new(1),
        "gpt-5-mini",
    );
    let mut coord =
        SessionCoordinator::builder(cfg, store, Arc::clone(&provider) as Arc<dyn Provider>)
            .with_redactor(redactor)
            .with_compaction_policy(CompactionPolicyConfig {
                allow_manual_below_hysteresis: true,
                ..CompactionPolicyConfig::default()
            })
            .unwrap()
            .with_compaction_summarizer(Arc::new(DirectArtifactSummarizer {
                secret: secret.to_owned(),
            }))
            .with_handoff_compaction_hook(Arc::clone(&hook) as Arc<dyn HandoffCompactionHook>)
            .create_session()
            .await
            .unwrap();

    coord.run_turn("first turn").await.unwrap();
    coord.run_turn("second turn").await.unwrap();
    coord.run_turn("third turn").await.unwrap();

    let result = coord
        .compact_session_with_options(CompactionRequest::handoff(4_000))
        .await
        .unwrap();

    let seen = hook.seen_summaries.lock().unwrap();
    assert_eq!(seen.len(), 1, "HandoffCompactionHook must run once");
    assert!(
        !seen[0].summary_text.contains(secret),
        "hook must not see raw secret in summary_text: {}",
        seen[0].summary_text
    );
    let hook_artifact_json = serde_json::to_string(&seen[0].structured_artifact).unwrap();
    assert!(
        !hook_artifact_json.contains(secret),
        "hook must see only redacted structured_artifact, got: {hook_artifact_json}"
    );
    assert!(
        hook_artifact_json.contains("[REDACTED]"),
        "expected redacted sentinel in hook structured_artifact: {hook_artifact_json}"
    );

    let result_artifact_json = serde_json::to_string(&result.structured_artifact).unwrap();
    assert!(!result_artifact_json.contains(secret));
    assert!(result_artifact_json.contains("[REDACTED]"));
}
