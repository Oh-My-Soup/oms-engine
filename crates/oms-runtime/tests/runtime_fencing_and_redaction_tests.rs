//! Runtime security & correctness regression tests covering:
//! - Scenario 10 stale-writer lease fencing on `/clear` and checkpoints
//! - Secret redaction across compaction `focus`, builder ordering, checkpoints, rewind, and `/clear`
//! - Pre-I/O lease/policy fencing for remote LLM compaction summarizers
//! - Context-reset boundary preservation across rewind
//! - Middleware receipt deduplication across pre-delta retries and tool-loop steps
//! - Post-turn observed-token and low-threshold auto-compaction triggers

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
    ApprovalSeverity, ArtifactDigest, BranchId, CanonicalMessage, CapabilitySpec, CompactionMode,
    ConnectionEpoch, ContentBlock, ContentDigest, Continuation, DeliveryState,
    EffectLifecycleState, EngineEvent, EngineId, ExecutionContextScope, ExecutionOwner,
    JournalEntry, LeaseEpoch, LogicalCallId, MessageRole, MiddlewareProposal, ModuleId,
    ModuleIdentity, ModuleTransport, MountMode, NetworkProtocol, ProjectionConstraints,
    PromptContribution, PromptRegion, ProviderCallId, ProviderEvent, ProviderFinishReason,
    ProviderRequestPlan, ProviderTurnResult, PublisherId, RedirectPolicy, SchedulingClass,
    SessionId, SpeculationClass, StorageFence, StoreTrustRootId, TargetTriple, TokenUsage,
    ToolCallSpec, ToolDescriptor, ToolInvocation, ToolOutput, TrustClass, TurnId,
};
use oms_kernel::{AuthorityLayers, CapFlags, CapabilitySet, ResourceScope};
use oms_provider_support::RetryPolicy;
use oms_runtime::{
    AutoApproveTrustedChannel, CompactionPolicyConfig, CompactionRequest, FallbackTarget,
    ProviderCompactionSummarizer, RetryFallbackChain, RuntimeError, SessionCoordinator,
    SessionCoordinatorConfig, ToolRegistry,
};
use oms_sdk::{Middleware, Provider, SdkError, SessionStore, Tool, ToolExecutionContext};
use oms_security_runtime::{LiveEpochFence, ProtectedSecret, StreamingLiteralRedactor};
use oms_storage_sqlite::{SqliteSessionStore, session_blob_scope};
use semver::Version;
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

    fn push_text_with_usage(&self, text: &str, usage: TokenUsage, cont: Option<Continuation>) {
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
                usage,
                replay_attachments: Vec::new(),
                continuation: cont.clone(),
            })
        });
    }

    fn push_text(&self, text: &str) {
        self.push_text_with_usage(
            text,
            TokenUsage {
                input_tokens: 60,
                output_tokens: 20,
                cached_input_tokens: 0,
                reasoning_tokens: 0,
            },
            None,
        );
    }

    fn push_error_pre_delta(&self, err: SdkError) {
        self.push_action(move |_plan, _tx| Err(err.clone()));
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
                    input_tokens: 80,
                    output_tokens: 20,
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

struct StaticPromptMiddleware {
    store: SqliteSessionStore,
    session_id: SessionId,
    text: String,
}

#[async_trait]
impl Middleware for StaticPromptMiddleware {
    fn middleware_id(&self) -> &'static str {
        "static-mode-mw"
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
        let bytes = self.text.as_bytes();
        let digest = ContentDigest::sha256_of(bytes);
        let content_ref =
            self.store
                .store_blob_scoped(&session_blob_scope(self.session_id), &digest, bytes)?;
        let identity = ModuleIdentity {
            store_trust_root_id: StoreTrustRootId::new("local-builtin").unwrap(),
            publisher_id: PublisherId::new("oms-dev").unwrap(),
            module_id: ModuleId::new("oms/static-mode-mw").unwrap(),
            version: Version::new(0, 1, 0),
            target_triple: TargetTriple::new("host").unwrap(),
            transport: ModuleTransport::StaticRust,
            artifact_digest: ArtifactDigest::sha256_of(b"static-mode-mw"),
        };
        Ok(vec![PromptContribution {
            module_identity: identity,
            contribution_id: "mw-guidance".to_owned(),
            placement: PromptRegion::SystemInstructions,
            trust_class: TrustClass::TrustedStatic,
            priority: 10,
            scope: scope.clone(),
            content_ref,
            estimated_cost: 20,
            provenance: "mode_gate:plan".to_owned(),
        }])
    }
}

fn config_for(engine: u64, session: u64) -> SessionCoordinatorConfig {
    SessionCoordinatorConfig::new(
        EngineId::new(engine),
        SessionId::new(session),
        BranchId::initial(),
        "primary-model",
    )
}

#[tokio::test]
async fn stale_writer_cannot_clear_context_or_create_checkpoint_after_lease_takeover() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let epochs = LiveEpochFence::initial();
    let provider = ScriptedProvider::new("lease-prov");
    let continuation = Continuation {
        connection_epoch: ConnectionEpoch::initial(),
        remote_conversation_id: None,
        previous_response_id: Some("resp-cont-1".to_owned()),
        acknowledged_input: vec![1],
        projection_digest: ContentDigest::sha256_of(b"cont-1"),
        delivered_injection_ids: None,
        expires_at_unix_ms: None,
    };
    provider.push_text_with_usage(
        "initial answer",
        TokenUsage::default(),
        Some(continuation.clone()),
    );

    let mut stale_writer = SessionCoordinator::builder(
        config_for(1, 100),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_epochs(epochs.clone())
    .create_session()
    .await
    .unwrap();

    stale_writer.run_turn("hello").await.unwrap();
    assert_eq!(
        store.load_continuation(SessionId::new(100)).unwrap(),
        Some(continuation.clone())
    );

    // Writer 2 takes over the session lease (Scenario 10).
    SessionCoordinator::take_over_lease(
        &store,
        SessionId::new(100),
        EngineId::new(2),
        LeaseEpoch::new(2),
        &epochs,
    )
    .unwrap();

    // Stale writer MUST fail with StaleEpoch on `/clear` and leave continuation & boundaries untouched!
    let clear_err = stale_writer
        .clear_context("stale clear")
        .await
        .expect_err("stale writer clear_context must fail closed");
    assert!(matches!(clear_err, RuntimeError::StaleEpoch(_)));
    assert_eq!(
        store
            .load_reset_boundaries(&SessionId::new(100), &BranchId::initial())
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        store.load_continuation(SessionId::new(100)).unwrap(),
        Some(continuation)
    );

    // Stale writer MUST fail with StaleEpoch on checkpoint creation and leave ZERO orphan rows!
    let cp_err = stale_writer
        .create_checkpoint("stale-cp")
        .await
        .expect_err("stale writer create_checkpoint must fail closed");
    assert!(matches!(cp_err, RuntimeError::StaleEpoch(_)));
    assert_eq!(
        store
            .list_checkpoints(&SessionId::new(100), &BranchId::initial())
            .unwrap()
            .len(),
        0
    );
    let journal = store.load_journal(SessionId::new(100)).await.unwrap();
    assert!(
        journal
            .iter()
            .all(|entry| entry.payload_json["kind"] != json!("checkpoint_created"))
    );
}

#[tokio::test]
async fn compaction_focus_builder_order_checkpoints_rewind_and_clear_redact_secrets() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let main_provider = ScriptedProvider::new("main-redact");
    let summary_provider = ScriptedProvider::new("sum-redact");

    let secret = "sk-top-secret-redaction-991122";
    main_provider.push_text("turn one answer");
    main_provider.push_text("turn two answer");
    summary_provider.push_text(&format!("Summary referencing {secret} safely"));

    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "test_secret",
        secret.as_bytes().to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .unwrap();
    let (event_tx, mut event_rx) = broadcast::channel::<EngineEvent>(64);

    // Deliberately call `.with_provider_compaction_summarizer(...)` BEFORE `.with_redactor(...)`!
    let mut coord = SessionCoordinator::builder(
        config_for(1, 101),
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
    .with_redactor(redactor)
    .with_event_sender(event_tx)
    .create_session()
    .await
    .unwrap();

    coord.run_turn("first prompt").await.unwrap();
    coord.run_turn("second prompt").await.unwrap();

    // 1. Compaction with secret in `focus` must redact before summarizer, journal, and artifact!
    let compact_res = coord
        .compact_session_with_options(
            CompactionRequest::handoff(50_000).with_focus(format!("keep token {secret}")),
        )
        .await
        .unwrap();
    assert!(
        !compact_res
            .summary_text
            .as_deref()
            .unwrap()
            .contains(secret)
    );
    let sum_plans = summary_provider.seen_plans();
    assert_eq!(sum_plans.len(), 1);
    let sent_to_summarizer = serde_json::to_string(&sum_plans[0].messages).unwrap();
    assert!(
        !sent_to_summarizer.contains(secret),
        "raw secret in focus must never be sent to summarizer provider"
    );
    assert!(sent_to_summarizer.contains("[REDACTED]"));

    let journal_json =
        serde_json::to_string(&store.load_journal(SessionId::new(101)).await.unwrap()).unwrap();
    assert!(
        !journal_json.contains(secret),
        "raw secret in focus must never be persisted in execution_journal"
    );

    // 2. Checkpoint name containing secret must be redacted in session_checkpoints and execution_journal!
    let cp = coord
        .create_checkpoint(&format!("before-{secret}"))
        .await
        .unwrap();
    assert!(!cp.name.contains(secret));
    assert!(cp.name.contains("[REDACTED]"));
    let checkpoints = store
        .list_checkpoints(&SessionId::new(101), &BranchId::initial())
        .unwrap();
    assert!(checkpoints.iter().all(|item| !item.name.contains(secret)));

    // 3. Rewind reason containing secret must be redacted in branch_metadata!
    let rewound = coord
        .rewind_to_entry(2, Some(&format!("debug-{secret}")))
        .await
        .unwrap();
    let branch_meta = store
        .load_branch_metadata(SessionId::new(101), rewound.new_branch_id)
        .unwrap()
        .unwrap();
    assert!(
        !branch_meta
            .fork_trigger
            .as_deref()
            .unwrap_or_default()
            .contains(secret)
    );

    // 4. `/clear` reason containing secret must be redacted in DB and emitted Warning events!
    let boundary = coord
        .clear_context(&format!("clear-{secret}"))
        .await
        .unwrap();
    assert!(!boundary.reason.contains(secret));
    assert!(boundary.reason.contains("[REDACTED]"));
    while let Ok(ev) = event_rx.try_recv() {
        let rendered = format!("{ev:?}");
        assert!(
            !rendered.contains(secret),
            "emitted EngineEvent must never leak raw secret: {rendered}"
        );
    }
}

#[tokio::test]
async fn fenced_out_writer_and_denied_admin_policy_cannot_issue_provider_compaction_calls() {
    // Sub-case A: Lease taken over via `take_over_lease` (advancing LiveEpochFence + SQLite).
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let epochs = LiveEpochFence::initial();
    let main_provider = ScriptedProvider::new("main-fence");
    let summary_provider = ScriptedProvider::new("sum-fence");
    main_provider.push_text("one");
    main_provider.push_text("two");
    summary_provider.push_text("should never be called");

    let mut coord = SessionCoordinator::builder(
        config_for(1, 102),
        store.clone(),
        Arc::clone(&main_provider) as Arc<dyn Provider>,
    )
    .with_epochs(epochs.clone())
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

    SessionCoordinator::take_over_lease(
        &store,
        SessionId::new(102),
        EngineId::new(2),
        LeaseEpoch::new(2),
        &epochs,
    )
    .unwrap();

    let err = coord
        .compact_session_with_options(CompactionRequest::handoff(50_000))
        .await
        .expect_err("stale writer must be fenced BEFORE calling summarizer provider");
    assert!(matches!(err, RuntimeError::StaleEpoch(_)));
    assert_eq!(
        summary_provider.seen_plans().len(),
        0,
        "fenced-out writer must issue ZERO outbound LLM compaction calls"
    );

    // Sub-case B: Cross-process lease takeover directly in SQLite (in-memory LiveEpochFence untouched).
    let main_b = ScriptedProvider::new("main-b");
    let sum_b = ScriptedProvider::new("sum-b");
    main_b.push_text("one");
    main_b.push_text("two");
    sum_b.push_text("should never be called");
    let mut coord_b = SessionCoordinator::builder(
        config_for(1, 103),
        store.clone(),
        Arc::clone(&main_b) as Arc<dyn Provider>,
    )
    .with_provider_compaction_strategy(Arc::new(ProviderCompactionSummarizer::new(
        Arc::clone(&sum_b) as Arc<dyn Provider>,
    )))
    .create_session()
    .await
    .unwrap();
    coord_b.run_turn("alpha").await.unwrap();
    coord_b.run_turn("beta").await.unwrap();
    store
        .replace_lease(SessionId::new(103), EngineId::new(9), LeaseEpoch::new(2))
        .unwrap();

    let err_b = coord_b
        .compact_session_with_options(CompactionRequest::handoff(50_000))
        .await
        .expect_err("SQLite lease takeover must block outbound summarizer call");
    assert!(matches!(err_b, RuntimeError::StaleEpoch(_)));
    assert_eq!(sum_b.seen_plans().len(), 0);

    // Sub-case C: Admin authority layer forbids NetworkConnect -> blocked by kernel admission!
    let main_c = ScriptedProvider::new("main-c");
    let sum_c = ScriptedProvider::new("sum-c");
    main_c.push_text("one");
    main_c.push_text("two");
    sum_c.push_text("should never be called");
    let restricted_admin = AuthorityLayers {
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
    let mut coord_c = SessionCoordinator::builder(
        config_for(1, 104),
        store,
        Arc::clone(&main_c) as Arc<dyn Provider>,
    )
    .with_provider_compaction_strategy(Arc::new(
        ProviderCompactionSummarizer::new(Arc::clone(&sum_c) as Arc<dyn Provider>)
            .with_capabilities(vec![CapabilitySpec::NetworkConnect {
                origin: "https://api.example.test".to_owned(),
                protocol: NetworkProtocol::Https,
                redirect_policy: RedirectPolicy::DenyAll,
            }]),
    ))
    .create_session()
    .await
    .unwrap();
    coord_c.run_turn("alpha").await.unwrap();
    coord_c.run_turn("beta").await.unwrap();
    coord_c.set_authority_layers(restricted_admin);

    let err_c = coord_c
        .compact_session_with_options(CompactionRequest::handoff(50_000))
        .await
        .expect_err("denied NetworkConnect must block outbound summarizer call");
    assert!(matches!(err_c, RuntimeError::CapabilityDenied(_)));
    assert_eq!(sum_c.seen_plans().len(), 0);
}

fn network_needs(origin: &str) -> Vec<CapabilitySpec> {
    vec![CapabilitySpec::NetworkConnect {
        origin: origin.to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::DenyAll,
    }]
}

#[tokio::test]
async fn a_fallback_without_capabilities_is_denied_if_the_session_declares_its_own() {
    let primary = ScriptedProvider::new("declared-primary");
    let fallback = ScriptedProvider::new("undeclared-fallback");
    primary.push_error_pre_delta(SdkError::TimedOut("slow".to_owned()));
    primary.push_error_pre_delta(SdkError::TimedOut("slow".to_owned()));
    fallback.push_text("fallback answer");
    let target = FallbackTarget::new("fallback-model", Arc::clone(&fallback) as Arc<dyn Provider>);

    let mut coord = SessionCoordinator::builder(
        config_for(1, 120),
        SqliteSessionStore::open_in_memory().unwrap(),
        Arc::clone(&primary) as Arc<dyn Provider>,
    )
    .with_provider_capabilities(network_needs("https://primary.example.test"))
    .with_retry_fallback_chain(
        RetryFallbackChain::default()
            .with_fallback(target.clone())
            .unwrap(),
    )
    .create_session()
    .await
    .unwrap();

    let denied = coord.run_turn("one").await.unwrap_err();
    assert!(
        matches!(&denied, RuntimeError::CapabilityDenied(reason) if reason.contains("undeclared-fallback")),
        "{denied:?}"
    );
    assert_eq!(fallback.seen_plans().len(), 0);

    let declared = target.with_capabilities(network_needs("https://fallback.example.test"));
    coord.set_retry_fallback_chain(
        RetryFallbackChain::default()
            .with_fallback(declared)
            .unwrap(),
    );
    let answered = coord.run_turn("two").await.unwrap();
    assert_eq!(answered.final_text, "fallback answer");
}

/// The provider ID says nothing about the origin, so a summarizer with the ID of the session's
/// provider must not get the capabilities of that provider.
#[tokio::test]
async fn a_summarizer_does_not_inherit_capabilities_by_its_provider_id() {
    let main = ScriptedProvider::new("same-id");
    let other = ScriptedProvider::new("same-id");
    main.push_text("one");
    main.push_text("two");
    other.push_text("must not be called");
    let mut coord = SessionCoordinator::builder(
        config_for(1, 121),
        SqliteSessionStore::open_in_memory().unwrap(),
        Arc::clone(&main) as Arc<dyn Provider>,
    )
    .with_provider_capabilities(network_needs("https://primary.example.test"))
    .with_provider_compaction_strategy(Arc::new(ProviderCompactionSummarizer::new(
        Arc::clone(&other) as Arc<dyn Provider>,
    )))
    .create_session()
    .await
    .unwrap();
    coord.run_turn("alpha").await.unwrap();
    coord.run_turn("beta").await.unwrap();

    let denied = coord
        .compact_session_with_options(CompactionRequest::handoff(50_000))
        .await
        .unwrap_err();
    assert!(
        matches!(denied, RuntimeError::CapabilityDenied(_)),
        "{denied:?}"
    );
    assert_eq!(other.seen_plans().len(), 0);
}

#[tokio::test]
async fn a_retry_does_not_start_if_the_failed_call_could_not_be_recorded() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("unrecorded-failure");
    provider.push_action(|_plan, tx| {
        // SQLite has no room for this time, so the record of the failure is refused.
        tx.try_send(ProviderEvent::RequestAcknowledged {
            response_id: None,
            acknowledged_at_unix_ms: u64::MAX,
        })
        .unwrap();
        Err(SdkError::ProviderRejected {
            status: 503,
            retryable: true,
            retry_after: None,
            context_overflow: false,
            message: "service unavailable".to_owned(),
        })
    });
    provider.push_text("answer");

    let mut coord = SessionCoordinator::builder(
        config_for(1, 122),
        store.clone(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_middleware(Arc::new(StaticPromptMiddleware {
        store: store.clone(),
        session_id: SessionId::new(122),
        text: "GUIDANCE".to_owned(),
    }))
    .with_retry_fallback_chain(RetryFallbackChain::new(
        RetryPolicy::default()
            .with_max_attempts(2)
            .with_base_delay(Duration::ZERO),
    ))
    .create_session()
    .await
    .unwrap();

    let unrecorded = coord.run_turn("one").await.unwrap_err();
    assert!(
        !matches!(
            unrecorded,
            RuntimeError::Sdk(SdkError::ProviderRejected { .. })
        ),
        "{unrecorded:?}"
    );
    assert_eq!(provider.seen_plans().len(), 1);

    // The next run closes the open call before it sends anything.
    assert_eq!(coord.run_turn("two").await.unwrap().final_text, "answer");
    let open = store.load_pending_dispatches(SessionId::new(122)).unwrap();
    assert_eq!(open.len(), 0, "{open:?}");
}

/// Append a message the way an import does, without a run.
async fn append_message(
    store: &SqliteSessionStore,
    session_id: SessionId,
    entry_id: u64,
    role: MessageRole,
) {
    let header = store.load_header(session_id).await.unwrap().unwrap();
    let fence = StorageFence {
        session_id,
        branch_id: BranchId::initial(),
        writer_id: header.lease_holder,
        expected_rev: header.revision,
        expected_lease_epoch: header.lease_epoch,
    };
    let message = CanonicalMessage {
        entry_id,
        parent_entry_id: entry_id.checked_sub(1).filter(|parent| *parent > 0),
        turn_id: TurnId::new(1),
        role,
        content: vec![ContentBlock::Text {
            text: format!("message {entry_id}"),
        }],
        created_at_unix_ms: 1_000 + entry_id,
        injection_receipts: Vec::new(),
    };
    let payload_json = json!({ "kind": "test_entry", "entry_id": entry_id });
    let journal_entry = JournalEntry {
        journal_seq: 0,
        session_id,
        branch_id: BranchId::initial(),
        turn_id: TurnId::new(1),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(payload_json.to_string().as_bytes()),
        payload_json,
        recorded_at_unix_ms: 1_000 + entry_id,
    };
    store
        .commit_exchange_atomic(&fence, message, journal_entry, Vec::new())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_compaction_summary_stands_where_the_messages_it_replaces_stood() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("summary-order");
    let session_id = SessionId::new(123);
    let builder = || {
        SessionCoordinator::builder(
            config_for(1, 123),
            store.clone(),
            Arc::clone(&provider) as Arc<dyn Provider>,
        )
    };
    drop(builder().create_session().await.unwrap());
    for (entry_id, role) in [
        (1, MessageRole::System),
        (2, MessageRole::User),
        (3, MessageRole::Assistant),
        (4, MessageRole::System),
        (5, MessageRole::User),
        (6, MessageRole::Assistant),
    ] {
        append_message(&store, session_id, entry_id, role).await;
    }

    let (mut coord, _) = builder().recover_session(false).await.unwrap();
    coord
        .compact_session_with_options(CompactionRequest::local_handoff(50_000))
        .await
        .unwrap();

    let projection: Vec<(u64, MessageRole)> = coord
        .active_compacted_transcript()
        .unwrap()
        .iter()
        .map(|message| (message.entry_id, message.role))
        .collect();
    assert_eq!(
        projection,
        [
            (1, MessageRole::System),
            (2, MessageRole::Developer),
            (4, MessageRole::System),
            (6, MessageRole::Assistant),
        ]
    );
}

#[tokio::test]
async fn rewind_past_reset_boundary_preserves_clear_and_never_resurrects_pre_clear_messages() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("rewind-clear");
    provider.push_text("pre-clear assistant reply");
    provider.push_text("post-clear reply one");
    provider.push_text("post-clear reply two");
    provider.push_text("after rewind reply");

    let mut coord = SessionCoordinator::builder(
        config_for(1, 105),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();

    coord.run_turn("PRE_CLEAR_UNIQUE_MARKER").await.unwrap();
    let boundary = coord.clear_context("start fresh").await.unwrap();
    assert_eq!(boundary.after_entry_id, 2);

    coord.run_turn("POST_CLEAR_TURN_ONE").await.unwrap();
    let cp = coord.create_checkpoint("after-post-clear").await.unwrap();
    assert_eq!(cp.entry_id, 4);

    coord.run_turn("POST_CLEAR_TURN_TWO").await.unwrap();

    // Rewind to entry 4 (PAST the reset boundary at 2): pre-clear entries 1 & 2 MUST stay hidden!
    coord
        .rewind_to_checkpoint("after-post-clear")
        .await
        .unwrap();
    coord.run_turn("NEW_PROMPT_ON_REWIND").await.unwrap();

    let last_plan = provider.seen_plans().pop().unwrap();
    let rendered = serde_json::to_string(&last_plan.messages).unwrap();
    assert!(
        !rendered.contains("PRE_CLEAR_UNIQUE_MARKER"),
        "rewinding past a /clear boundary must NOT resurrect pre-clear messages"
    );
    assert!(rendered.contains("POST_CLEAR_TURN_ONE"));
    assert!(rendered.contains("NEW_PROMPT_ON_REWIND"));
    assert_eq!(last_plan.messages.len(), 3);
}

#[tokio::test]
async fn pre_delta_retry_with_middleware_and_tool_loop_never_duplicates_or_sends_failed_receipts() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = ScriptedProvider::new("mw-retry-prov");

    // Step 0 attempt 1 fails pre-delta (marking initial middleware receipt DeliveryUnknown),
    // Step 0 attempt 2 succeeds with a tool call, and Step 1 finishes with final text.
    provider.push_error_pre_delta(SdkError::ProviderRejected {
        status: 503,
        retryable: true,
        retry_after: None,
        context_overflow: false,
        message: "service unavailable".to_owned(),
    });
    provider.push_tool_call(1, "echo_tool", json!({ "msg": "ping" }));
    provider.push_text("final answer after tool");

    let mut tools = ToolRegistry::new();
    tools.register_static(Arc::new(EchoTool)).unwrap();

    let mw = Arc::new(StaticPromptMiddleware {
        store: store.clone(),
        session_id: SessionId::new(106),
        text: "PLAN_MODE_INSTRUCTIONS".to_owned(),
    });

    let chain = RetryFallbackChain::new(
        RetryPolicy::default()
            .with_max_attempts(2)
            .with_base_delay(Duration::ZERO),
    );

    let mut coord = SessionCoordinator::builder(
        config_for(1, 106),
        store,
        Arc::clone(&provider) as Arc<dyn Provider>,
    )
    .with_tools(tools)
    .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
    .with_middleware(mw)
    .with_retry_fallback_chain(chain)
    .create_session()
    .await
    .unwrap();

    let summary = coord.run_turn("run tool with retry").await.unwrap();
    assert_eq!(summary.final_text, "final answer after tool");

    let plans = provider.seen_plans();
    assert_eq!(
        plans.len(),
        3,
        "attempt 1 fail + attempt 2 tool + step 1 final"
    );
    // Step 1 (after tool batch) must send EXACTLY ONE middleware receipt, in CanonicallyAdopted state!
    let step1_receipts = &plans[2].rendered_contributions;
    assert_eq!(
        step1_receipts.len(),
        1,
        "must not duplicate middleware receipts after pre-delta retry; got {step1_receipts:?}"
    );
    assert_eq!(
        step1_receipts[0].delivery_state,
        DeliveryState::CanonicallyAdopted
    );
}

#[tokio::test]
async fn post_turn_observed_tokens_and_low_threshold_auto_compaction_genuinely_compact() {
    // Sub-case A: Post-turn auto-compaction triggers when `estimated < trigger <= summary.context_tokens`.
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider_a = ScriptedProvider::new("post-turn-auto");
    provider_a.push_text_with_usage(
        &"early background ".repeat(15),
        TokenUsage {
            input_tokens: 150,
            output_tokens: 50,
            cached_input_tokens: 0,
            reasoning_tokens: 0,
        },
        None,
    );
    provider_a.push_text_with_usage(
        "short reply two",
        TokenUsage {
            input_tokens: 780,
            output_tokens: 90,
            cached_input_tokens: 0,
            reasoning_tokens: 0,
        },
        None,
    );

    let policy_a = CompactionPolicyConfig {
        auto_enabled: true,
        threshold_ratio: 0.80,
        reserve_tokens: 100,
        allow_manual_below_hysteresis: false,
        mid_turn_tool_loop_enabled: false,
        overflow_recovery_enabled: false,
        context_window_tokens: Some(1_000),
        default_mode: CompactionMode::LocalHandoff,
        ..CompactionPolicyConfig::default()
    };
    let mut coord_a = SessionCoordinator::builder(
        config_for(1, 107),
        store.clone(),
        Arc::clone(&provider_a) as Arc<dyn Provider>,
    )
    .with_compaction_policy(policy_a)
    .unwrap()
    .create_session()
    .await
    .unwrap();

    coord_a.run_turn("first short turn").await.unwrap();
    let estimated_before_turn2 = coord_a.estimated_history_tokens();
    assert!(
        estimated_before_turn2 < 800,
        "local estimate must be well below trigger 800"
    );

    let turn2 = coord_a.run_turn("second short turn").await.unwrap();
    assert_eq!(turn2.context_tokens, 870);
    assert!(
        coord_a.active_compacted_transcript().is_some(),
        "post-turn auto-compaction must run when summary.context_tokens >= trigger even if local estimate < trigger"
    );

    // Sub-case B: Low `threshold_ratio` (< 0.80 * (1 - reserve/window)) must compact instead of Stage 0 no-op!
    let provider_b = ScriptedProvider::new("low-thresh-auto");
    provider_b.push_text(&"historical detail ".repeat(40));
    provider_b.push_text(&"more context work ".repeat(40));
    provider_b.push_text("tail reply");

    let policy_b = CompactionPolicyConfig {
        auto_enabled: true,
        threshold_ratio: 0.40,
        reserve_tokens: 0,
        allow_manual_below_hysteresis: false,
        mid_turn_tool_loop_enabled: false,
        overflow_recovery_enabled: false,
        context_window_tokens: Some(1_000),
        default_mode: CompactionMode::LocalHandoff,
        ..CompactionPolicyConfig::default()
    };
    // Seed history first with auto disabled, then enable low-threshold policy and call `maybe_auto_compact`.
    let mut coord_b = SessionCoordinator::builder(
        config_for(1, 108),
        store,
        Arc::clone(&provider_b) as Arc<dyn Provider>,
    )
    .create_session()
    .await
    .unwrap();
    coord_b.run_turn("turn alpha").await.unwrap();
    coord_b.run_turn("turn beta").await.unwrap();
    coord_b.run_turn("turn gamma").await.unwrap();

    let est_b = coord_b.estimated_history_tokens();
    assert!(
        (400..800).contains(&est_b),
        "estimated tokens ({est_b}) should lie between trigger 400 and 80% hysteresis ceiling 800"
    );
    coord_b.set_compaction_policy(policy_b).unwrap();

    let auto_res = coord_b
        .maybe_auto_compact(1_000)
        .await
        .unwrap()
        .expect("low-threshold auto-compaction must trigger");
    assert!(
        auto_res.stage_applied > 0,
        "low-threshold auto-compaction must not return Stage 0 no-op"
    );
    assert!(
        auto_res.after_tokens < 400,
        "after_tokens ({}) must drop strictly below trigger 400",
        auto_res.after_tokens
    );
}
