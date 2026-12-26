//! Integration tests for lazy `xd://` tool mounting (`xdev`), strict `R13` authorization
//! enforcement through `Prepared -> Authorized -> DispatchCommitted`, and forced-fork resume
//! behavior for sessions carrying a durable `StaleMoveMarker`.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "integration tests"
)]

use std::{
    fs,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, BranchId, CapabilitySpec, ContentBlock,
    EffectLifecycleState, EngineId, ExecutionOwner, FsConstraints, LogicalCallId, MessageRole,
    MountMode as ContractMountMode, ProjectionConstraints, ProviderCallId, ProviderEvent,
    ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult, ResourceHandleId,
    SchedulingClass, SessionId, SpeculationClass, TokenUsage, ToolCallSpec, ToolDescriptor,
    ToolInvocation, ToolOutcome, ToolOutput,
};
use oms_kernel::ApprovalMode;
use oms_runtime::{
    ApprovalPolicyConfig, AutoApproveTrustedChannel, DenyAllApprovalChannel, LazyToolCatalog,
    MountMode, SessionCoordinator, SessionCoordinatorConfig, ToolRegistry, XdevDispatcher,
    XdevError, XdevUri, readonly_workspace_authority_layers, resolve_lazy_tool,
};
use oms_sdk::{
    CancelSignal, Provider, SdkError, SessionStore, Tool, ToolExecutionContext,
    TrustedApprovalChannel,
};
use oms_storage_sqlite::{STALE_MOVE_FORK_TRIGGER, SqliteSessionStore};
use serde_json::{Value, json};
use tokio::sync::mpsc;

#[derive(Clone)]
struct CountingLazyTool {
    descriptor: ToolDescriptor,
    runs: Arc<AtomicUsize>,
}

impl CountingLazyTool {
    fn new(
        tool_id: &str,
        severity: ApprovalSeverity,
        mount_mode: ContractMountMode,
        required_capabilities: Vec<CapabilitySpec>,
    ) -> Self {
        Self {
            descriptor: ToolDescriptor {
                tool_id: tool_id.to_owned(),
                description: format!("Lazy test tool `{tool_id}`"),
                input_schema_json: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
                scheduling_class: SchedulingClass::Read,
                conflict_footprint: None,
                approval_severity: severity,
                speculation_class: SpeculationClass::None,
                mount_mode,
                required_capabilities,
            },
            runs: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn run_count(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Tool for CountingLazyTool {
    fn descriptor(&self) -> ToolDescriptor {
        self.descriptor.clone()
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        let path = invocation
            .arguments_json
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        Ok(ToolOutput::text(format!(
            "executed {} on {}",
            invocation.tool_id, path
        )))
    }
}

#[derive(Default)]
struct RecordingApproveChannel {
    requests: Mutex<Vec<ApprovalRequest>>,
}

impl RecordingApproveChannel {
    fn recorded(&self) -> Vec<ApprovalRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl TrustedApprovalChannel for RecordingApproveChannel {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        self.requests.lock().unwrap().push(req.clone());
        Ok(ApprovalDecision::ApprovedOnce {
            binding: req.binding,
            decided_at_unix_ms: 1_735_000_000_000,
        })
    }
}

struct ScriptedProvider {
    turns: Mutex<Vec<ProviderTurnResult>>,
    seen_tool_ids: Mutex<Vec<Vec<String>>>,
}

impl ScriptedProvider {
    fn new(turns: Vec<ProviderTurnResult>) -> Self {
        Self {
            turns: Mutex::new(turns),
            seen_tool_ids: Mutex::new(Vec::new()),
        }
    }

    fn seen_tool_ids(&self) -> Vec<Vec<String>> {
        self.seen_tool_ids.lock().unwrap().clone()
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn provider_id(&self) -> &'static str {
        "scripted-test-provider"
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
        let tool_ids: Vec<String> = plan.tools.iter().map(|tool| tool.tool_id.clone()).collect();
        self.seen_tool_ids.lock().unwrap().push(tool_ids);

        let next = {
            let mut guard = self.turns.lock().unwrap();
            if guard.is_empty() {
                ProviderTurnResult {
                    response_id: None,
                    assistant_content: vec![ContentBlock::Text {
                        text: "ok".to_owned(),
                    }],
                    tool_calls: Vec::new(),
                    finish_reason: ProviderFinishReason::Stop,
                    usage: TokenUsage::default(),
                    continuation: None,
                    replay_attachments: Vec::new(),
                }
            } else {
                guard.remove(0)
            }
        };

        let _sent = event_tx.send(ProviderEvent::Completed(next.clone())).await;
        Ok(next)
    }
}

#[test]
fn xdev_uri_accepts_canonical_uris_and_rejects_traversal_whitespace_control_and_empty_segments() {
    let valid = XdevUri::parse("xd://mcp-core/read_file.v2").unwrap();
    assert_eq!(valid.namespace(), "mcp-core");
    assert_eq!(valid.tool(), "read_file.v2");
    assert_eq!(valid.as_str(), "xd://mcp-core/read_file.v2");
    assert_eq!(XdevUri::new("mcp-core", "read_file.v2").unwrap(), valid);

    let round_trip: XdevUri =
        serde_json::from_str(&serde_json::to_string(&valid).unwrap()).unwrap();
    assert_eq!(round_trip, valid);

    let overlong_segment = format!("xd://ns/{}", "a".repeat(129));
    let invalid_cases = [
        "",
        "XD://mcp/search",
        "http://mcp/search",
        "xd://",
        "xd:///tool",
        "xd://ns/",
        "xd://ns//tool",
        "xd://ns/tool/extra",
        "xd://./tool",
        "xd://../tool",
        "xd://ns/.",
        "xd://ns/..",
        "xd://ns/a..b",
        "xd://.hidden/tool",
        "xd://ns/.hidden",
        "xd://ns/tool?arg=1",
        "xd://ns/tool#frag",
        "xd://ns/tool\\escape",
        "xd://ns/%2e%2e",
        "xd://ns:1/tool",
        "xd://ns /tool",
        " xd://ns/tool",
        "xd://ns/tool ",
        "xd://ns/tool\n",
        "xd://ns/tool\r",
        "xd://ns/tool\t",
        "xd://ns/tool\0",
        "xd://ns/tool\u{2028}",
        overlong_segment.as_str(),
    ];

    for bad in invalid_cases {
        assert!(
            matches!(XdevUri::parse(bad), Err(XdevError::InvalidUri { .. })),
            "expected InvalidUri for `{bad:?}`"
        );
        let json_str = serde_json::to_string(bad).unwrap();
        assert!(
            serde_json::from_str::<XdevUri>(&json_str).is_err(),
            "serde Deserialize must reject invalid URI `{bad:?}`"
        );
    }
}

#[test]
fn lazy_tool_catalog_separates_eager_and_lazy_modes_and_resolves_registered_handlers() {
    let eager_tool = CountingLazyTool::new(
        "eager_read",
        ApprovalSeverity::Low,
        ContractMountMode::TopLevel,
        Vec::new(),
    );
    let lazy_tool = CountingLazyTool::new(
        "lazy_inspect",
        ApprovalSeverity::Medium,
        ContractMountMode::LazyXdev,
        Vec::new(),
    );

    let mut registry = ToolRegistry::new();
    registry
        .register_static(Arc::new(eager_tool.clone()))
        .unwrap();
    registry
        .register_static(Arc::new(lazy_tool.clone()))
        .unwrap();

    assert_eq!(registry.descriptors().len(), 2);
    assert_eq!(registry.eager_descriptors().len(), 1);
    assert_eq!(
        registry.eager_descriptors().first().unwrap().tool_id,
        "eager_read"
    );
    assert_eq!(registry.lazy_descriptors().len(), 1);
    assert_eq!(
        registry.lazy_descriptors().first().unwrap().tool_id,
        "lazy_inspect"
    );

    let uri = XdevUri::parse("xd://workspace/inspect").unwrap();
    let mut catalog = LazyToolCatalog::new();
    let entry = catalog
        .register_lazy(
            uri.clone(),
            lazy_tool.descriptor(),
            Some("Inspect\nworkspace\tmetadata"),
        )
        .unwrap();
    assert_eq!(entry.mount_mode, MountMode::LazyXdev);
    assert_eq!(entry.summary, "Inspect workspace metadata");

    assert!(matches!(
        catalog.register_lazy(uri.clone(), lazy_tool.descriptor(), None),
        Err(XdevError::DuplicateEntry { .. })
    ));

    let resolved = resolve_lazy_tool("xd://workspace/inspect", &catalog, &registry).unwrap();
    assert_eq!(resolved.uri, uri);
    assert_eq!(resolved.mount_mode, MountMode::LazyXdev);
    assert_eq!(resolved.registered.descriptor.tool_id, "lazy_inspect");

    let listing = catalog.render_listing();
    assert!(listing.contains("xd://workspace/inspect"));
    let docs = catalog.render_docs(&uri).unwrap();
    assert!(docs.contains("lazy_inspect"));
    assert!(docs.contains("\"path\""));

    // Unregistered handler fails closed.
    let missing_handler_uri = XdevUri::parse("xd://workspace/ghost").unwrap();
    let mut ghost_desc = lazy_tool.descriptor();
    ghost_desc.tool_id = "ghost_tool".to_owned();
    catalog
        .register_lazy(missing_handler_uri, ghost_desc, None)
        .unwrap();
    assert!(matches!(
        resolve_lazy_tool("xd://workspace/ghost", &catalog, &registry),
        Err(XdevError::HandlerNotRegistered { .. })
    ));
    assert!(matches!(
        resolve_lazy_tool("xd://workspace/unknown", &catalog, &registry),
        Err(XdevError::ToolNotFound { .. })
    ));
}

#[tokio::test]
async fn lazy_xdev_dispatch_funnels_through_prepared_authorized_dispatch_committed_pipeline() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = Arc::new(ScriptedProvider::new(Vec::new()));
    let approval_channel = Arc::new(RecordingApproveChannel::default());

    let lazy_tool = CountingLazyTool::new(
        "workspace_inspect",
        ApprovalSeverity::Medium,
        ContractMountMode::LazyXdev,
        vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace").unwrap(),
            subpath: None,
            constraints: FsConstraints::default(),
        }],
    );

    let mut registry = ToolRegistry::new();
    registry
        .register_static(Arc::new(lazy_tool.clone()))
        .unwrap();

    let mut catalog = LazyToolCatalog::new();
    catalog
        .register_lazy(
            XdevUri::parse("xd://workspace/inspect").unwrap(),
            lazy_tool.descriptor(),
            Some("Inspect workspace file"),
        )
        .unwrap();
    let dispatcher = XdevDispatcher::new(catalog);

    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(10),
        BranchId::initial(),
        "test-model",
    );
    let mut coordinator = SessionCoordinator::builder(cfg, store.clone(), provider)
        .with_tools(registry)
        .with_approval_channel(approval_channel.clone())
        .create_session()
        .await
        .unwrap();

    let result = dispatcher
        .dispatch(
            &mut coordinator,
            "xd://workspace/inspect",
            json!({ "path": "README.md" }),
            CancelSignal::never(),
        )
        .await
        .unwrap();

    assert_eq!(result.uri.as_str(), "xd://workspace/inspect");
    assert_eq!(result.tool_id, "workspace_inspect");
    assert_eq!(result.mount_mode, MountMode::LazyXdev);
    assert!(result.authorized);
    assert!(result.dispatch_committed);
    assert_eq!(lazy_tool.run_count(), 1);
    assert_eq!(
        result.lifecycle_trace,
        vec![
            EffectLifecycleState::Proposed,
            EffectLifecycleState::Prepared,
            EffectLifecycleState::Authorized,
            EffectLifecycleState::DispatchCommitted,
            EffectLifecycleState::Completed,
            EffectLifecycleState::Recorded,
        ]
    );
    assert!(matches!(result.outcome, ToolOutcome::Completed { .. }));

    // Trusted approval channel MUST have been consulted with the canonical tool_id!
    let approval_requests = approval_channel.recorded();
    assert_eq!(approval_requests.len(), 1);
    assert_eq!(
        approval_requests.first().unwrap().binding.tool_id,
        "workspace_inspect"
    );

    // Durable SQLite journal MUST contain DispatchCommitted -> Dispatched -> Completed!
    let journal = store.load_journal(SessionId::new(10)).await.unwrap();
    let effect_states: Vec<EffectLifecycleState> = journal
        .iter()
        .filter(|entry| entry.effect_id == Some(result.effect_id))
        .map(|entry| entry.state)
        .collect();
    assert_eq!(
        effect_states,
        vec![
            EffectLifecycleState::DispatchCommitted,
            EffectLifecycleState::Dispatched,
            EffectLifecycleState::Completed,
        ]
    );
}

#[tokio::test]
async fn lazy_xdev_dispatch_denies_unauthorized_policy_blocked_capability_exceeding_and_invalid_calls()
 {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let provider = Arc::new(ScriptedProvider::new(Vec::new()));

    let prompt_tool = CountingLazyTool::new(
        "lazy_prompt_tool",
        ApprovalSeverity::Medium,
        ContractMountMode::LazyXdev,
        Vec::new(),
    );
    let denied_tool = CountingLazyTool::new(
        "lazy_blocked_tool",
        ApprovalSeverity::Low,
        ContractMountMode::LazyXdev,
        Vec::new(),
    );
    let write_tool = CountingLazyTool::new(
        "lazy_write_tool",
        ApprovalSeverity::Medium,
        ContractMountMode::LazyXdev,
        vec![CapabilitySpec::FsWrite {
            root_handle: ResourceHandleId::new("workspace").unwrap(),
            subpath: None,
            max_write_bytes: None,
        }],
    );

    let mut registry = ToolRegistry::new();
    registry
        .register_static(Arc::new(prompt_tool.clone()))
        .unwrap();
    registry
        .register_static(Arc::new(denied_tool.clone()))
        .unwrap();
    registry
        .register_static(Arc::new(write_tool.clone()))
        .unwrap();

    let mut catalog = LazyToolCatalog::new();
    catalog
        .register_lazy(
            XdevUri::parse("xd://ops/prompt").unwrap(),
            prompt_tool.descriptor(),
            None,
        )
        .unwrap();
    catalog
        .register_lazy(
            XdevUri::parse("xd://ops/blocked").unwrap(),
            denied_tool.descriptor(),
            None,
        )
        .unwrap();
    catalog
        .register_lazy(
            XdevUri::parse("xd://ops/write").unwrap(),
            write_tool.descriptor(),
            None,
        )
        .unwrap();
    let dispatcher = XdevDispatcher::new(catalog.clone());

    let mut policy = ApprovalPolicyConfig {
        mode: ApprovalMode::Default,
        ..ApprovalPolicyConfig::default()
    };
    policy.denied_tools.insert("lazy_blocked_tool".to_owned());

    let mut cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(20),
        BranchId::initial(),
        "test-model",
    );
    cfg.approval_policy = policy;

    let mut coordinator = SessionCoordinator::builder(cfg, store, provider)
        .with_tools(registry)
        .with_lazy_tool_catalog(catalog)
        .with_approval_channel(Arc::new(DenyAllApprovalChannel::default()))
        .with_authority_layers(readonly_workspace_authority_layers(
            &ResourceHandleId::new("workspace").unwrap(),
        ))
        .create_session()
        .await
        .unwrap();

    // 1. Interactive approval denied -> tool never commits dispatch or executes.
    let denied_prompt = dispatcher
        .dispatch(
            &mut coordinator,
            "xd://ops/prompt",
            json!({ "path": "a.txt" }),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert!(!denied_prompt.authorized);
    assert!(!denied_prompt.dispatch_committed);
    assert!(matches!(denied_prompt.outcome, ToolOutcome::Denied { .. }));
    assert_eq!(prompt_tool.run_count(), 0);

    // 2. Hard ToolDeny on canonical tool_id cannot be bypassed via `xd://ops/blocked`.
    let hard_denied = dispatcher
        .dispatch(
            &mut coordinator,
            "xd://ops/blocked",
            json!({ "path": "a.txt" }),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert!(!hard_denied.authorized);
    assert!(!hard_denied.dispatch_committed);
    assert!(matches!(
        hard_denied.outcome,
        ToolOutcome::Denied {
            hard_denial: true,
            ..
        }
    ));
    assert_eq!(denied_tool.run_count(), 0);

    // 3. Capability exceeding readonly authority layers fails closed BEFORE approval/dispatch.
    let cap_denied = dispatcher
        .dispatch(
            &mut coordinator,
            "xd://ops/write",
            json!({ "path": "a.txt" }),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert!(!cap_denied.authorized);
    assert!(!cap_denied.dispatch_committed);
    assert!(matches!(cap_denied.outcome, ToolOutcome::Denied { .. }));
    assert_eq!(write_tool.run_count(), 0);

    // 4. Schema mismatch fails at Proposed -> Failed without executing.
    let bad_schema = dispatcher
        .dispatch(
            &mut coordinator,
            "xd://ops/prompt",
            json!({ "wrong_field": 123 }),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert!(!bad_schema.authorized);
    assert!(!bad_schema.dispatch_committed);
    assert!(matches!(bad_schema.outcome, ToolOutcome::Failed { .. }));
    assert_eq!(prompt_tool.run_count(), 0);
}

#[tokio::test]
async fn provider_turn_omits_lazy_tools_from_eager_plan_and_enforces_policy_on_xd_uri_calls() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let eager_tool = CountingLazyTool::new(
        "eager_read",
        ApprovalSeverity::Low,
        ContractMountMode::TopLevel,
        Vec::new(),
    );
    let lazy_tool = CountingLazyTool::new(
        "secret_lazy_tool",
        ApprovalSeverity::Low,
        ContractMountMode::LazyXdev,
        Vec::new(),
    );

    let mut registry = ToolRegistry::new();
    registry
        .register_static(Arc::new(eager_tool.clone()))
        .unwrap();
    registry
        .register_static(Arc::new(lazy_tool.clone()))
        .unwrap();

    let mut catalog = LazyToolCatalog::new();
    catalog
        .register_lazy(
            XdevUri::parse("xd://internal/secret").unwrap(),
            lazy_tool.descriptor(),
            None,
        )
        .unwrap();

    let provider = Arc::new(ScriptedProvider::new(vec![
        ProviderTurnResult {
            response_id: None,
            assistant_content: vec![ContentBlock::ToolCall(ToolCallSpec {
                logical_call_id: LogicalCallId::new(1),
                provider_call_id: Some(ProviderCallId::new("call-1").unwrap()),
                provider_item_id: None,
                tool_name: "xd://internal/secret".to_owned(),
                arguments_json: json!({ "path": "file.txt" }),
                execution_owner: ExecutionOwner::Host,
            })],
            tool_calls: vec![ToolCallSpec {
                logical_call_id: LogicalCallId::new(1),
                provider_call_id: Some(ProviderCallId::new("call-1").unwrap()),
                provider_item_id: None,
                tool_name: "xd://internal/secret".to_owned(),
                arguments_json: json!({ "path": "file.txt" }),
                execution_owner: ExecutionOwner::Host,
            }],
            finish_reason: ProviderFinishReason::ToolCalls,
            usage: TokenUsage::default(),
            continuation: None,
            replay_attachments: Vec::new(),
        },
        ProviderTurnResult {
            response_id: None,
            assistant_content: vec![ContentBlock::Text {
                text: "handled".to_owned(),
            }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage::default(),
            continuation: None,
            replay_attachments: Vec::new(),
        },
    ]));

    let mut policy = ApprovalPolicyConfig::default();
    policy.denied_tools.insert("secret_lazy_tool".to_owned());
    let mut cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        SessionId::new(25),
        BranchId::initial(),
        "test-model",
    );
    cfg.approval_policy = policy;

    let mut coordinator = SessionCoordinator::builder(cfg, store, provider.clone())
        .with_tools(registry)
        .with_lazy_tool_catalog(catalog)
        .with_approval_channel(Arc::new(AutoApproveTrustedChannel))
        .create_session()
        .await
        .unwrap();

    let summary = coordinator.run_turn("invoke lazy tool").await.unwrap();
    assert_eq!(summary.final_text, "handled");
    assert_eq!(
        lazy_tool.run_count(),
        0,
        "denied_tools on canonical tool_id must block direct xd:// provider calls"
    );

    // Lazy tool MUST NOT appear in eager ProviderRequestPlan::tools!
    let seen = provider.seen_tool_ids();
    assert_eq!(seen.len(), 2);
    for batch_tools in seen {
        assert_eq!(batch_tools, vec!["eager_read".to_owned()]);
    }
}

#[tokio::test]
async fn resuming_session_with_stale_move_marker_forces_automatic_fork_without_mutating_moved_lineage()
 {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let original_id = SessionId::new(40);
    let provider = Arc::new(ScriptedProvider::new(vec![
        ProviderTurnResult {
            response_id: None,
            assistant_content: vec![ContentBlock::Text {
                text: "original reply".to_owned(),
            }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage::default(),
            continuation: None,
            replay_attachments: Vec::new(),
        },
        ProviderTurnResult {
            response_id: None,
            assistant_content: vec![ContentBlock::Text {
                text: "forked continuation reply".to_owned(),
            }],
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage::default(),
            continuation: None,
            replay_attachments: Vec::new(),
        },
    ]));

    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        original_id,
        BranchId::initial(),
        "test-model",
    );
    let mut coordinator = SessionCoordinator::builder(cfg, store.clone(), provider.clone())
        .create_session()
        .await
        .unwrap();
    let turn1 = coordinator.run_turn("hello before move").await.unwrap();
    assert_eq!(turn1.final_text, "original reply");
    let pre_move_rev = coordinator.observed_rev();
    let pre_move_transcript_len = coordinator.transcript().len();
    drop(coordinator);

    // Mark session moved to another host.
    let marker = store
        .mark_session_moved(original_id, "workstation-east")
        .unwrap();
    assert_eq!(marker.session_id, original_id);
    assert_eq!(marker.destination_label, "workstation-east");
    assert_eq!(marker.marked_revision, pre_move_rev);

    // Resuming the moved session MUST force an automatic fork!
    let resume_cfg = SessionCoordinatorConfig::new(
        EngineId::new(2),
        original_id,
        BranchId::initial(),
        "test-model",
    );
    let (mut resumed, report) = SessionCoordinator::builder(resume_cfg, store.clone(), provider)
        .recover_session(true)
        .await
        .unwrap();

    let forked_id = resumed.session_id();
    assert_ne!(forked_id, original_id);
    assert_eq!(report.session_id, forked_id);
    let fork_origin = resumed
        .forced_fork_origin()
        .expect("resuming moved session must record forced_fork_origin");
    assert_eq!(fork_origin.original_session_id, original_id);
    assert_eq!(fork_origin.destination_label, "workstation-east");
    assert_eq!(resumed.transcript().len(), pre_move_transcript_len);

    // Verify fork provenance persisted in SQLite.
    let fork_details = store
        .load_session_fork_details(forked_id)
        .unwrap()
        .expect("fork provenance recorded");
    assert_eq!(fork_details.parent_session_id, original_id);
    assert_eq!(
        fork_details.fork_trigger.as_deref(),
        Some(STALE_MOVE_FORK_TRIGGER)
    );
    assert!(store.load_stale_move_marker(forked_id).unwrap().is_none());

    // Continue running turns on the forked session.
    let turn2 = resumed.run_turn("continue on fork").await.unwrap();
    assert_eq!(turn2.final_text, "forked continuation reply");
    assert!(
        resumed
            .transcript()
            .iter()
            .any(|msg| msg.role == MessageRole::Assistant)
    );

    // Original moved session MUST remain completely unmutated and retain its StaleMoveMarker!
    let orig_header = store.load_header(original_id).await.unwrap().unwrap();
    assert_eq!(orig_header.revision, pre_move_rev);
    let orig_transcript = store
        .load_transcript(original_id, BranchId::initial())
        .await
        .unwrap();
    assert_eq!(orig_transcript.len(), pre_move_transcript_len);
    assert_eq!(
        store.load_stale_move_marker(original_id).unwrap(),
        Some(marker)
    );
}

#[test]
fn lazy_tool_catalog_strips_ansi_escapes_and_unicode_bidi_overrides_from_summary_and_docs() {
    let mut dirty_tool = CountingLazyTool::new(
        "bidi_tool",
        ApprovalSeverity::Low,
        ContractMountMode::LazyXdev,
        Vec::new(),
    );
    dirty_tool.descriptor.description =
        "\x1b[31mDanger\x1b[0m \x1b]0;title-spoof\x07\u{202E}reversed\u{2066}\u{200F} \u{009B}2Jclean"
            .to_owned();
    dirty_tool.descriptor.input_schema_json = json!({
        "type": "object",
        "description": "schema \u{202E}override",
        "properties": {
            "path": { "type": "string" }
        },
        "required": ["path"],
        "additionalProperties": false
    });

    let uri = XdevUri::parse("xd://security/sanitize").unwrap();
    let mut catalog = LazyToolCatalog::new();
    let entry_summary = catalog
        .register_lazy(
            uri.clone(),
            dirty_tool.descriptor(),
            Some("\x1b[31mSummary\x1b[0m \u{202E}spoof\u{2066}\tline"),
        )
        .unwrap()
        .summary
        .clone();

    assert_eq!(entry_summary, "Summary spoof line");
    let listing = catalog.render_listing();
    let docs = catalog.render_docs(&uri).unwrap();

    for rendered in [entry_summary.as_str(), listing.as_str(), docs.as_str()] {
        assert!(!rendered.contains('\x1b'), "raw ESC leaked in {rendered:?}");
        assert!(
            !rendered.contains("[31m"),
            "ANSI CSI params leaked in {rendered:?}"
        );
        assert!(
            !rendered.contains("title-spoof"),
            "OSC payload leaked in {rendered:?}"
        );
        assert!(
            !rendered.contains('\u{202E}')
                && !rendered.contains('\u{2066}')
                && !rendered.contains('\u{200F}')
                && !rendered.contains('\u{009B}'),
            "bidi or C1 control leaked in {rendered:?}"
        );
    }
    assert!(docs.contains("Danger reversed clean"));
    assert!(docs.contains("schema override"));

    // Auto-derived summary from `descriptor.description` must also strip leading ANSI/bidi.
    let auto_uri = XdevUri::parse("xd://security/sanitize-auto").unwrap();
    let auto_entry = catalog
        .register_lazy(auto_uri, dirty_tool.descriptor(), None)
        .unwrap();
    assert_eq!(auto_entry.summary, "Danger reversed clean");
}

#[tokio::test]
async fn stale_move_recovery_against_unreachable_daemon_fails_closed_with_zero_orphaned_sessions() {
    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

    let temp_dir = std::env::temp_dir().join(format!(
        "oms-runtime-stale-move-daemon-fail-{}-{}",
        std::process::id(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _clean = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();

    let db_path = temp_dir.join("sessions.sqlite");
    let store = SqliteSessionStore::open(&db_path).unwrap();
    let original_id = SessionId::new(41);
    let provider = Arc::new(ScriptedProvider::new(vec![ProviderTurnResult {
        response_id: None,
        assistant_content: vec![ContentBlock::Text {
            text: "before move".to_owned(),
        }],
        tool_calls: Vec::new(),
        finish_reason: ProviderFinishReason::Stop,
        usage: TokenUsage::default(),
        continuation: None,
        replay_attachments: Vec::new(),
    }]));

    let cfg = SessionCoordinatorConfig::new(
        EngineId::new(1),
        original_id,
        BranchId::initial(),
        "test-model",
    );
    let mut coordinator = SessionCoordinator::builder(cfg, store.clone(), provider.clone())
        .create_session()
        .await
        .unwrap();
    coordinator.run_turn("hello").await.unwrap();
    drop(coordinator);

    let marker = store
        .mark_session_moved(original_id, "workstation-west")
        .unwrap();

    // Attempt recovery against a non-existent daemon socket -> MUST fail BEFORE forking and
    // leave ZERO orphaned forked sessions in `sessions.sqlite`.
    let missing_socket = temp_dir.join("missing-daemon.sock");
    let resume_cfg = SessionCoordinatorConfig::new(
        EngineId::new(2),
        original_id,
        BranchId::initial(),
        "test-model",
    );
    let result = SessionCoordinator::builder(resume_cfg, store.clone(), provider)
        .with_daemon_socket(&missing_socket)
        .with_daemon_lease_data_dir(&temp_dir)
        .with_daemon_lease_ttl_ms(5_000)
        .recover_session(true)
        .await;

    assert!(
        result.is_err(),
        "recover_session with unreachable daemon socket must fail closed"
    );

    let sessions = store.list_sessions(100, 0).unwrap();
    assert_eq!(
        sessions.len(),
        1,
        "failed daemon recovery must leave zero orphaned forked sessions"
    );
    assert_eq!(sessions.first().unwrap().session_id, original_id);
    assert_eq!(
        store.load_stale_move_marker(original_id).unwrap(),
        Some(marker)
    );

    let _removed = fs::remove_dir_all(&temp_dir);
}
