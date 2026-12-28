//! Calls of built-in tools: prompts, denials, scheduling, and calls that fail beside others.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, BranchId, CapabilitySpec,
    ConflictFootprint, ContentBlock, ExecutionContextScope, FsConstraints, MiddlewareProposal,
    MountMode, PromptContribution, RelativeResourcePath, ResourceHandleId, SchedulingClass,
    SessionId, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutcome, ToolOutput,
};
use oms_kernel::ApprovalMode;
use oms_runtime::{
    ApprovalPolicyConfig, RuntimeError, ToolRegistry, readonly_workspace_authority_layers,
};
use oms_sdk::{
    CancelSignal, Middleware, SdkError, Tool, ToolExecutionContext, TrustedApprovalChannel,
};
use oms_security_runtime::LiveEpochFence;
use oms_storage_sqlite::SqliteSessionStore;
use oms_store::HostGrantStore;
use oms_wire::WireError;
use serde_json::{Value, json};
use tokio::sync::{Barrier, watch};

use crate::{
    RecordingChannel, config, configured_session, denial, journaled_ends, outcomes, session,
};

/// What a [`TestTool`] does when it runs.
#[derive(Clone)]
pub(super) enum Action {
    Finish,
    /// Waits until all earlier calls of the batch ended.
    AwaitEarlier,
    /// Waits until as many calls run as the barrier needs.
    Meet(Arc<Barrier>),
    Sleep(Duration),
    Panic,
    LoseConnection,
}

#[derive(Clone)]
pub(super) struct TestTool {
    descriptor: ToolDescriptor,
    action: Action,
    runs: Arc<AtomicUsize>,
    running: Arc<AtomicUsize>,
    /// Set if two tools that share `running` ever ran at the same time.
    overlapped: Arc<AtomicBool>,
}

impl TestTool {
    pub(super) fn new(tool_id: &str, action: Action) -> Self {
        Self {
            descriptor: ToolDescriptor {
                tool_id: tool_id.to_owned(),
                description: String::new(),
                input_schema_json: json!({ "type": "object" }),
                scheduling_class: SchedulingClass::Exec,
                conflict_footprint: None,
                approval_severity: ApprovalSeverity::Low,
                speculation_class: SpeculationClass::None,
                mount_mode: MountMode::TopLevel,
                required_capabilities: Vec::new(),
            },
            action,
            runs: Arc::default(),
            running: Arc::default(),
            overlapped: Arc::default(),
        }
    }

    fn needing(mut self, capability: CapabilitySpec) -> Self {
        self.descriptor.required_capabilities.push(capability);
        self
    }

    fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Tool for TestTool {
    fn descriptor(&self) -> ToolDescriptor {
        self.descriptor.clone()
    }

    /// `{"network": true}` asks for network access on top of the descriptor.
    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let mut capabilities = self.descriptor.required_capabilities.clone();
        match arguments.get("network") {
            None => {}
            Some(Value::Bool(true)) => capabilities.push(CapabilitySpec::ProcessSpawn {
                allowed_program_handles: Vec::new(),
                allow_network: true,
            }),
            Some(other) => {
                return Err(SdkError::InvalidArgument(format!("bad network: {other}")));
            }
        }
        Ok(capabilities)
    }

    /// `{"lock": "a"}` locks the key `a`.
    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        let key = arguments.get("lock")?.as_str()?;
        Some(ConflictFootprint {
            exclusive_lock_keys: vec![key.to_owned()],
            ..ConflictFootprint::default()
        })
    }

    async fn execute(
        &self,
        _invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        match &self.action {
            Action::Finish => {}
            Action::AwaitEarlier => ctx.earlier_settled.wait().await?,
            Action::Meet(barrier) => {
                tokio::time::timeout(Duration::from_secs(10), barrier.wait())
                    .await
                    .map_err(|_| SdkError::Internal("the other call did not start".to_owned()))?;
            }
            Action::Sleep(duration) => {
                if self.running.fetch_add(1, Ordering::SeqCst) > 0 {
                    self.overlapped.store(true, Ordering::SeqCst);
                }
                tokio::time::sleep(*duration).await;
                self.running.fetch_sub(1, Ordering::SeqCst);
            }
            Action::Panic => panic!("the tool panics"),
            Action::LoseConnection => {
                return Err(SdkError::ConnectionLost(WireError::ProtocolViolation(
                    "bad frame".to_owned(),
                )));
            }
        }
        Ok(ToolOutput::text("done"))
    }
}

fn registry(tools: &[&TestTool]) -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    for tool in tools {
        registry.register_static(Arc::new((*tool).clone())).unwrap();
    }
    registry
}

fn write_access() -> CapabilitySpec {
    CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    }
}

#[tokio::test]
async fn a_panic_or_a_lost_connection_ends_only_its_own_call() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let panics = TestTool::new("panics", Action::Panic);
    let loses = TestTool::new("loses", Action::LoseConnection);
    let slow = TestTool::new("slow", Action::Sleep(Duration::from_millis(50)));
    let batches = vec![
        vec![
            ("panics", json!({})),
            ("loses", json!({})),
            ("slow", json!({})),
        ],
        vec![("slow", json!({}))],
    ];
    let mut coordinator = session(&store, batches)
        .with_tools(registry(&[&panics, &loses, &slow]))
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(
        matches!(results[0], ToolOutcome::OutcomeUnknown { .. }),
        "{results:?}"
    );
    assert!(
        matches!(results[1], ToolOutcome::OutcomeUnknown { .. }),
        "{results:?}"
    );
    assert!(
        matches!(results[2], ToolOutcome::Completed { .. }),
        "{results:?}"
    );

    let next = outcomes(&mut coordinator).await;
    assert!(matches!(next[0], ToolOutcome::Completed { .. }), "{next:?}");
}

#[tokio::test]
async fn an_outcome_is_journaled_while_a_slower_tool_still_runs() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let slow = TestTool::new("slow", Action::Sleep(Duration::from_secs(60)));
    let fast = TestTool::new("fast", Action::Finish);
    let batches = vec![vec![("slow", json!({})), ("fast", json!({}))]];
    let mut coordinator = session(&store, batches)
        .with_tools(registry(&[&slow, &fast]))
        .create_session()
        .await
        .unwrap();

    let wait_for_journal = async {
        while journaled_ends(&store).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        _ = coordinator.run_turn("go") => panic!("the slow tool is still running"),
        () = wait_for_journal => {}
    }
    assert_eq!(journaled_ends(&store).await, ["fast"]);
}

struct BrokenMiddleware;

#[async_trait]
impl Middleware for BrokenMiddleware {
    fn middleware_id(&self) -> &'static str {
        "broken"
    }

    async fn before_tool_authorize(
        &self,
        invocation: &ToolInvocation,
    ) -> Result<MiddlewareProposal, SdkError> {
        if invocation.tool_id == "unlucky" {
            return Err(SdkError::Internal("no answer".to_owned()));
        }
        Ok(MiddlewareProposal::AllowUnchanged)
    }

    async fn contribute_prompt(
        &self,
        _session_id: SessionId,
        _branch_id: BranchId,
        _scope: &ExecutionContextScope,
    ) -> Result<Vec<PromptContribution>, SdkError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn a_failing_middleware_denies_only_the_call_it_checked() {
    for after_approval in [false, true] {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let unlucky = TestTool::new("unlucky", Action::Finish);
        let other = TestTool::new("other", Action::Finish);
        let builder = session(
            &store,
            vec![vec![("unlucky", json!({})), ("other", json!({}))]],
        )
        .with_tools(registry(&[&unlucky, &other]));
        let builder = if after_approval {
            builder.with_post_approval_middleware(Arc::new(BrokenMiddleware))
        } else {
            builder.with_middleware(Arc::new(BrokenMiddleware))
        };
        let mut coordinator = builder.create_session().await.unwrap();

        let results = outcomes(&mut coordinator).await;
        assert!(denial(&results[0]).contains("middleware `broken`"));
        assert!(matches!(results[1], ToolOutcome::Completed { .. }));
        assert_eq!((unlucky.runs(), other.runs()), (0, 1));
        assert_eq!(journaled_ends(&store).await, ["unlucky", "other"]);
    }
}

struct BrokenApprovalChannel;

#[async_trait]
impl TrustedApprovalChannel for BrokenApprovalChannel {
    async fn request_approval(&self, _req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        Err(SdkError::Internal("the terminal is gone".to_owned()))
    }
}

#[tokio::test]
async fn a_failing_approval_channel_denies_the_call() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let write = TestTool::new("write", Action::Finish).needing(write_access());
    let read = TestTool::new("read", Action::Finish);
    let mut coordinator = session(
        &store,
        vec![vec![("write", json!({})), ("read", json!({}))]],
    )
    .with_tools(registry(&[&write, &read]))
    .with_approval_channel(Arc::new(BrokenApprovalChannel))
    .create_session()
    .await
    .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(denial(&results[0]).contains("the terminal is gone"));
    assert!(matches!(results[1], ToolOutcome::Completed { .. }));
    assert_eq!(write.runs(), 0);
}

/// Cancels the turn and leaves the prompt open.
struct CancellingChannel {
    cancel: watch::Sender<bool>,
    requests: AtomicUsize,
}

#[async_trait]
impl TrustedApprovalChannel for CancellingChannel {
    async fn request_approval(&self, _req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.cancel.send(true).unwrap();
        std::future::pending().await
    }
}

#[tokio::test]
async fn cancelling_the_turn_withdraws_an_open_prompt() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let write = TestTool::new("write", Action::Finish).needing(write_access());
    let (cancel, cancelled) = CancelSignal::channel();
    let channel = Arc::new(CancellingChannel {
        cancel,
        requests: AtomicUsize::new(0),
    });
    let batch = vec![("write", json!({})), ("write", json!({}))];
    let mut coordinator = session(&store, vec![batch])
        .with_tools(registry(&[&write]))
        .with_approval_channel(Arc::clone(&channel) as _)
        .create_session()
        .await
        .unwrap();

    let run = coordinator.run_turn_cancellable("go", cancelled);
    let error = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("the run must not wait for the prompt")
        .unwrap_err();
    assert!(matches!(error, RuntimeError::Cancelled), "{error:?}");
    assert_eq!(channel.requests.load(Ordering::SeqCst), 1);
    assert_eq!(write.runs(), 0);
    let recorded: Vec<&ToolOutcome> = coordinator
        .transcript()
        .iter()
        .flat_map(|message| &message.content)
        .filter_map(|block| match block {
            ContentBlock::ToolResult(result) => Some(&result.outcome),
            _ => None,
        })
        .collect();
    assert!(
        matches!(
            recorded[..],
            [
                ToolOutcome::Cancelled {
                    non_execution_proven: true,
                    ..
                },
                ToolOutcome::Cancelled {
                    non_execution_proven: true,
                    ..
                }
            ]
        ),
        "{recorded:?}"
    );
}

#[tokio::test]
async fn the_prompt_follows_what_the_call_can_do() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    // All three state severity `Low`.
    let write = TestTool::new("write", Action::Finish).needing(write_access());
    let read = TestTool::new("read", Action::Finish);
    let channel = RecordingChannel::new(true);
    let batch = vec![
        ("write", json!({})),
        ("read", json!({})),
        ("read", json!({ "network": true })),
        ("read", json!({ "network": "maybe" })),
    ];
    let mut coordinator = session(&store, vec![batch])
        .with_tools(registry(&[&write, &read]))
        .with_approval_channel(Arc::clone(&channel) as _)
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(
        results[..3]
            .iter()
            .all(|outcome| matches!(outcome, ToolOutcome::Completed { .. })),
        "{results:?}"
    );
    assert!(matches!(
        &results[3],
        ToolOutcome::Failed { error_code, .. } if error_code == "invalid_arguments"
    ));

    let requests = channel.requests();
    let asked: Vec<(&str, ApprovalSeverity)> = requests
        .iter()
        .map(|request| (request.binding.tool_id.as_str(), request.severity))
        .collect();
    assert_eq!(
        asked,
        [
            ("write", ApprovalSeverity::Medium),
            ("read", ApprovalSeverity::High)
        ]
    );
    assert!(matches!(
        requests[1].requested_capabilities[..],
        [CapabilitySpec::ProcessSpawn {
            allow_network: true,
            ..
        }]
    ));
    assert!(!requests[0].summary.contains("NETWORK"));
    assert!(requests[1].summary.starts_with("NETWORK: "));
}

#[tokio::test]
async fn a_call_may_not_derive_more_than_the_session_allows() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let read = TestTool::new("read", Action::Finish);
    let workspace = ResourceHandleId::new("workspace").unwrap();
    let channel = RecordingChannel::new(true);
    let mut coordinator = session(
        &store,
        vec![vec![
            ("read", json!({})),
            ("read", json!({ "network": true })),
        ]],
    )
    .with_tools(registry(&[&read]))
    .with_authority_layers(readonly_workspace_authority_layers(&workspace))
    .with_approval_channel(Arc::clone(&channel) as _)
    .create_session()
    .await
    .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(matches!(results[0], ToolOutcome::Completed { .. }));
    assert!(denial(&results[1]).contains("capability denied"));
    assert_eq!(channel.requests(), [] as [ApprovalRequest; 0]);
    assert_eq!(read.runs(), 1);
}

#[tokio::test]
async fn denied_tools_and_restricted_folders_hold_without_prompts() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut config = config();
    config.approval_policy = ApprovalPolicyConfig {
        mode: ApprovalMode::Yolo,
        restricted_paths: vec!["secrets".to_owned()],
        user_denied_tools: ["forbidden".to_owned()].into(),
        ..ApprovalPolicyConfig::default()
    };
    let forbidden = TestTool::new("forbidden", Action::Finish);
    let edit = TestTool::new("edit", Action::Finish).needing(write_access());
    let channel = RecordingChannel::new(false);
    let batch = vec![
        ("forbidden", json!({})),
        ("edit", json!({ "file": "secrets/key" })),
        ("edit", json!({ "output_db": "secrets/key.sqlite" })),
        ("edit", json!({ "file": "src/lib.rs" })),
    ];
    let mut coordinator = configured_session(config, &store, vec![batch])
        .with_tools(registry(&[&forbidden, &edit]))
        .with_approval_channel(Arc::clone(&channel) as _)
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(matches!(
        results[0],
        ToolOutcome::Denied {
            hard_denial: true,
            ..
        }
    ));
    assert_eq!(denial(&results[1]), "the user said no");
    assert_eq!(denial(&results[2]), "the user said no");
    assert!(matches!(results[3], ToolOutcome::Completed { .. }));
    assert_eq!(channel.requests().len(), 2);
}

#[tokio::test]
async fn calls_with_the_same_lock_run_one_after_the_other() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let tool = TestTool::new("tool", Action::Sleep(Duration::from_millis(50)));
    let batch = vec![
        ("tool", json!({ "lock": "build" })),
        ("tool", json!({ "lock": "build" })),
    ];
    let mut coordinator = session(&store, vec![batch])
        .with_tools(registry(&[&tool]))
        .create_session()
        .await
        .unwrap();

    outcomes(&mut coordinator).await;
    assert_eq!(tool.runs(), 2);
    assert!(!tool.overlapped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn calls_with_different_locks_run_side_by_side() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let tool = TestTool::new("tool", Action::Meet(Arc::new(Barrier::new(2))));
    let batch = vec![
        ("tool", json!({ "lock": "build" })),
        ("tool", json!({ "lock": "docs" })),
    ];
    let mut coordinator = session(&store, vec![batch])
        .with_tools(registry(&[&tool]))
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(
        results
            .iter()
            .all(|outcome| matches!(outcome, ToolOutcome::Completed { .. })),
        "{results:?}"
    );
}

#[tokio::test]
async fn a_tool_can_wait_for_the_earlier_calls_of_its_batch() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let slow = TestTool::new("slow", Action::Sleep(Duration::from_millis(50)));
    let waits = TestTool::new("waits", Action::AwaitEarlier);
    let fast = TestTool::new("fast", Action::Finish);
    let batch = vec![
        ("slow", json!({})),
        ("waits", json!({})),
        ("fast", json!({})),
    ];
    let mut coordinator = session(&store, vec![batch])
        .with_tools(registry(&[&slow, &waits, &fast]))
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(matches!(results[1], ToolOutcome::Completed { .. }));
    let ends = journaled_ends(&store).await;
    let position = |name: &str| ends.iter().position(|end| end == name);
    assert!(position("slow") < position("waits"), "{ends:?}");
}

#[tokio::test]
async fn an_epoch_change_by_another_process_stops_a_committed_call() {
    let dir = tempfile::tempdir().unwrap();
    let grants_path = dir.path().join("grants").join("grants.sqlite");
    let grants = HostGrantStore::open(&grants_path).unwrap();
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let tool = TestTool::new("tool", Action::Finish);
    let mut tools = registry(&[&tool]);
    tools.watch_grants(grants);

    // Another process has its own connection to the grant store and no access to the fence.
    let other_process = HostGrantStore::open(&grants_path).unwrap();
    let revoke_once = AtomicBool::new(true);
    let batches = vec![vec![("tool", json!({}))], vec![("tool", json!({}))]];
    let mut coordinator = session(&store, batches)
        .with_epochs(LiveEpochFence::initial())
        .with_tools(tools)
        .with_pre_tool_io_hook(Arc::new(move |_| {
            if revoke_once.swap(false, Ordering::SeqCst) {
                other_process.advance_policy_epoch().unwrap();
            }
        }))
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(denial(&results[0]).contains("stale epoch"));
    assert_eq!(tool.runs(), 0);

    // The next call is approved for the new epoch.
    let results = outcomes(&mut coordinator).await;
    assert!(matches!(results[0], ToolOutcome::Completed { .. }));
}

#[test]
fn the_digest_of_a_built_in_tool_depends_on_its_build_and_its_descriptor() {
    let digest = |identity: &str, tool: &TestTool| {
        let mut registry = ToolRegistry::new();
        registry.set_build_identity(identity);
        registry.register_static(Arc::new(tool.clone())).unwrap();
        registry.get("tool").unwrap().module_digest.clone()
    };
    let tool = TestTool::new("tool", Action::Finish);
    let changed = tool.clone().needing(write_access());
    assert_eq!(digest("app 1", &tool), digest("app 1", &tool));
    assert_ne!(digest("app 1", &tool), digest("app 2", &tool));
    assert_ne!(digest("app 1", &tool), digest("app 1", &changed));
}

#[derive(Clone, Copy)]
enum BuiltinFsKind {
    /// Single-file read (`read_file`): concrete subpath, no directory listing or recursion.
    SingleFileRead,
    /// Recursive directory scan (`grep`, `glob`, `workspace_tree`, `ast_grep`).
    RecursiveRead,
    /// Shallow directory listing (`list_dir`): `allow_list_dir: true, allow_subdirectories: false`.
    ListDir,
    /// Multi-file AST edit (`ast_edit`): recursive read + write.
    AstEdit,
    /// Workspace VCS (`git`): `ProcessSpawn` + workspace-root `FsRead` with no per-call subpath.
    WorkspaceGit,
}

#[derive(Clone)]
struct BuiltinFsTool {
    tool_id: String,
    kind: BuiltinFsKind,
    runs: Arc<AtomicUsize>,
}

impl BuiltinFsTool {
    fn new(tool_id: &str, kind: BuiltinFsKind) -> Self {
        Self {
            tool_id: tool_id.to_owned(),
            kind,
            runs: Arc::default(),
        }
    }

    fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }

    fn single_subpath(arguments: &Value) -> Option<RelativeResourcePath> {
        let raw = arguments.get("path").and_then(Value::as_str)?;
        let parsed = RelativeResourcePath::parse(raw).ok()?;
        (!parsed.is_root()).then_some(parsed)
    }
}

#[async_trait]
impl Tool for BuiltinFsTool {
    fn descriptor(&self) -> ToolDescriptor {
        let workspace = ResourceHandleId::new("workspace").unwrap();
        let required_capabilities = match self.kind {
            BuiltinFsKind::SingleFileRead => vec![CapabilitySpec::FsRead {
                root_handle: workspace,
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(65_536),
                    allow_list_dir: false,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }],
            BuiltinFsKind::RecursiveRead => vec![CapabilitySpec::FsRead {
                root_handle: workspace,
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            }],
            BuiltinFsKind::ListDir => vec![CapabilitySpec::FsRead {
                root_handle: workspace,
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }],
            BuiltinFsKind::AstEdit => vec![
                CapabilitySpec::FsRead {
                    root_handle: workspace.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
                CapabilitySpec::FsWrite {
                    root_handle: workspace,
                    subpath: None,
                    max_write_bytes: None,
                },
            ],
            BuiltinFsKind::WorkspaceGit => vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![ResourceHandleId::new("git").unwrap()],
                    allow_network: false,
                },
                CapabilitySpec::FsRead {
                    root_handle: workspace,
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
            ],
        };
        ToolDescriptor {
            tool_id: self.tool_id.clone(),
            description: "built-in filesystem regression tool".to_owned(),
            input_schema_json: json!({ "type": "object" }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities,
        }
    }

    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let workspace = ResourceHandleId::new("workspace").unwrap();
        let subpath = Self::single_subpath(arguments);
        Ok(match self.kind {
            BuiltinFsKind::SingleFileRead => vec![CapabilitySpec::FsRead {
                root_handle: workspace,
                subpath,
                constraints: FsConstraints {
                    max_read_bytes: Some(65_536),
                    allow_list_dir: false,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }],
            BuiltinFsKind::RecursiveRead => vec![CapabilitySpec::FsRead {
                root_handle: workspace,
                subpath,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            }],
            BuiltinFsKind::ListDir => vec![CapabilitySpec::FsRead {
                root_handle: workspace,
                subpath,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }],
            BuiltinFsKind::AstEdit => vec![
                CapabilitySpec::FsRead {
                    root_handle: workspace.clone(),
                    subpath: subpath.clone(),
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
                CapabilitySpec::FsWrite {
                    root_handle: workspace,
                    subpath,
                    max_write_bytes: None,
                },
            ],
            BuiltinFsKind::WorkspaceGit => vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![ResourceHandleId::new("git").unwrap()],
                    allow_network: false,
                },
                CapabilitySpec::FsRead {
                    root_handle: workspace,
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
            ],
        })
    }

    async fn execute(
        &self,
        _invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::text("ok"))
    }
}

struct ScopeApprovingChannel {
    scope: ExecutionContextScope,
    requests: std::sync::Mutex<Vec<ApprovalRequest>>,
}

impl ScopeApprovingChannel {
    fn new(scope: ExecutionContextScope) -> Arc<Self> {
        Arc::new(Self {
            scope,
            requests: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

#[async_trait]
impl TrustedApprovalChannel for ScopeApprovingChannel {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        self.requests.lock().unwrap().push(req.clone());
        Ok(ApprovalDecision::ApprovedForScope {
            binding: req.binding,
            scope: self.scope.clone(),
            decided_at_unix_ms: 1,
        })
    }
}

#[tokio::test]
async fn builtin_workspace_scanning_tools_require_restricted_path_approval_under_yolo() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut cfg = config();
    cfg.approval_policy = ApprovalPolicyConfig {
        mode: ApprovalMode::Yolo,
        restricted_paths: vec!["secrets".to_owned()],
        ..ApprovalPolicyConfig::default()
    };

    let grep = BuiltinFsTool::new("grep", BuiltinFsKind::RecursiveRead);
    let glob = BuiltinFsTool::new("glob", BuiltinFsKind::RecursiveRead);
    let workspace_tree = BuiltinFsTool::new("workspace_tree", BuiltinFsKind::RecursiveRead);
    let list_dir = BuiltinFsTool::new("list_dir", BuiltinFsKind::ListDir);
    let ast_grep = BuiltinFsTool::new("ast_grep", BuiltinFsKind::RecursiveRead);
    let ast_edit = BuiltinFsTool::new("ast_edit", BuiltinFsKind::AstEdit);
    let git = BuiltinFsTool::new("git", BuiltinFsKind::WorkspaceGit);
    let read_file = BuiltinFsTool::new("read_file", BuiltinFsKind::SingleFileRead);

    let mut tools = ToolRegistry::new();
    for tool in [
        &grep,
        &glob,
        &workspace_tree,
        &list_dir,
        &ast_grep,
        &ast_edit,
        &git,
        &read_file,
    ] {
        tools.register_static(Arc::new(tool.clone())).unwrap();
    }

    let channel = RecordingChannel::new(false);
    let batch = vec![
        // Unscoped / root-level workspace-scanning calls MUST prompt even under ApprovalMode::Yolo.
        ("grep", json!({ "pattern": "API_KEY" })),
        ("grep", json!({ "pattern": "API_KEY", "path": "." })),
        ("glob", json!({ "pattern": "*.key" })),
        ("workspace_tree", json!({})),
        ("list_dir", json!({})),
        ("ast_grep", json!({ "pattern": "fn $NAME()" })),
        ("ast_edit", json!({ "ops": [] })),
        ("git", json!({ "operation": "status" })),
        ("read_file", json!({ "path": "secrets/token.txt" })),
        // Explicitly scoped calls outside `secrets` MUST still pass under Yolo without prompts.
        ("grep", json!({ "pattern": "fn", "path": "public" })),
        ("glob", json!({ "pattern": "*.rs", "path": "public" })),
        ("workspace_tree", json!({ "path": "public" })),
        ("list_dir", json!({ "path": "public" })),
        (
            "ast_grep",
            json!({ "pattern": "fn $NAME()", "path": "public" }),
        ),
        ("ast_edit", json!({ "ops": [], "path": "public/app.rs" })),
        ("read_file", json!({ "path": "public/readme.md" })),
    ];

    let mut coordinator = configured_session(cfg, &store, vec![batch])
        .with_tools(tools)
        .with_approval_channel(Arc::clone(&channel) as _)
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    for (idx, outcome) in results[..9].iter().enumerate() {
        assert_eq!(
            denial(outcome),
            "the user said no",
            "restricted/unscoped call #{idx} must require interactive approval under Yolo"
        );
    }
    for (idx, outcome) in results[9..].iter().enumerate() {
        assert!(
            matches!(outcome, ToolOutcome::Completed { .. }),
            "safe scoped call #{idx} should complete without prompt, got {outcome:?}"
        );
    }

    assert_eq!(channel.requests().len(), 9);
    assert_eq!(git.runs(), 0);
    assert_eq!(grep.runs(), 1);
    assert_eq!(glob.runs(), 1);
    assert_eq!(workspace_tree.runs(), 1);
    assert_eq!(list_dir.runs(), 1);
    assert_eq!(ast_grep.runs(), 1);
    assert_eq!(ast_edit.runs(), 1);
    assert_eq!(read_file.runs(), 1);
}

#[tokio::test]
async fn builtin_directory_tools_over_parent_of_restricted_path_prompt_and_never_cache() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let mut cfg = config();
    cfg.approval_policy = ApprovalPolicyConfig {
        mode: ApprovalMode::Yolo,
        restricted_paths: vec!["src/secrets".to_owned()],
        ..ApprovalPolicyConfig::default()
    };

    let grep = BuiltinFsTool::new("grep", BuiltinFsKind::RecursiveRead);
    let glob = BuiltinFsTool::new("glob", BuiltinFsKind::RecursiveRead);
    let workspace_tree = BuiltinFsTool::new("workspace_tree", BuiltinFsKind::RecursiveRead);
    let list_dir = BuiltinFsTool::new("list_dir", BuiltinFsKind::ListDir);
    let ast_grep = BuiltinFsTool::new("ast_grep", BuiltinFsKind::RecursiveRead);
    let ast_edit = BuiltinFsTool::new("ast_edit", BuiltinFsKind::AstEdit);
    let read_file = BuiltinFsTool::new("read_file", BuiltinFsKind::SingleFileRead);

    let mut tools = ToolRegistry::new();
    for tool in [
        &grep,
        &glob,
        &workspace_tree,
        &list_dir,
        &ast_grep,
        &ast_edit,
        &read_file,
    ] {
        tools.register_static(Arc::new(tool.clone())).unwrap();
    }

    let channel = ScopeApprovingChannel::new(cfg.context_scope.clone());
    let batch = vec![
        ("grep", json!({ "pattern": "x", "path": "src" })),
        // Repeating the exact same call must NOT reuse a cached scope approval.
        ("grep", json!({ "pattern": "x", "path": "src" })),
        ("glob", json!({ "pattern": "*.rs", "path": "src" })),
        ("workspace_tree", json!({ "path": "src" })),
        ("list_dir", json!({ "path": "src" })),
        (
            "ast_grep",
            json!({ "pattern": "fn $F()", "paths": ["public", "src"] }),
        ),
        ("ast_edit", json!({ "ops": [], "path": "src" })),
        // Single-file read of a sibling file inside `src/` is safe and must NOT prompt.
        ("read_file", json!({ "path": "src/main.rs" })),
    ];

    let mut coordinator = configured_session(cfg, &store, vec![batch])
        .with_tools(tools)
        .with_approval_channel(Arc::clone(&channel) as _)
        .create_session()
        .await
        .unwrap();

    let results = outcomes(&mut coordinator).await;
    assert!(
        results
            .iter()
            .all(|outcome| matches!(outcome, ToolOutcome::Completed { .. })),
        "{results:?}"
    );
    assert_eq!(
        channel.count(),
        7,
        "all 7 parent-directory scanning calls (including duplicate grep) must prompt uncacheably"
    );
    assert_eq!(read_file.runs(), 1);
}
