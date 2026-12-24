//! Turns that fail or are interrupted, and what a later run or process makes of them
//! (RFC-0001 §2.2, §4.4, Scenarios 4 and 11).

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test code"
)]

#[path = "turn_recovery/branches.rs"]
mod branches;
#[path = "turn_recovery/crashes.rs"]
mod crashes;
#[path = "turn_recovery/forgotten_memory.rs"]
mod forgotten_memory;
#[path = "turn_recovery/lost_answers.rs"]
mod lost_answers;
#[path = "turn_recovery/provider_calls.rs"]
mod provider_calls;

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, ArtifactDigest, BlobRef, BranchId, CanonicalMessage, ContentBlock,
    ContentDigest, EngineId, ExecutionContextScope, ExecutionOwner, LogicalCallId, ModuleId,
    ModuleIdentity, ModuleTransport, MountMode, ProjectionConstraints, PromptContribution,
    PromptRegion, ProviderCallId, ProviderEvent, ProviderFinishReason, ProviderRequestPlan,
    ProviderTurnResult, PublisherId, RetentionRecord, SchedulingClass, SessionId, SpeculationClass,
    StoreTrustRootId, TargetTriple, TokenUsage, ToolCallSpec, ToolDescriptor, ToolInvocation,
    ToolOutcome, ToolOutput, TrustClass,
};
use oms_provider_support::ProjectionOutline;
use oms_runtime::{
    InMemoryBlobLoader, SessionCoordinator, SessionCoordinatorBuilder, SessionCoordinatorConfig,
    ToolRegistry,
};
use oms_sdk::{MemorySystem, Provider, SdkError, Tool, ToolExecutionContext};
use oms_storage_sqlite::SqliteSessionStore;
use semver::Version;
use serde_json::json;
use tokio::sync::{Notify, mpsc};

const SESSION: SessionId = SessionId::new(1);
const BRANCH: BranchId = BranchId::new(1);
const ACKNOWLEDGED_AT: u64 = 1_700_000_000_500;

/// What the provider does with one request.
#[expect(
    clippy::large_enum_variant,
    reason = "a test has a handful of replies, so their size does not matter"
)]
enum Reply {
    Turn(ProviderTurnResult),
    Error {
        acknowledged: bool,
        error: SdkError,
    },
    /// Never answer.
    Hang,
}

struct TestProvider {
    replies: Mutex<VecDeque<Reply>>,
    plans: Mutex<Vec<ProviderRequestPlan>>,
    hanging: Notify,
    /// Never state the constraints of a plan, so that a run stops before it dispatches.
    withholds_constraints: AtomicBool,
}

impl TestProvider {
    fn new(replies: Vec<Reply>) -> Arc<Self> {
        Arc::new(Self {
            replies: Mutex::new(replies.into()),
            plans: Mutex::new(Vec::new()),
            hanging: Notify::new(),
            withholds_constraints: AtomicBool::new(false),
        })
    }

    fn plans(&self) -> Vec<ProviderRequestPlan> {
        self.plans.lock().unwrap().clone()
    }
}

#[async_trait]
impl Provider for TestProvider {
    fn provider_id(&self) -> &'static str {
        "test-provider"
    }

    /// Built like the constraints of the real providers with signed reasoning.
    async fn projection_constraints(
        &self,
        plan: &ProviderRequestPlan,
    ) -> Result<ProjectionConstraints, SdkError> {
        if self.withholds_constraints.load(Ordering::SeqCst) {
            self.hanging.notify_one();
            std::future::pending::<()>().await;
        }
        let mut outline = ProjectionOutline::new(&plan.messages);
        outline.protect_signed_reasoning();
        Ok(outline.into_constraints(&[], 0))
    }

    async fn stream_turn(
        &self,
        plan: ProviderRequestPlan,
        event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError> {
        self.plans.lock().unwrap().push(plan);
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("a scripted reply for every request");
        let acknowledgement = ProviderEvent::RequestAcknowledged {
            response_id: None,
            acknowledged_at_unix_ms: ACKNOWLEDGED_AT,
        };
        match reply {
            Reply::Turn(turn) => {
                event_tx.send(acknowledgement).await.unwrap();
                Ok(turn)
            }
            Reply::Error {
                acknowledged,
                error,
            } => {
                if acknowledged {
                    event_tx.send(acknowledgement).await.unwrap();
                }
                Err(error)
            }
            Reply::Hang => {
                self.hanging.notify_one();
                std::future::pending().await
            }
        }
    }
}

/// Returns its contributions for the first query, and nothing after that.
struct OnceMemory {
    identity: ModuleIdentity,
    contributions: Mutex<Vec<PromptContribution>>,
    queries: AtomicUsize,
}

impl OnceMemory {
    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl MemorySystem for OnceMemory {
    fn module_identity(&self) -> &ModuleIdentity {
        &self.identity
    }

    async fn retrieve_contributions(
        &self,
        _session_id: SessionId,
        _branch_id: BranchId,
        _query: &str,
        _scope: &ExecutionContextScope,
    ) -> Result<Vec<PromptContribution>, SdkError> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        Ok(std::mem::take(&mut *self.contributions.lock().unwrap()))
    }

    async fn retain_exchange(
        &self,
        _record: RetentionRecord,
        _payload: &[u8],
        _scope: &ExecutionContextScope,
    ) -> Result<(), SdkError> {
        Ok(())
    }

    async fn delete_scope(&self, _scope: &ExecutionContextScope) -> Result<(), SdkError> {
        Ok(())
    }
}

/// A memory system with one note for each given placement, and the loader for their text.
fn memory_with(placements: &[PromptRegion]) -> (Arc<OnceMemory>, Arc<InMemoryBlobLoader>) {
    let identity = ModuleIdentity {
        store_trust_root_id: StoreTrustRootId::new("local-builtin").unwrap(),
        publisher_id: PublisherId::new("oms-dev").unwrap(),
        module_id: ModuleId::new("once-memory").unwrap(),
        version: Version::new(0, 1, 0),
        target_triple: TargetTriple::new("host").unwrap(),
        transport: ModuleTransport::StaticRust,
        artifact_digest: ArtifactDigest::sha256_of(b"once-memory"),
    };
    let mut loader = InMemoryBlobLoader::new();
    let mut contributions = Vec::new();
    for (index, placement) in placements.iter().enumerate() {
        let text = format!("note {index}");
        let digest = ContentDigest::sha256_of(text.as_bytes());
        let content_ref = BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).unwrap();
        loader.insert(content_ref.clone(), text.into_bytes());
        contributions.push(PromptContribution {
            module_identity: identity.clone(),
            contribution_id: format!("note-{index}"),
            placement: *placement,
            trust_class: TrustClass::TrustedStatic,
            priority: 1,
            scope: ExecutionContextScope::Session {
                session_id: SESSION,
                branch_id: BRANCH,
            },
            content_ref,
            estimated_cost: 1,
            provenance: "test".to_owned(),
        });
    }
    (
        Arc::new(OnceMemory {
            identity,
            contributions: Mutex::new(contributions),
            queries: AtomicUsize::new(0),
        }),
        Arc::new(loader),
    )
}

/// Counts how often it runs.
struct TouchTool {
    executions: Arc<AtomicUsize>,
}

#[async_trait]
impl Tool for TouchTool {
    fn descriptor(&self) -> ToolDescriptor {
        touch_descriptor()
    }

    async fn execute(
        &self,
        _invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::text("touched"))
    }
}

fn touch_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        tool_id: "touch".to_owned(),
        description: "Touches something".to_owned(),
        input_schema_json: json!({ "type": "object" }),
        scheduling_class: SchedulingClass::Read,
        conflict_footprint: None,
        approval_severity: ApprovalSeverity::Low,
        speculation_class: SpeculationClass::None,
        mount_mode: MountMode::TopLevel,
        required_capabilities: Vec::new(),
    }
}

fn touch_tools(executions: &Arc<AtomicUsize>) -> ToolRegistry {
    let mut tools = ToolRegistry::new();
    tools
        .register_static(Arc::new(TouchTool {
            executions: Arc::clone(executions),
        }))
        .unwrap();
    tools
}

fn text_turn(text: &str) -> ProviderTurnResult {
    ProviderTurnResult {
        response_id: None,
        assistant_content: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        tool_calls: Vec::new(),
        finish_reason: ProviderFinishReason::Stop,
        usage: TokenUsage::default(),
        replay_attachments: Vec::new(),
        continuation: None,
    }
}

/// A response that calls `touch` once for each native call ID.
fn touch_turn(native_ids: &[&str]) -> ProviderTurnResult {
    let tool_calls: Vec<ToolCallSpec> = native_ids
        .iter()
        .map(|native_id| ToolCallSpec {
            logical_call_id: LogicalCallId::new(1),
            provider_call_id: Some(ProviderCallId::new(*native_id).unwrap()),
            provider_item_id: None,
            execution_owner: ExecutionOwner::Host,
            tool_name: "touch".to_owned(),
            arguments_json: json!({}),
        })
        .collect();
    ProviderTurnResult {
        assistant_content: tool_calls
            .iter()
            .cloned()
            .map(ContentBlock::ToolCall)
            .collect(),
        tool_calls,
        finish_reason: ProviderFinishReason::ToolCalls,
        ..text_turn("")
    }
}

/// A session of a new engine, as another process would open it.
fn engine(store: &SqliteSessionStore, provider: &Arc<TestProvider>) -> SessionCoordinatorBuilder {
    let engine_id: EngineId = store.allocate_engine_id().unwrap();
    SessionCoordinator::builder(
        SessionCoordinatorConfig::new(engine_id, SESSION, BRANCH, "test-model"),
        store.clone(),
        Arc::clone(provider) as Arc<dyn Provider>,
    )
}

fn tool_outcomes(messages: &[CanonicalMessage]) -> Vec<&'static str> {
    messages
        .iter()
        .flat_map(|message| &message.content)
        .filter_map(|block| match block {
            ContentBlock::ToolResult(result) => Some(match &result.outcome {
                ToolOutcome::Completed { .. } => "completed",
                ToolOutcome::Cancelled {
                    non_execution_proven: true,
                    ..
                } => "never ran",
                ToolOutcome::OutcomeUnknown { .. } => "unknown",
                other => panic!("unexpected outcome {other:?}"),
            }),
            _ => None,
        })
        .collect()
}
