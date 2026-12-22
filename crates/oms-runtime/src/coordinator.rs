//! Single serialized mutation authority (`SessionCoordinator`) orchestrating the
//! Verus-verified `oms-kernel` reducer, durable SQLite WAL storage, deterministic
//! `PromptPlanner`, streaming secret redactor, and concurrent tool execution
//! (RFC-0001 §§2–4, §7 Phases 1B–1E, Scenarios 1–15).

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use oms_compaction_kernel::{
    ShakeSpanItem, ShakeStage, find_valid_middle_cut, fits_hysteresis_budget,
    select_minimal_shake_stage, stage_cost, validate_span_items,
};
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, ArtifactDigest, AuthorizationBinding,
    AuthorizationDomain, BatchId, BlobRef, BranchId, CanonicalMessage, CapabilitySpec,
    ContentBlock, ContentDigest, Continuation, DeliveryState, EffectId, EffectLifecycleState,
    EngineEvent, EngineId, ExecutionContextScope, ExecutionOwner, IdempotencyKey, InjectionReceipt,
    JournalEntry, LeaseEpoch, LogicalCallId, MessageRole, MiddlewareProposal, ModuleId,
    PromptRegion, ProviderEvent, ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult,
    RelativeResourcePath, ReplayAttachment, ResourceHandleId, RetentionRecord, RetentionStatus,
    RunId, SESSION_SCHEMA_VERSION, SessionHeader, SessionId, StorageFence, TokenUsage,
    ToolCallSpec, ToolInvocation, ToolOutcome, ToolOutput, ToolProgressUpdate, ToolResultBlock,
    TrajectoryEvent, TurnId,
};
use oms_kernel::{
    self, ApprovalBinding, ApprovalChannel, ApprovalMode, AuthorityLayers, CallProposal,
    ContributionIdAllocator, ContributionRecord, DenyReason, EffectCall, EntryKind,
    FencedWriteGuard, FrontierScheduler, KernelError, LateEvidenceDisposition, LeaseState,
    LogicalCallIdAllocator as KernelLogicalCallIdAllocator, MoveState as KernelMoveState,
    NativeCorrelationPolicy, NonExecutionProof, PolicyDecision, PolicyEvalInput,
    ProgressClassification, Revision as KernelRevision, SessionArena, TurnBatch,
    WriterId as KernelWriterId, admit_capability, evaluate_policy,
};
use oms_memory_local::{LocalMemorySystem, PromptPlanner, ReplayResult};
use oms_sdk::{
    CancelSignal, HostCapProxy, MemorySystem, Middleware, ProgressReporter, ProgressSink, Provider,
    SdkError, SessionStore, Tool, ToolExecutionContext, TrajectoryObserver, TrustedApprovalChannel,
};
use oms_security_runtime::{ConfinedFsCapBroker, LiveEpochFence, StreamingLiteralRedactor};
use oms_storage_sqlite::{
    GroupedExchangeCommit, SessionIdCounters, SqliteSessionStore, UNSCOPED_BLOB_SCOPE,
    context_blob_scope, session_blob_scope,
};
use oms_wire::WireError;
use semver::Version;
use serde_json::{Value, json};
use tokio::{
    sync::{broadcast, mpsc},
    task::JoinSet,
};

use crate::{
    error::{CrashFaultPoint, RuntimeError},
    kernel_bridge::{
        approval_context_from_binding, canonical_native_call_id, canonical_op_content_digest,
        canonical_op_digest, canonical_tool_id, capability_sets_from_specs,
        content_digest_from_json, digest256_from_bytes, digest256_from_content_digest,
        from_kernel_effect_state, from_kernel_logical_call_id, non_empty_error_payload,
        to_kernel_batch_id, to_kernel_branch_id, to_kernel_effect_id, to_kernel_execution_owner,
        to_kernel_logical_call_id, to_kernel_scheduling_class, to_kernel_turn_id,
        unbounded_authority_layers, validate_json_schema,
    },
    tool_host::{RegisteredTool, ToolBackend, ToolRegistry},
};

/// Default prompt byte budget for [`PromptPlanner::plan`].
pub const DEFAULT_PROMPT_BUDGET_BYTES: usize = 256 * 1024;

/// Default maximum multi-turn provider/tool loop steps per [`SessionCoordinator::run_turn`].
pub const DEFAULT_MAX_TURN_STEPS: usize = 16;

/// Default broadcast channel capacity for public [`EngineEvent`] subscribers.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Bytes of argument values shown in an approval prompt, shared between all arguments.
const MAX_APPROVAL_ARGUMENT_BYTES: usize = 4 * 1024;

/// Most arguments shown in an approval prompt.
const MAX_APPROVAL_FIELDS: usize = 64;

/// Longest argument name shown in an approval prompt.
const MAX_APPROVAL_NAME_BYTES: usize = 128;

/// Optional deterministic test hook invoked immediately after durable `DispatchCommitted`
/// and immediately before broker pre-I/O revalidation (e.g. for Scenario 10 lease takeover tests).
pub type PreToolIoHook = Arc<dyn Fn(LogicalCallId) + Send + Sync>;

// ============================================================================
// Contribution Content Loader Abstraction
// ============================================================================

/// Resolves raw bytes referenced by [`oms_contracts::PromptContribution::content_ref`]
/// during [`PromptPlanner::plan`].
pub trait ContributionBlobLoader: Send + Sync {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError>;
}

impl ContributionBlobLoader for LocalMemorySystem {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.load_contribution_bytes(blob_ref)
    }
}

impl ContributionBlobLoader for SqliteSessionStore {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.load_blob_scoped(blob_ref, UNSCOPED_BLOB_SCOPE)
    }
}

/// Simple in-memory [`ContributionBlobLoader`] for tests and custom memory backends.
#[derive(Debug, Default, Clone)]
pub struct InMemoryBlobLoader {
    blobs: HashMap<BlobRef, Vec<u8>>,
}

impl InMemoryBlobLoader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, blob_ref: BlobRef, bytes: Vec<u8>) {
        self.blobs.insert(blob_ref, bytes);
    }
}

impl ContributionBlobLoader for InMemoryBlobLoader {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.blobs
            .get(blob_ref)
            .cloned()
            .ok_or_else(|| SdkError::NotFound(format!("in-memory blob `{blob_ref}` not found")))
    }
}

// ============================================================================
// Built-In Trusted Approval Channels & Policy Config
// ============================================================================

/// Trusted approval channel that approves every request bound strictly to its exact
/// [`AuthorizationBinding`]. Useful for automated workflows and tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoApproveTrustedChannel;

#[async_trait]
impl TrustedApprovalChannel for AutoApproveTrustedChannel {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        Ok(ApprovalDecision::ApprovedOnce {
            binding: req.binding,
            decided_at_unix_ms: now_unix_ms(),
        })
    }
}

/// Trusted approval channel that denies every interactive approval prompt (fail-closed default).
#[derive(Debug, Clone)]
pub struct DenyAllApprovalChannel {
    pub reason: String,
    pub hard_denial: bool,
}

impl Default for DenyAllApprovalChannel {
    fn default() -> Self {
        Self {
            reason: "interactive approval denied by default fail-closed channel".to_owned(),
            hard_denial: false,
        }
    }
}

#[async_trait]
impl TrustedApprovalChannel for DenyAllApprovalChannel {
    async fn request_approval(&self, _req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        Ok(ApprovalDecision::Denied {
            reason: self.reason.clone(),
            hard_denial: self.hard_denial,
            decided_at_unix_ms: now_unix_ms(),
        })
    }
}

/// Policy and interactive approval settings evaluated via `oms_kernel::evaluate_policy`.
#[derive(Debug, Clone)]
pub struct ApprovalPolicyConfig {
    /// Operator approval UX mode (`Default`, `PromptAll`, `Yolo`).
    pub mode: ApprovalMode,
    /// Origin channel tag passed to `oms_kernel::ApprovalBinding::mint` (must be `TrustedApprovalUi`).
    pub channel_kind: ApprovalChannel,
    /// Restricted path prefixes that ALWAYS force an uncacheable prompt (even under `Yolo`).
    pub restricted_paths: Vec<String>,
    /// Tools subject to hard `ToolDeny` (precedes everything).
    pub denied_tools: BTreeSet<String>,
    /// Tools subject to hard `UserDeny` (precedes capability check and `RestrictedFolder`).
    pub user_denied_tools: BTreeSet<String>,
    /// Minimum [`ApprovalSeverity`] that triggers an interactive approval prompt under `Default` mode.
    pub prompt_severity_threshold: ApprovalSeverity,
    /// When post-approval middleware mutates arguments (`KernelError::ApprovalInvalidated`):
    /// - `false` (default, fail-closed): deny the call immediately without dispatch.
    /// - `true`: re-request fresh approval over `TrustedApprovalChannel` bound to the mutated op.
    pub reauthorize_on_invalidation: bool,
}

impl Default for ApprovalPolicyConfig {
    fn default() -> Self {
        Self {
            mode: ApprovalMode::Default,
            channel_kind: ApprovalChannel::TrustedApprovalUi,
            restricted_paths: Vec::new(),
            denied_tools: BTreeSet::new(),
            user_denied_tools: BTreeSet::new(),
            prompt_severity_threshold: ApprovalSeverity::Medium,
            reauthorize_on_invalidation: false,
        }
    }
}

// ============================================================================
// Coordinator Reports & Configuration
// ============================================================================

/// Summary of one incomplete journaled effect conservatively reconciled during startup recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredEffect {
    pub effect_id: Option<EffectId>,
    pub logical_call_id: Option<LogicalCallId>,
    pub tool_name: Option<String>,
    pub previous_state: EffectLifecycleState,
    pub final_state: EffectLifecycleState,
}

/// Live snapshot of the coordinator's currently executing `(run_id, turn_id)` (`H19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveRunHandle {
    pub run_id: RunId,
    pub turn_id: TurnId,
}

/// Verified compaction summary returned by [`SessionCoordinator::compact_session`] (`H27`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionResult {
    pub before_tokens: u64,
    pub after_tokens: u64,
    pub messages_before: usize,
    pub messages_after: usize,
    pub stage_applied: u8,
    pub continuation_invalidated: bool,
}

/// Result returned by [`SessionCoordinator::recover_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub lease_epoch: LeaseEpoch,
    pub revision: u64,
    pub recovered_effects: Vec<RecoveredEffect>,
    pub recovered_provider_outcomes: usize,
    pub recovered_unknown_receipts: Vec<String>,
    pub replayed_contributions: ReplayResult,
    pub pending_retention_count: usize,
}

/// Summary returned by [`SessionCoordinator::run_turn`].
#[derive(Debug, Clone)]
pub struct TurnSummary {
    pub run_id: RunId,
    pub turn_id: TurnId,
    pub steps_executed: usize,
    pub final_text: String,
    pub finish_reason: ProviderFinishReason,
    pub tool_results: Vec<ToolResultBlock>,
    pub frozen_receipts: Vec<InjectionReceipt>,
    pub replayed_receipt_ids: Vec<String>,
    pub approval_invalidations: usize,
    pub broker_stale_epoch_rejections: usize,
    pub usage: TokenUsage,
}

/// Core configuration for constructing or recovering a [`SessionCoordinator`].
#[derive(Debug, Clone)]
pub struct SessionCoordinatorConfig {
    pub engine_id: EngineId,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub context_scope: ExecutionContextScope,
    pub authorization_domain: AuthorizationDomain,
    pub model: String,
    pub system_instructions: String,
    pub prompt_budget_bytes: usize,
    pub max_turn_steps: usize,
    pub native_correlation_policy: NativeCorrelationPolicy,
    /// When `false` (default), resumed sessions replay frozen adopted `InjectionReceipt`s
    /// without re-querying `MemorySystem::retrieve_contributions` (RFC-0001 Scenario 11).
    pub retrieve_memory_on_resume: bool,
    pub approval_policy: ApprovalPolicyConfig,
}

impl SessionCoordinatorConfig {
    /// Construct a default configuration for `(engine_id, session_id, branch_id)`.
    pub fn new(
        engine_id: EngineId,
        session_id: SessionId,
        branch_id: BranchId,
        model: impl Into<String>,
    ) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "the formatted domain is non-empty ASCII without NUL and far below the 256-byte limit"
        )]
        let auth_domain = AuthorizationDomain::new(format!(
            "session:{}:branch:{}",
            session_id.as_u64(),
            branch_id.as_u64()
        ))
        .expect("formatted AuthorizationDomain is valid");
        Self {
            engine_id,
            session_id,
            branch_id,
            context_scope: ExecutionContextScope::Session {
                session_id,
                branch_id,
            },
            authorization_domain: auth_domain,
            model: model.into(),
            system_instructions: String::new(),
            prompt_budget_bytes: DEFAULT_PROMPT_BUDGET_BYTES,
            max_turn_steps: DEFAULT_MAX_TURN_STEPS,
            native_correlation_policy: NativeCorrelationPolicy::RequireUniqueNonEmpty,
            retrieve_memory_on_resume: false,
            approval_policy: ApprovalPolicyConfig::default(),
        }
    }
}

/// Fluent builder for constructing or recovering a [`SessionCoordinator`].
pub struct SessionCoordinatorBuilder {
    config: SessionCoordinatorConfig,
    store: SqliteSessionStore,
    provider: Arc<dyn Provider>,
    epochs: LiveEpochFence,
    memory: Option<Arc<dyn MemorySystem>>,
    contribution_loader: Option<Arc<dyn ContributionBlobLoader>>,
    planner: PromptPlanner,
    middlewares: Vec<Arc<dyn Middleware>>,
    post_approval_middlewares: Vec<Arc<dyn Middleware>>,
    observers: Vec<Arc<dyn TrajectoryObserver>>,
    approval_channel: Arc<dyn TrustedApprovalChannel>,
    authority_layers: AuthorityLayers,
    redactor: Option<StreamingLiteralRedactor>,
    event_tx: Option<broadcast::Sender<EngineEvent>>,
    tools: ToolRegistry,
    host_caps: Option<Arc<dyn HostCapProxy>>,
    crash_hook: Option<CrashFaultPoint>,
    pre_tool_io_hook: Option<PreToolIoHook>,
    revoked_scopes: Vec<ExecutionContextScope>,
}

impl SessionCoordinatorBuilder {
    /// Start building a [`SessionCoordinator`] backed by `store` and `provider`.
    pub fn new(
        config: SessionCoordinatorConfig,
        store: SqliteSessionStore,
        provider: Arc<dyn Provider>,
    ) -> Self {
        Self {
            config,
            store,
            provider,
            epochs: LiveEpochFence::initial(),
            memory: None,
            contribution_loader: None,
            planner: PromptPlanner::default(),
            middlewares: Vec::new(),
            post_approval_middlewares: Vec::new(),
            observers: Vec::new(),
            approval_channel: Arc::new(DenyAllApprovalChannel::default()),
            authority_layers: unbounded_authority_layers(),
            redactor: None,
            event_tx: None,
            tools: ToolRegistry::new(),
            host_caps: None,
            crash_hook: None,
            pre_tool_io_hook: None,
            revoked_scopes: Vec::new(),
        }
    }

    pub fn with_epochs(mut self, epochs: LiveEpochFence) -> Self {
        self.epochs = epochs;
        self
    }

    pub fn with_memory(
        mut self,
        memory: Arc<dyn MemorySystem>,
        loader: Option<Arc<dyn ContributionBlobLoader>>,
    ) -> Self {
        self.memory = Some(memory);
        self.contribution_loader = loader;
        self
    }

    pub fn with_contribution_loader(mut self, loader: Arc<dyn ContributionBlobLoader>) -> Self {
        self.contribution_loader = Some(loader);
        self
    }

    /// Convenience helper wiring a [`LocalMemorySystem`] as both [`MemorySystem`] and
    /// [`ContributionBlobLoader`].
    pub fn with_local_memory(mut self, memory: Arc<LocalMemorySystem>) -> Self {
        let loader: Arc<dyn ContributionBlobLoader> =
            Arc::clone(&memory) as Arc<dyn ContributionBlobLoader>;
        let mem: Arc<dyn MemorySystem> = memory;
        self.memory = Some(mem);
        self.contribution_loader = Some(loader);
        self
    }

    pub fn with_planner(mut self, planner: PromptPlanner) -> Self {
        self.planner = planner;
        self
    }

    pub fn with_middleware(mut self, middleware: Arc<dyn Middleware>) -> Self {
        self.middlewares.push(middleware);
        self
    }

    /// Register a post-approval middleware hook evaluated AFTER `ApprovalBinding::mint(...)`
    /// to enforce TOCTOU invalidation via `oms_kernel::ApprovalBinding::revalidate` (Scenario 5).
    pub fn with_post_approval_middleware(mut self, middleware: Arc<dyn Middleware>) -> Self {
        self.post_approval_middlewares.push(middleware);
        self
    }

    /// Attach a Slot 2 companion [`TrajectoryObserver`] (such as `ObservationalObserver`)
    /// receiving non-blocking redacted [`TrajectoryEvent`]s on every turn.
    pub fn with_observer(mut self, observer: Arc<dyn TrajectoryObserver>) -> Self {
        self.observers.push(observer);
        self
    }

    pub fn with_approval_channel(mut self, channel: Arc<dyn TrustedApprovalChannel>) -> Self {
        self.approval_channel = channel;
        self
    }

    pub fn with_authority_layers(mut self, layers: AuthorityLayers) -> Self {
        self.authority_layers = layers;
        self
    }

    pub fn with_redactor(mut self, redactor: StreamingLiteralRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    pub fn with_event_sender(mut self, event_tx: broadcast::Sender<EngineEvent>) -> Self {
        self.event_tx = Some(event_tx);
        self
    }

    pub fn with_tools(mut self, tools: ToolRegistry) -> Self {
        self.tools = tools;
        self
    }

    pub fn with_host_caps(mut self, host_caps: Arc<dyn HostCapProxy>) -> Self {
        self.host_caps = Some(host_caps);
        self
    }

    pub fn with_crash_hook(mut self, crash_hook: CrashFaultPoint) -> Self {
        self.crash_hook = Some(crash_hook);
        self
    }

    pub fn with_pre_tool_io_hook(mut self, hook: PreToolIoHook) -> Self {
        self.pre_tool_io_hook = Some(hook);
        self
    }

    pub fn with_revoked_scopes(mut self, scopes: Vec<ExecutionContextScope>) -> Self {
        self.revoked_scopes = scopes;
        self
    }

    /// Create a brand-new durable session in SQLite WAL and return a ready [`SessionCoordinator`].
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "public async signature that callers in other crates await"
    )]
    pub async fn create_session(self) -> Result<SessionCoordinator, RuntimeError> {
        let now = now_unix_ms();
        let initial_lease = self.epochs.current().lease_epoch;
        let schema_version =
            Version::parse(SESSION_SCHEMA_VERSION).unwrap_or_else(|_| Version::new(0, 1, 0));

        let header = SessionHeader {
            session_id: self.config.session_id,
            active_branch_id: self.config.branch_id,
            revision: 0,
            lease_holder: self.config.engine_id,
            lease_epoch: initial_lease,
            context_scope: self.config.context_scope.clone(),
            schema_version,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        };

        let created = self
            .store
            .create_session(header, self.config.engine_id, initial_lease)?;
        let id_counters = self
            .store
            .load_session_id_counters(self.config.session_id)?;

        let event_tx = self
            .event_tx
            .unwrap_or_else(|| broadcast::channel(DEFAULT_EVENT_CHANNEL_CAPACITY).0);
        let host_caps = self.host_caps.unwrap_or_else(|| {
            Arc::new(ConfinedFsCapBroker::new(self.epochs.clone())) as Arc<dyn HostCapProxy>
        });

        let coordinator = SessionCoordinator {
            engine_id: self.config.engine_id,
            session_id: self.config.session_id,
            branch_id: self.config.branch_id,
            context_scope: self.config.context_scope,
            authorization_domain: self.config.authorization_domain,
            model: self.config.model,
            system_instructions: self.config.system_instructions,
            prompt_budget_bytes: self.config.prompt_budget_bytes,
            max_turn_steps: self.config.max_turn_steps,
            native_correlation_policy: self.config.native_correlation_policy,
            retrieve_memory_on_resume: self.config.retrieve_memory_on_resume,
            store: self.store,
            epochs: self.epochs,
            writer_lease_epoch: created.lease_epoch,
            observed_rev: created.revision,
            memory: self.memory,
            contribution_loader: self.contribution_loader,
            planner: self.planner,
            provider: self.provider,
            middlewares: self.middlewares,
            post_approval_middlewares: self.post_approval_middlewares,
            observers: self.observers,
            approval_channel: self.approval_channel,
            authority_layers: self.authority_layers,
            approval_policy: self.config.approval_policy,
            redactor: self.redactor,
            event_tx,
            tools: self.tools,
            host_caps,
            continuation: None,
            replay_attachments: Vec::new(),
            crash_hook: self.crash_hook,
            pre_tool_io_hook: self.pre_tool_io_hook,
            revoked_scopes: self.revoked_scopes,
            transcript: Vec::new(),
            active_compacted_transcript: None,
            last_replay: None,
            session_start_memory_retrieved: false,
            resumed_from_storage: false,
            historical_middleware_injection_ids: BTreeSet::new(),
            active_run: Arc::new(std::sync::Mutex::new(None)),
            next_run_id: RunId::new(id_counters.next_run_id),
            next_turn_id: TurnId::initial(),
            next_attempt_id: oms_contracts::AttemptId::new(id_counters.next_attempt_id),
            next_batch_id: BatchId::new(id_counters.next_batch_id),
            next_effect_id: EffectId::initial(),
            logical_call_id_alloc: KernelLogicalCallIdAllocator::starting_at_one(),
            contribution_id_alloc: ContributionIdAllocator::starting_at_one(),
            next_entry_id: 1,
            last_entry_id: None,
            next_journal_seq: 1,
            next_trajectory_event_id: AtomicU64::new(id_counters.next_trajectory_seq),
        };

        publish_event(
            &coordinator.event_tx,
            EngineEvent::SessionReady {
                session_id: coordinator.session_id,
                branch_id: coordinator.branch_id,
                lease_epoch: coordinator.writer_lease_epoch,
            },
        );

        Ok(coordinator)
    }

    /// Reopen an existing session from SQLite WAL, conservatively reconciling any pending
    /// `MayHaveDispatched` (`DispatchCommitted` / `Dispatched`) journal entries to
    /// `OutcomeUnknown` via `oms_kernel::EffectCall::recover_uncertain` (with ZERO automatic
    /// re-execution) and replaying frozen adopted [`InjectionReceipt`]s via
    /// `PromptPlanner::replay_from_frozen_receipts` WITHOUT calling `MemorySystem::retrieve_contributions`
    /// (RFC-0001 Scenarios 4 & 11).
    ///
    /// If `take_over_lease` is `true` (or if `engine_id` differs from the stored lease holder),
    /// atomically replaces the session lease at a strictly greater `LeaseEpoch` and advances
    /// the shared [`LiveEpochFence`].
    pub async fn recover_session(
        self,
        take_over_lease: bool,
    ) -> Result<(SessionCoordinator, RecoveryReport), RuntimeError> {
        let mut header = self
            .store
            .load_header(self.config.session_id)
            .await?
            .ok_or(RuntimeError::SessionNotFound(self.config.session_id))?;

        if take_over_lease || header.lease_holder != self.config.engine_id {
            let live_epoch = self.epochs.current().lease_epoch;
            let next_epoch = header.lease_epoch.max(live_epoch).checked_next()?;
            header = SessionCoordinator::take_over_lease(
                &self.store,
                self.config.session_id,
                self.config.engine_id,
                next_epoch,
                &self.epochs,
            )?;
        } else {
            self.epochs.advance_lease(header.lease_epoch);
        }

        let transcript = self
            .store
            .load_transcript(self.config.session_id, self.config.branch_id)
            .await?;
        let journal = self.store.load_journal(self.config.session_id).await?;
        let id_counters = self
            .store
            .load_session_id_counters(self.config.session_id)?;

        // Reconstruct historical middleware `injection_id`s from journal entries (`M10`) so
        // switching live middleware (e.g. `ModeGateMiddleware` Plan -> Normal) never replays
        // obsolete middleware instructions on recovery.
        let mut historical_middleware_injection_ids: BTreeSet<String> = BTreeSet::new();
        for j in &journal {
            if let Some(arr) = j
                .payload_json
                .get("middleware_injection_ids")
                .and_then(Value::as_array)
            {
                for id_value in arr {
                    if let Some(id) = id_value.as_str() {
                        historical_middleware_injection_ids.insert(id.to_owned());
                    }
                }
            }
        }

        // Reconstruct checked monotonic allocators strictly above all persisted IDs.
        let max_entry_id = transcript.iter().map(|msg| msg.entry_id).max().unwrap_or(0);
        let last_entry_id = transcript.last().map(|msg| msg.entry_id);
        let max_journal_seq = journal.iter().map(|j| j.journal_seq).max().unwrap_or(0);
        let max_turn_id = journal
            .iter()
            .map(|j| j.turn_id.as_u64())
            .chain(transcript.iter().map(|msg| msg.turn_id.as_u64()))
            .max()
            .unwrap_or(0);
        let max_effect_id = journal
            .iter()
            .filter_map(|j| j.effect_id.map(EffectId::as_u64))
            .max()
            .unwrap_or(0);
        let max_logical_call_id = journal
            .iter()
            .filter_map(|j| j.logical_call_id.map(LogicalCallId::as_u64))
            .chain(transcript.iter().flat_map(|msg| {
                msg.content.iter().filter_map(|block| match block {
                    ContentBlock::ToolCall(spec) => Some(spec.logical_call_id.as_u64()),
                    ContentBlock::ToolResult(res) => Some(res.logical_call_id.as_u64()),
                    _ => None,
                })
            }))
            .max()
            .unwrap_or(0);

        let event_tx = self
            .event_tx
            .unwrap_or_else(|| broadcast::channel(DEFAULT_EVENT_CHANNEL_CAPACITY).0);
        let host_caps = self.host_caps.unwrap_or_else(|| {
            Arc::new(ConfinedFsCapBroker::new(self.epochs.clone())) as Arc<dyn HostCapProxy>
        });

        let mut coordinator = SessionCoordinator {
            engine_id: self.config.engine_id,
            session_id: self.config.session_id,
            branch_id: self.config.branch_id,
            context_scope: self.config.context_scope,
            authorization_domain: self.config.authorization_domain,
            model: self.config.model,
            system_instructions: self.config.system_instructions,
            prompt_budget_bytes: self.config.prompt_budget_bytes,
            max_turn_steps: self.config.max_turn_steps,
            native_correlation_policy: self.config.native_correlation_policy,
            retrieve_memory_on_resume: self.config.retrieve_memory_on_resume,
            store: self.store,
            epochs: self.epochs,
            writer_lease_epoch: header.lease_epoch,
            observed_rev: header.revision,
            memory: self.memory,
            contribution_loader: self.contribution_loader,
            planner: self.planner,
            provider: self.provider,
            middlewares: self.middlewares,
            post_approval_middlewares: self.post_approval_middlewares,
            observers: self.observers,
            approval_channel: self.approval_channel,
            authority_layers: self.authority_layers,
            approval_policy: self.config.approval_policy,
            redactor: self.redactor,
            event_tx,
            tools: self.tools,
            host_caps,
            continuation: None,
            replay_attachments: Vec::new(),
            crash_hook: self.crash_hook,
            pre_tool_io_hook: self.pre_tool_io_hook,
            revoked_scopes: self.revoked_scopes,
            transcript: Vec::new(),
            active_compacted_transcript: None,
            last_replay: None,
            session_start_memory_retrieved: false,
            resumed_from_storage: true,
            historical_middleware_injection_ids,
            active_run: Arc::new(std::sync::Mutex::new(None)),
            next_run_id: RunId::new(id_counters.next_run_id),
            next_turn_id: TurnId::new(
                max_turn_id
                    .checked_add(1)
                    .ok_or_else(|| RuntimeError::Kernel(KernelError::IdExhausted))?,
            ),
            next_attempt_id: oms_contracts::AttemptId::new(id_counters.next_attempt_id),
            next_batch_id: BatchId::new(id_counters.next_batch_id),
            next_effect_id: EffectId::new(
                max_effect_id
                    .checked_add(1)
                    .ok_or_else(|| RuntimeError::Kernel(KernelError::IdExhausted))?,
            ),
            logical_call_id_alloc: KernelLogicalCallIdAllocator::new(
                max_logical_call_id
                    .checked_add(1)
                    .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?,
            ),
            contribution_id_alloc: ContributionIdAllocator::starting_at_one(),
            next_entry_id: max_entry_id
                .checked_add(1)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?,
            last_entry_id,
            next_journal_seq: max_journal_seq
                .checked_add(1)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?,
            next_trajectory_event_id: AtomicU64::new(id_counters.next_trajectory_seq),
        };

        // Imported sessions, and sessions from before a secret was registered, can still hold it.
        // The projection sent to the provider must not.
        coordinator.transcript = transcript
            .into_iter()
            .map(|mut message| {
                message.content = coordinator.redact_content_blocks(message.content);
                message
            })
            .collect();

        // 1. Reconcile pending `DispatchCommitted` / `Dispatched` journal entries -> `OutcomeUnknown`.
        let pending = coordinator
            .store
            .load_pending_dispatches(coordinator.session_id)?;
        let mut recovered_effects = Vec::with_capacity(pending.len());
        let mut recovered_unknown_receipts = Vec::new();
        let mut recovered_turns: BTreeSet<u64> = BTreeSet::new();

        for entry in pending {
            let tool_name = entry
                .payload_json
                .get("tool_name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);

            // Transition through the verified `oms_kernel::EffectCall` state machine!
            let k_lcid = to_kernel_logical_call_id(
                entry.logical_call_id.unwrap_or_else(LogicalCallId::initial),
            );
            let k_eid = to_kernel_effect_id(entry.effect_id.unwrap_or_else(EffectId::initial));
            let k_tool_id = canonical_tool_id(tool_name.as_deref().unwrap_or("provider_turn"));
            let k_digest = digest256_from_content_digest(&entry.payload_digest);

            let mut effect_call = EffectCall::propose(
                k_lcid,
                k_eid,
                k_tool_id,
                k_digest,
                oms_kernel::ExecutionOwner::Host,
                true,
            );
            effect_call.prepare(k_digest)?;
            effect_call.authorize()?;
            effect_call.commit_dispatch()?;
            if entry.state == EffectLifecycleState::Dispatched {
                effect_call.begin_dispatch()?;
            }

            let err_msg = format!(
                "crash recovery observed pending effect {:?} (call {:?}, tool {:?}) in {:?} without terminal outcome; conservatively marked OutcomeUnknown without automatic replay",
                entry.effect_id, entry.logical_call_id, tool_name, entry.state
            );
            effect_call.recover_uncertain(non_empty_error_payload(
                503,
                "crash_recovery_outcome_unknown",
                &err_msg,
            ))?;
            let _adopted = effect_call.adopt_recorded()?;

            // Collect every `Submitted` receipt associated with this pending provider dispatch
            // (both via `provider_effect_id` column and legacy `submitted_injection_ids` JSON)
            // and transition them conservatively to `DeliveryUnknown` (`delivered_at = None`).
            let mut candidate_receipt_ids: BTreeSet<String> = BTreeSet::new();
            if let Some(eid) = entry.effect_id {
                for receipt in coordinator
                    .store
                    .load_receipts_for_effect(coordinator.session_id, eid)?
                {
                    if receipt.delivery_state == DeliveryState::Submitted {
                        candidate_receipt_ids.insert(receipt.injection_id);
                    }
                }
            }
            if let Some(ids) = entry
                .payload_json
                .get("submitted_injection_ids")
                .and_then(Value::as_array)
            {
                for id_val in ids {
                    if let Some(inj_id) = id_val.as_str() {
                        candidate_receipt_ids.insert(inj_id.to_owned());
                    }
                }
            }
            for inj_id in candidate_receipt_ids {
                if let Some(existing) = coordinator.store.load_injection_receipt(&inj_id)? {
                    if existing.delivery_state == DeliveryState::Submitted {
                        let cid = coordinator.contribution_id_alloc.allocate()?;
                        let mut rec = ContributionRecord::freeze(
                            cid,
                            digest256_from_content_digest(&existing.rendered_content_digest),
                        );
                        rec.submit(k_eid)?;
                        rec.mark_delivery_unknown()?;
                        let fence = coordinator.storage_fence();
                        let (new_rev, _) =
                            coordinator.store.transition_injection_receipt_for_effect(
                                &fence,
                                &inj_id,
                                DeliveryState::DeliveryUnknown,
                                None,
                                entry.effect_id,
                            )?;
                        coordinator.observed_rev = new_rev;
                        recovered_unknown_receipts.push(inj_id);
                    }
                }
            }

            // Persist terminal OutcomeUnknown journal entry + canonical recovery notice atomically
            // WITHOUT adopting unrelated branch receipts (`H12`).
            let notice_entry_id = coordinator.allocate_entry_id()?;
            let notice_msg = CanonicalMessage {
                entry_id: notice_entry_id,
                parent_entry_id: coordinator.last_entry_id,
                turn_id: entry.turn_id,
                role: MessageRole::Developer,
                content: vec![ContentBlock::Text {
                    text: format!("[recovery:outcome_unknown] {err_msg}"),
                }],
                created_at_unix_ms: now_unix_ms(),
                injection_receipts: Vec::new(),
            };

            let journal_payload = json!({
                "kind": "crash_recovery_outcome_unknown",
                "previous_state": entry.state,
                "tool_name": tool_name,
                "reason": err_msg,
            });
            let terminal_journal = coordinator.make_journal_entry(
                entry.turn_id,
                entry.effect_id,
                entry.logical_call_id,
                EffectLifecycleState::OutcomeUnknown,
                journal_payload,
            )?;

            let commit = GroupedExchangeCommit {
                fence: coordinator.storage_fence(),
                terminal_journal_entries: vec![terminal_journal],
                canonical_messages: vec![notice_msg.clone()],
                adopted_injection_ids: Vec::new(),
                retention_records: Vec::new(),
                continuation_update: Some(None),
                id_counters: Some(coordinator.current_id_counters()),
            };
            let new_rev = coordinator
                .commit_grouped_exchange_atomic_async(commit)
                .await?;
            coordinator.observed_rev = new_rev;
            coordinator.last_entry_id = Some(notice_entry_id);
            coordinator.transcript.push(notice_msg);
            recovered_turns.insert(entry.turn_id.as_u64());

            publish_event(
                &coordinator.event_tx,
                EngineEvent::Warning {
                    code: "crash_recovery_outcome_unknown".to_owned(),
                    message: err_msg,
                },
            );

            recovered_effects.push(RecoveredEffect {
                effect_id: entry.effect_id,
                logical_call_id: entry.logical_call_id,
                tool_name,
                previous_state: entry.state,
                final_state: EffectLifecycleState::OutcomeUnknown,
            });
        }

        // 2. Reconcile completed-but-unadopted provider outcomes (`C2`) via
        //    `load_pending_provider_outcomes` without blindly re-executing tools or losing state!
        let pending_provider_outcomes = coordinator
            .store
            .load_pending_provider_outcomes(coordinator.session_id)?;
        let mut recovered_provider_outcomes = 0usize;

        for entry in pending_provider_outcomes {
            recovered_provider_outcomes += 1;
            let provider_eid = entry.effect_id;
            let reconstructed: Option<ProviderTurnResult> = entry
                .payload_json
                .get("turn_result")
                .and_then(|value| serde_json::from_value(value.clone()).ok());

            let effect_acked_receipts: Vec<InjectionReceipt> = match provider_eid {
                Some(eid) => coordinator
                    .store
                    .load_receipts_for_effect(coordinator.session_id, eid)?
                    .into_iter()
                    .filter(|receipt| receipt.delivery_state == DeliveryState::Acknowledged)
                    .collect(),
                None => Vec::new(),
            };

            let reconstructed_final_text = reconstructed.as_ref().filter(|tr| {
                !tr.tool_calls
                    .iter()
                    .any(|call| call.execution_owner == ExecutionOwner::Host)
            });

            if let Some(turn_result) = reconstructed_final_text {
                // Reconstructible final assistant text turn -> adopt cleanly & atomically!
                let redacted_content =
                    coordinator.redact_content_blocks(turn_result.assistant_content.clone());
                let adopted_ids: Vec<String> = effect_acked_receipts
                    .iter()
                    .map(|receipt| receipt.injection_id.clone())
                    .collect();
                let adopted_inline: Vec<InjectionReceipt> = effect_acked_receipts
                    .into_iter()
                    .map(|mut receipt| {
                        receipt.delivery_state = DeliveryState::CanonicallyAdopted;
                        receipt
                    })
                    .collect();

                let assistant_entry_id = coordinator.allocate_entry_id()?;
                let assistant_msg = CanonicalMessage {
                    entry_id: assistant_entry_id,
                    parent_entry_id: coordinator.last_entry_id,
                    turn_id: entry.turn_id,
                    role: MessageRole::Assistant,
                    content: redacted_content,
                    created_at_unix_ms: now_unix_ms(),
                    injection_receipts: adopted_inline,
                };
                let retention_records =
                    coordinator.build_retention_records(assistant_entry_id, &assistant_msg)?;
                let adopted_journal = coordinator.make_journal_entry(
                    entry.turn_id,
                    provider_eid,
                    None,
                    EffectLifecycleState::Recorded,
                    json!({
                        "kind": "provider_outcome_adopted",
                        "provider_effect_id": provider_eid.map(EffectId::as_u64),
                        "entry_id": assistant_entry_id,
                        "finish_reason": turn_result.finish_reason,
                    }),
                )?;
                let commit = GroupedExchangeCommit {
                    fence: coordinator.storage_fence(),
                    terminal_journal_entries: vec![adopted_journal],
                    canonical_messages: vec![assistant_msg.clone()],
                    adopted_injection_ids: adopted_ids,
                    retention_records,
                    continuation_update: Some(turn_result.continuation.clone()),
                    id_counters: Some(coordinator.current_id_counters()),
                };
                let new_rev = coordinator
                    .commit_grouped_exchange_atomic_async(commit)
                    .await?;
                coordinator.observed_rev = new_rev;
                coordinator.last_entry_id = Some(assistant_entry_id);
                coordinator.transcript.push(assistant_msg);
            } else {
                // Interrupted provider tool-call outcome (or non-reconstructible legacy entry):
                // record durable recovery adoption marker WITHOUT blindly executing tools!
                let tool_names: Vec<String> = reconstructed.as_ref().map_or_default(|tr| {
                    tr.tool_calls
                        .iter()
                        .map(|call| call.tool_name.clone())
                        .collect()
                });
                let warn_msg = format!(
                    "crash recovery found unadopted provider outcome (effect {:?}, turn {}, tools {:?}); marked recovered without blind tool replay",
                    provider_eid,
                    entry.turn_id.as_u64(),
                    tool_names,
                );
                let mut canonical_messages = Vec::new();
                let mut notice_id_opt = None;
                if !recovered_turns.contains(&entry.turn_id.as_u64()) {
                    let notice_entry_id = coordinator.allocate_entry_id()?;
                    canonical_messages.push(CanonicalMessage {
                        entry_id: notice_entry_id,
                        parent_entry_id: coordinator.last_entry_id,
                        turn_id: entry.turn_id,
                        role: MessageRole::Developer,
                        content: vec![ContentBlock::Text {
                            text: format!("[recovery:pending_provider_outcome] {warn_msg}"),
                        }],
                        created_at_unix_ms: now_unix_ms(),
                        injection_receipts: Vec::new(),
                    });
                    notice_id_opt = Some(notice_entry_id);
                }
                let adopted_journal = coordinator.make_journal_entry(
                    entry.turn_id,
                    provider_eid,
                    None,
                    EffectLifecycleState::Recorded,
                    json!({
                        "kind": "provider_outcome_adopted",
                        "provider_effect_id": provider_eid.map(EffectId::as_u64),
                        "interrupted_tool_calls": tool_names,
                        "reason": warn_msg,
                    }),
                )?;
                let commit = GroupedExchangeCommit {
                    fence: coordinator.storage_fence(),
                    terminal_journal_entries: vec![adopted_journal],
                    canonical_messages: canonical_messages.clone(),
                    adopted_injection_ids: Vec::new(),
                    retention_records: Vec::new(),
                    continuation_update: Some(None),
                    id_counters: Some(coordinator.current_id_counters()),
                };
                let new_rev = coordinator
                    .commit_grouped_exchange_atomic_async(commit)
                    .await?;
                coordinator.observed_rev = new_rev;
                if let Some(nid) = notice_id_opt {
                    coordinator.last_entry_id = Some(nid);
                    coordinator.transcript.extend(canonical_messages);
                }
                publish_event(
                    &coordinator.event_tx,
                    EngineEvent::Warning {
                        code: "crash_recovery_pending_provider_outcome".to_owned(),
                        message: warn_msg,
                    },
                );
            }
        }

        // 3. Replay frozen `CanonicallyAdopted` memory receipts (excluding live middleware
        //    receipts per `M10`) WITHOUT calling `MemorySystem::retrieve_contributions`!
        let adopted_receipts: Vec<InjectionReceipt> = coordinator
            .store
            .load_adopted_receipts(coordinator.session_id, coordinator.branch_id)?
            .into_iter()
            .filter(|receipt| !coordinator.is_middleware_receipt(receipt))
            .collect();
        let sid = coordinator.session_id;
        let store_ref = &coordinator.store;
        let replayed = coordinator.planner.replay_from_frozen_receipts(
            &adopted_receipts,
            &coordinator.revoked_scopes,
            |receipt| store_ref.load_receipt_content(&receipt.injection_id, sid),
        )?;

        if !adopted_receipts.is_empty() {
            coordinator.session_start_memory_retrieved = true;
        }
        if replayed.cache_invalidated {
            let mut cfg = coordinator.planner.config().clone();
            cfg.cache_epoch = replayed.cache_epoch;
            coordinator.planner = PromptPlanner::new(cfg);
        }
        coordinator.last_replay = Some(replayed.clone());

        // Per RFC-0001 v5 §3.2 & Scenario 11, provider `Continuation` (`previous_response_id`) is
        // strictly ephemeral within a live process and MUST NOT be restored across `recover_session`,
        // ensuring resumed sessions always project canonical truth + replayed frozen adopted receipts.
        coordinator.continuation = None;

        let pending_retention_count = coordinator
            .store
            .load_pending_retention(coordinator.session_id)?
            .len();

        let report = RecoveryReport {
            session_id: coordinator.session_id,
            branch_id: coordinator.branch_id,
            lease_epoch: coordinator.writer_lease_epoch,
            revision: coordinator.observed_rev,
            recovered_effects,
            recovered_provider_outcomes,
            recovered_unknown_receipts,
            replayed_contributions: replayed,
            pending_retention_count,
        };

        publish_event(
            &coordinator.event_tx,
            EngineEvent::SessionReady {
                session_id: coordinator.session_id,
                branch_id: coordinator.branch_id,
                lease_epoch: coordinator.writer_lease_epoch,
            },
        );

        Ok((coordinator, report))
    }
}

// ============================================================================
// SessionCoordinator (Single Serialized Mutation Authority per Session)
// ============================================================================

/// Single serialized mutation authority governing one active OMS v2 session.
///
/// All state transitions flow through the Verus-verified `oms-kernel` reducer
/// (`TurnBatch`, `FrontierScheduler`, `AuthorityLayers`, `ApprovalBinding`,
/// `ContributionRecord`), while external tool I/O executes concurrently in Tokio tasks
/// outside the reducer.
pub struct SessionCoordinator {
    engine_id: EngineId,
    session_id: SessionId,
    branch_id: BranchId,
    context_scope: ExecutionContextScope,
    authorization_domain: AuthorizationDomain,
    model: String,
    system_instructions: String,
    prompt_budget_bytes: usize,
    max_turn_steps: usize,
    native_correlation_policy: NativeCorrelationPolicy,
    retrieve_memory_on_resume: bool,

    store: SqliteSessionStore,
    epochs: LiveEpochFence,
    writer_lease_epoch: LeaseEpoch,
    observed_rev: u64,

    memory: Option<Arc<dyn MemorySystem>>,
    contribution_loader: Option<Arc<dyn ContributionBlobLoader>>,
    planner: PromptPlanner,
    provider: Arc<dyn Provider>,
    middlewares: Vec<Arc<dyn Middleware>>,
    post_approval_middlewares: Vec<Arc<dyn Middleware>>,
    observers: Vec<Arc<dyn TrajectoryObserver>>,
    approval_channel: Arc<dyn TrustedApprovalChannel>,
    authority_layers: AuthorityLayers,
    approval_policy: ApprovalPolicyConfig,
    redactor: Option<StreamingLiteralRedactor>,
    event_tx: broadcast::Sender<EngineEvent>,
    tools: ToolRegistry,
    host_caps: Arc<dyn HostCapProxy>,

    continuation: Option<Continuation>,
    replay_attachments: Vec<ReplayAttachment>,
    crash_hook: Option<CrashFaultPoint>,
    pre_tool_io_hook: Option<PreToolIoHook>,
    revoked_scopes: Vec<ExecutionContextScope>,

    transcript: Vec<CanonicalMessage>,
    active_compacted_transcript: Option<Vec<CanonicalMessage>>,
    last_replay: Option<ReplayResult>,
    session_start_memory_retrieved: bool,
    resumed_from_storage: bool,
    historical_middleware_injection_ids: BTreeSet<String>,
    active_run: Arc<std::sync::Mutex<Option<ActiveRunHandle>>>,

    next_run_id: RunId,
    next_turn_id: TurnId,
    next_attempt_id: oms_contracts::AttemptId,
    next_batch_id: BatchId,
    next_effect_id: EffectId,
    logical_call_id_alloc: KernelLogicalCallIdAllocator,
    contribution_id_alloc: ContributionIdAllocator,
    next_entry_id: u64,
    last_entry_id: Option<u64>,
    next_journal_seq: u64,
    next_trajectory_event_id: AtomicU64,
}

impl SessionCoordinator {
    /// Start constructing a [`SessionCoordinator`] via [`SessionCoordinatorBuilder`].
    pub fn builder(
        config: SessionCoordinatorConfig,
        store: SqliteSessionStore,
        provider: Arc<dyn Provider>,
    ) -> SessionCoordinatorBuilder {
        SessionCoordinatorBuilder::new(config, store, provider)
    }

    /// Atomically replace the active session write lease in SQLite WAL AND advance the
    /// shared [`LiveEpochFence`], immediately fencing any prior writer at BOTH broker
    /// pre-I/O revalidation and SQLite storage commits (RFC-0001 Scenario 10).
    pub fn take_over_lease(
        store: &SqliteSessionStore,
        session_id: SessionId,
        new_writer_id: EngineId,
        new_lease_epoch: LeaseEpoch,
        epochs: &LiveEpochFence,
    ) -> Result<SessionHeader, RuntimeError> {
        let header = store.replace_lease(session_id, new_writer_id, new_lease_epoch)?;
        epochs.advance_lease(new_lease_epoch);
        Ok(header)
    }

    pub fn engine_id(&self) -> EngineId {
        self.engine_id
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn branch_id(&self) -> BranchId {
        self.branch_id
    }

    pub fn context_scope(&self) -> &ExecutionContextScope {
        &self.context_scope
    }

    pub fn authorization_domain(&self) -> &AuthorizationDomain {
        &self.authorization_domain
    }

    pub fn writer_lease_epoch(&self) -> LeaseEpoch {
        self.writer_lease_epoch
    }

    pub fn observed_rev(&self) -> u64 {
        self.observed_rev
    }

    pub fn store(&self) -> &SqliteSessionStore {
        &self.store
    }

    pub fn epochs(&self) -> &LiveEpochFence {
        &self.epochs
    }

    pub fn planner(&self) -> &PromptPlanner {
        &self.planner
    }

    pub fn tools(&self) -> &ToolRegistry {
        &self.tools
    }

    pub fn tools_mut(&mut self) -> &mut ToolRegistry {
        &mut self.tools
    }

    pub fn continuation(&self) -> Option<&Continuation> {
        self.continuation.as_ref()
    }

    pub fn set_continuation(&mut self, continuation: Option<Continuation>) {
        self.continuation = continuation;
    }

    pub fn replay_attachments(&self) -> &[ReplayAttachment] {
        &self.replay_attachments
    }

    pub fn transcript(&self) -> &[CanonicalMessage] {
        &self.transcript
    }

    /// Borrow the active compacted transcript overlay if [`Self::compact_session`] has been applied (`H27`).
    pub fn active_compacted_transcript(&self) -> Option<&[CanonicalMessage]> {
        self.active_compacted_transcript.as_deref()
    }

    /// Snapshot the coordinator's live executing `(run_id, turn_id)` if a turn is currently running (`H19`).
    pub fn active_run(&self) -> Option<ActiveRunHandle> {
        *self
            .active_run
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Shared lock-free-from-coordinator slot tracking the active `(run_id, turn_id)` (`H19`).
    ///
    /// Frontends such as ACP/TUI can read the live `(run_id, turn_id)` without acquiring the
    /// coordinator mutex.
    pub fn active_run_tracker(&self) -> Arc<std::sync::Mutex<Option<ActiveRunHandle>>> {
        Arc::clone(&self.active_run)
    }

    pub fn last_replay(&self) -> Option<&ReplayResult> {
        self.last_replay.as_ref()
    }

    pub fn authority_layers(&self) -> &AuthorityLayers {
        &self.authority_layers
    }

    pub fn set_authority_layers(&mut self, layers: AuthorityLayers) {
        self.authority_layers = layers;
    }

    pub fn set_crash_hook(&mut self, hook: Option<CrashFaultPoint>) {
        self.crash_hook = hook;
    }

    pub fn set_pre_tool_io_hook(&mut self, hook: Option<PreToolIoHook>) {
        self.pre_tool_io_hook = hook;
    }

    /// Borrow all configured [`TrajectoryObserver`]s attached to this coordinator.
    pub fn observers(&self) -> &[Arc<dyn TrajectoryObserver>] {
        &self.observers
    }

    /// Subscribe to public [`EngineEvent`]s emitted by this session coordinator.
    pub fn subscribe_events(&self) -> broadcast::Receiver<EngineEvent> {
        self.event_tx.subscribe()
    }

    /// Honor a user deletion override for `scope`: deletes from the memory backend, erases
    /// frozen receipt blobs in SQLite, invalidates any cached continuation, and bumps the
    /// prompt cache epoch (RFC-0001 §4.4 Slot 2).
    pub async fn erase_memory_scope(
        &mut self,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<String>, RuntimeError> {
        if let Some(ref mem) = self.memory {
            mem.delete_scope(scope).await?;
        }
        let erased = self.store.erase_receipts_for_scope(scope)?;
        if !self.revoked_scopes.contains(scope) {
            self.revoked_scopes.push(scope.clone());
        }
        self.continuation = None;
        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);

        // Best-effort persist continuation invalidation in SQLite.
        if let Ok(erase_journal) = self.make_journal_entry(
            self.next_turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "memory_scope_erased",
                "erased_count": erased.len(),
            }),
        ) {
            let commit = GroupedExchangeCommit {
                fence: self.storage_fence(),
                terminal_journal_entries: vec![erase_journal],
                canonical_messages: Vec::new(),
                adopted_injection_ids: Vec::new(),
                retention_records: Vec::new(),
                continuation_update: Some(None),
                id_counters: Some(self.current_id_counters()),
            };
            if let Ok(new_rev) = self.commit_grouped_exchange_atomic_async(commit).await {
                self.observed_rev = new_rev;
            }
        }
        Ok(erased)
    }

    /// Deliver pending (`RetentionRequested`) retention outbox records for this session
    /// strictly routed by `record.module_id == memory.module_identity().module_id` (`H14`).
    ///
    /// Records addressed to another memory backend are left pending (NEVER acknowledged with
    /// the wrong backend) and emit `EngineEvent::Warning { code: "RETENTION_BACKEND_UNAVAILABLE", .. }`.
    pub async fn drain_pending_retention(&self) -> Result<usize, RuntimeError> {
        let pending = self.store.load_pending_retention(self.session_id)?;
        if pending.is_empty() {
            return Ok(0);
        }
        let Some(ref mem) = self.memory else {
            for record in &pending {
                publish_event(
                    &self.event_tx,
                    EngineEvent::Warning {
                        code: "RETENTION_BACKEND_UNAVAILABLE".to_owned(),
                        message: format!(
                            "retention record `{}` targets memory backend `{}`, but no memory backend is configured; leaving record pending",
                            record.idempotency_key,
                            record.module_id.as_str(),
                        ),
                    },
                );
            }
            return Ok(0);
        };

        let active_module_id = &mem.module_identity().module_id;
        let sess_scope = session_blob_scope(self.session_id);
        let ctx_scope = context_blob_scope(&self.context_scope);
        let mut acked = 0usize;

        for record in pending {
            if &record.module_id != active_module_id {
                publish_event(
                    &self.event_tx,
                    EngineEvent::Warning {
                        code: "RETENTION_BACKEND_UNAVAILABLE".to_owned(),
                        message: format!(
                            "retention record `{}` targets memory backend `{}`, but active backend is `{}`; leaving record pending",
                            record.idempotency_key,
                            record.module_id.as_str(),
                            active_module_id.as_str(),
                        ),
                    },
                );
                continue;
            }

            // Load and integrity-verify the real scoped canonical payload blob when available (`H13`/`H14`).
            let _payload_bytes = self
                .store
                .load_blob_scoped(&record.payload_ref, &sess_scope)
                .or_else(|_| self.store.load_blob_scoped(&record.payload_ref, &ctx_scope))
                .or_else(|_| {
                    self.store
                        .load_blob_scoped(&record.payload_ref, UNSCOPED_BLOB_SCOPE)
                })
                .ok();

            let key = record.idempotency_key.clone();
            mem.retain_exchange(record).await?;
            if self.store.ack_retention(&key)? {
                acked += 1;
            }
        }
        Ok(acked)
    }

    /// Perform coordinator-owned, Verus-verified compaction over the active transcript
    /// projection using `oms-compaction-kernel` (80% hysteresis + minimal 4-stage selection +
    /// exchange-atomic cuts) and `oms-kernel::plan_compaction` (`H27`).
    ///
    /// Verifies `5 * after_tokens <= 4 * context_limit_tokens`, persists an atomic compaction
    /// marker journal entry with continuation invalidation (`continuation_json = NULL`), and
    /// activates the compacted overlay for subsequent provider turns while leaving the append-only
    /// canonical transcript intact.
    pub async fn compact_session(
        &mut self,
        context_limit_tokens: u64,
    ) -> Result<CompactionResult, RuntimeError> {
        if context_limit_tokens == 0 {
            return Err(RuntimeError::InvalidArgument(
                "context_limit_tokens must be > 0".to_owned(),
            ));
        }

        let source_rev = self.observed_rev;
        let source_messages: Vec<CanonicalMessage> = self
            .active_compacted_transcript
            .as_deref()
            .unwrap_or(&self.transcript)
            .to_vec();
        let messages_before = source_messages.len();

        if source_messages.is_empty() {
            return Ok(CompactionResult {
                before_tokens: 0,
                after_tokens: 0,
                messages_before: 0,
                messages_after: 0,
                stage_applied: ShakeStage::Stage0None.rank(),
                continuation_invalidated: false,
            });
        }

        // 1. Identify atomic `ToolCall <-> ToolResult` exchange groups and protected tail.
        let group_ids = assign_atomic_exchange_groups(&source_messages);
        let protected_flags =
            compute_protected_flags(&source_messages, &group_ids, context_limit_tokens);

        // 2. Build progressive stage-1/2/3 candidate projections & verified `ShakeSpanItem`s.
        let mut stage1_messages = Vec::with_capacity(messages_before);
        let mut stage2_messages = Vec::with_capacity(messages_before);
        let mut shake_items = Vec::with_capacity(messages_before);

        for (idx, ((msg, &protected), &exchange_group_id)) in source_messages
            .iter()
            .zip(&protected_flags)
            .zip(&group_ids)
            .enumerate()
        {
            let base_tokens = estimate_message_tokens(msg);

            let s1_msg = if protected {
                msg.clone()
            } else {
                compact_stage1_prune_tool_outputs(msg)
            };
            let s1_tokens = if protected {
                base_tokens
            } else {
                estimate_message_tokens(&s1_msg).min(base_tokens)
            };

            let s2_msg = if protected {
                msg.clone()
            } else {
                compact_stage2_fold_reasoning(&s1_msg)
            };
            let s2_tokens = if protected {
                base_tokens
            } else {
                estimate_message_tokens(&s2_msg).min(s1_tokens)
            };

            let s3_tokens = if protected {
                base_tokens
            } else {
                (s2_tokens / 4).min(s2_tokens)
            };

            stage1_messages.push(s1_msg);
            stage2_messages.push(s2_msg);
            shake_items.push(ShakeSpanItem {
                turn_idx: idx,
                exchange_group_id,
                protected,
                base_tokens,
                stage1_tokens: s1_tokens,
                stage2_tokens: s2_tokens,
                stage3_tokens: s3_tokens,
            });
        }

        if !validate_span_items(&shake_items) {
            return Err(RuntimeError::Internal(
                "compaction span items failed ShakeSpanItem invariant validation".to_owned(),
            ));
        }

        let before_tokens = stage_cost(&shake_items, ShakeStage::Stage0None).map_err(|error| {
            RuntimeError::Internal(format!("compaction stage0 cost error: {error:?}"))
        })?;

        // Already within 80% hysteresis ceiling: no compaction mutation needed.
        if fits_hysteresis_budget(before_tokens, context_limit_tokens) {
            return Ok(CompactionResult {
                before_tokens,
                after_tokens: before_tokens,
                messages_before,
                messages_after: messages_before,
                stage_applied: ShakeStage::Stage0None.rank(),
                continuation_invalidated: false,
            });
        }

        // 3. Select minimal stage via Verus-verified `oms_compaction_kernel::select_minimal_shake_stage`.
        let (selected_stage, _) = select_minimal_shake_stage(&shake_items, context_limit_tokens)
            .map_err(|_| RuntimeError::Kernel(KernelError::CompactionBudgetInfeasible))?;

        let (mut compacted_messages, mut applied_stage) = match selected_stage {
            ShakeStage::Stage0None => (source_messages.clone(), ShakeStage::Stage0None),
            ShakeStage::Stage1PruneOldToolOutputs => (
                stage1_messages.clone(),
                ShakeStage::Stage1PruneOldToolOutputs,
            ),
            ShakeStage::Stage2FoldThinkingTraces => (
                stage2_messages.clone(),
                ShakeStage::Stage2FoldThinkingTraces,
            ),
            ShakeStage::Stage3SummarizeMiddleSpan => {
                let summarized = build_stage3_middle_span_projection(
                    &stage2_messages,
                    &shake_items,
                    self.branch_id,
                    context_limit_tokens,
                )?;
                (summarized, ShakeStage::Stage3SummarizeMiddleSpan)
            }
            ShakeStage::Stage4AggressiveTailOnly => {
                let tail_only = build_stage4_tail_only_projection(
                    &stage2_messages,
                    &shake_items,
                    context_limit_tokens,
                );
                (tail_only, ShakeStage::Stage4AggressiveTailOnly)
            }
        };

        let mut after_tokens: u64 = compacted_messages.iter().map(estimate_message_tokens).sum();

        // Escalate cleanly if realized summary wrapper tokens slightly exceed 80% budget.
        if !fits_hysteresis_budget(after_tokens, context_limit_tokens)
            && applied_stage.rank() < ShakeStage::Stage3SummarizeMiddleSpan.rank()
        {
            compacted_messages = build_stage3_middle_span_projection(
                &stage2_messages,
                &shake_items,
                self.branch_id,
                context_limit_tokens,
            )?;
            applied_stage = ShakeStage::Stage3SummarizeMiddleSpan;
            after_tokens = compacted_messages.iter().map(estimate_message_tokens).sum();
        }
        if !fits_hysteresis_budget(after_tokens, context_limit_tokens)
            && applied_stage.rank() < ShakeStage::Stage4AggressiveTailOnly.rank()
        {
            compacted_messages = build_stage4_tail_only_projection(
                &stage2_messages,
                &shake_items,
                context_limit_tokens,
            );
            applied_stage = ShakeStage::Stage4AggressiveTailOnly;
            after_tokens = compacted_messages.iter().map(estimate_message_tokens).sum();
        }

        // Hard mathematical invariant verification: `5 * after_tokens <= 4 * context_limit_tokens`.
        if !fits_hysteresis_budget(after_tokens, context_limit_tokens) {
            return Err(RuntimeError::Kernel(
                KernelError::CompactionBudgetInfeasible,
            ));
        }

        let messages_after = compacted_messages.len();
        let persisted_cont = self.store.load_continuation(self.session_id)?;
        let continuation_invalidated = self.continuation.is_some() || persisted_cont.is_some();

        // 4. Persist atomic compaction marker journal entry & invalidate persisted continuation!
        let marker_turn_id = source_messages
            .last()
            .map_or(self.next_turn_id, |msg| msg.turn_id);
        let compaction_journal = self.make_journal_entry(
            marker_turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "compaction_epoch",
                "source_revision": source_rev,
                "context_limit_tokens": context_limit_tokens,
                "before_tokens": before_tokens,
                "after_tokens": after_tokens,
                "messages_before": messages_before,
                "messages_after": messages_after,
                "stage_applied": applied_stage.rank(),
                "continuation_invalidated": continuation_invalidated,
            }),
        )?;

        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![compaction_journal],
            canonical_messages: Vec::new(),
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            continuation_update: Some(None),
            id_counters: Some(self.current_id_counters()),
        };
        let new_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.observed_rev = new_rev;
        self.continuation = None;
        self.active_compacted_transcript = Some(compacted_messages);

        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);

        Ok(CompactionResult {
            before_tokens,
            after_tokens,
            messages_before,
            messages_after,
            stage_applied: applied_stage.rank(),
            continuation_invalidated,
        })
    }

    /// Execute a read-only, non-persisted `/btw` side question against the configured provider
    /// using the current transcript projection (`H32`).
    ///
    /// Guarantees ZERO mutations to SQLite (`canonical_transcript`, `execution_journal`,
    /// `retention_outbox`, `sessions.revision`, `sessions.continuation_json`) or coordinator
    /// in-memory state, uses NO continuation token, and redacts the question and the returned
    /// response text through `self.redactor`.
    pub async fn run_side_question(&self, question: &str) -> Result<String, RuntimeError> {
        let mut messages = self.project_messages_for_provider();
        let parent_entry_id = messages.last().map(|msg| msg.entry_id);
        let ephemeral_entry_id = parent_entry_id
            .unwrap_or(0)
            .max(self.next_entry_id)
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        let ephemeral_turn_id = self.next_turn_id;

        messages.push(CanonicalMessage {
            entry_id: ephemeral_entry_id,
            parent_entry_id,
            turn_id: ephemeral_turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: self.redact_str(question),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        });

        let rendered_contributions: Vec<InjectionReceipt> = self
            .store
            .load_adopted_receipts(self.session_id, self.branch_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|receipt| {
                !self.is_middleware_receipt(receipt)
                    && !self.revoked_scopes.contains(&receipt.visibility_scope)
            })
            .collect();

        let mut plan = ProviderRequestPlan {
            session_id: self.session_id,
            branch_id: self.branch_id,
            run_id: self.next_run_id,
            turn_id: ephemeral_turn_id,
            attempt_id: self.next_attempt_id,
            model: self.model.clone(),
            messages,
            tools: Vec::new(),
            rendered_contributions,
            replay_attachments: Vec::new(),
            continuation: None,
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: self.authorization_domain.clone(),
            plan_digest: ContentDigest::sha256_of(b"pending"),
        };
        let plan_json = serde_json::to_value(&plan)?;
        plan.plan_digest = content_digest_from_json(&plan_json);

        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let drain_task = tokio::spawn(async move { while prov_rx.recv().await.is_some() {} });

        let turn_result = self.provider.stream_turn(plan, prov_tx).await?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the drain task only discards events, so its join result carries no information"
        )]
        let _ = drain_task.await;

        let redacted_content = self.redact_content_blocks(turn_result.assistant_content);
        let text = extract_text_from_blocks(&redacted_content);
        Ok(self.redact_str(&text))
    }

    // =========================================================================
    // Exact Durable Multi-Turn Execution Loop
    // =========================================================================

    /// Execute one complete user turn (looping across provider turns and tool batches
    /// until the assistant emits a final response with no pending host tool calls).
    pub async fn run_turn(&mut self, user_prompt: &str) -> Result<TurnSummary, RuntimeError> {
        self.run_turn_cancellable(user_prompt, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::run_turn`] (`H7`, `H17`, `H19`, `C1`, `C2`,
    /// `H9`, `H10`, `H11`, `H12`, `H13`, `M7`, `M10`, `M11`, `M19`, `M20`, `M22`).
    ///
    /// - Tracks the live `(run_id, turn_id)` via [`Self::active_run`] and [`Self::active_run_tracker`].
    /// - Propagates `cancel` into provider streaming and tool execution (`TrustedStatic`,
    ///   `ConfinedRpc`, and `ConfinedWasm`), checking cancellation only at clean cooperative
    ///   boundaries so an in-flight SQLite commit is NEVER dropped mid-flight.
    /// - Unconditionally emits [`EngineEvent::TurnFailed`] on every `Err` exit after
    ///   [`EngineEvent::TurnStarted`].
    pub async fn run_turn_cancellable(
        &mut self,
        user_prompt: &str,
        cancel: CancelSignal,
    ) -> Result<TurnSummary, RuntimeError> {
        let run_id = self.allocate_run_id()?;
        let initial_turn_id = self.allocate_turn_id()?;

        self.set_active_run(Some(ActiveRunHandle {
            run_id,
            turn_id: initial_turn_id,
        }));

        publish_event(
            &self.event_tx,
            EngineEvent::TurnStarted {
                session_id: self.session_id,
                run_id,
                turn_id: initial_turn_id,
            },
        );

        let mut current_turn_id = initial_turn_id;
        let result = self
            .run_turn_cancellable_inner(run_id, &mut current_turn_id, user_prompt, cancel)
            .await;

        self.set_active_run(None);

        if let Err(ref err) = result {
            self.persist_id_counters_best_effort().await;
            let code = runtime_error_code(err).to_owned();
            let message = self.redact_str(&err.to_string());
            publish_event(
                &self.event_tx,
                EngineEvent::TurnFailed {
                    session_id: self.session_id,
                    run_id,
                    turn_id: current_turn_id,
                    code,
                    message,
                },
            );
        }

        result
    }

    async fn run_turn_cancellable_inner(
        &mut self,
        run_id: RunId,
        current_turn_id: &mut TurnId,
        user_prompt: &str,
        cancel: CancelSignal,
    ) -> Result<TurnSummary, RuntimeError> {
        let initial_turn_id = *current_turn_id;

        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        // Everything below stores, sends or emits the prompt, so only the redacted text is used.
        let user_prompt = self.redact_str(user_prompt);

        // 1. Persist canonical User message atomically under fenced CAS via
        //    `commit_grouped_exchange_atomic` with `adopted_injection_ids = []` (`H12`, `H9`).
        let user_entry_id = self.allocate_entry_id()?;
        let user_msg = CanonicalMessage {
            entry_id: user_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: initial_turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: user_prompt.clone(),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let user_journal = self.make_journal_entry(
            initial_turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "user_message",
                "run_id": run_id.as_u64(),
                "entry_id": user_entry_id,
            }),
        )?;
        let user_commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![user_journal],
            canonical_messages: vec![user_msg.clone()],
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            continuation_update: None,
            id_counters: Some(self.current_id_counters()),
        };
        let new_rev = self
            .commit_grouped_exchange_atomic_async(user_commit)
            .await?;
        self.observed_rev = new_rev;
        self.last_entry_id = Some(user_entry_id);
        self.push_transcript_message(user_msg);

        self.emit_trajectory_event(
            Some(initial_turn_id),
            "user_message",
            json!({
                "role": "user",
                "text": user_prompt,
                "entry_id": user_entry_id,
            }),
        )
        .await;

        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        // Pre-allocate step 0's `provider_effect_id` so newly frozen receipts are bound
        // directly to `provider_effect_id` via `store_frozen_receipt_for_effect` (`H12`).
        let mut pending_first_provider_effect_id = Some(self.allocate_effect_id()?);
        let first_provider_effect_id = pending_first_provider_effect_id;

        // 2. Prompt planning & pre-dispatch freezing (`B1`, `R12`, `H10`, `M10`, `M11`, Scenario 11).
        //    - Memory contributions (`SessionStartMemory` vs per-turn `TurnLocalRecall`) are
        //      strictly separated from live `Middleware::contribute_prompt` contributions!
        //    - On resumed sessions with `retrieve_memory_on_resume == false`, ZERO calls are
        //      made to `MemorySystem::retrieve_contributions` (RFC-0001 Scenario 11).
        let mut active_frozen_contributions: Vec<(InjectionReceipt, ContributionRecord)> =
            Vec::new();
        let mut replayed_adopted_receipts: Vec<InjectionReceipt> = Vec::new();
        let mut replayed_receipt_ids: Vec<String> = Vec::new();
        let mut current_turn_middleware_receipts: Vec<InjectionReceipt> = Vec::new();
        let mut current_turn_middleware_ids: Vec<String> = Vec::new();

        let allow_memory_retrieval = !self.resumed_from_storage || self.retrieve_memory_on_resume;

        if allow_memory_retrieval && !self.session_start_memory_retrieved {
            // Initial fresh retrieval on a new session: fetch all memory contributions.
            let mut memory_contributions = Vec::new();
            if let Some(ref mem) = self.memory {
                let mut retrieved = mem
                    .retrieve_contributions(
                        self.session_id,
                        self.branch_id,
                        &user_prompt,
                        &self.context_scope,
                    )
                    .await?;
                memory_contributions.append(&mut retrieved);
            }

            if !memory_contributions.is_empty() {
                let frozen_plan = self.plan_contributions_for_session(memory_contributions)?;
                for (receipt, rendered_bytes) in frozen_plan.frozen_receipts {
                    let _ = self.stage_frozen_receipt(
                        receipt,
                        &rendered_bytes,
                        first_provider_effect_id,
                        &mut active_frozen_contributions,
                        &mut replayed_adopted_receipts,
                    )?;
                }
            }
            self.session_start_memory_retrieved = true;
        } else {
            // Replay canonically adopted non-middleware memory receipts WITHOUT re-querying
            // `SessionStartMemory`!
            let adopted: Vec<InjectionReceipt> = self
                .store
                .load_adopted_receipts(self.session_id, self.branch_id)?
                .into_iter()
                .filter(|receipt| !self.is_middleware_receipt(receipt))
                .collect();
            let sid = self.session_id;
            let store_ref = &self.store;
            let replay = self.planner.replay_from_frozen_receipts(
                &adopted,
                &self.revoked_scopes,
                |receipt| store_ref.load_receipt_content(&receipt.injection_id, sid),
            )?;
            let active_ids: BTreeSet<&str> = replay
                .replayed_injection_ids
                .iter()
                .map(String::as_str)
                .collect();
            replayed_adopted_receipts = adopted
                .into_iter()
                .filter(|receipt| {
                    active_ids.contains(receipt.injection_id.as_str())
                        && (!allow_memory_retrieval
                            || !matches!(
                                receipt.placement,
                                PromptRegion::TurnLocalRecall | PromptRegion::VolatileTail
                            ))
                })
                .collect();
            replayed_receipt_ids = replay.replayed_injection_ids.clone();
            if replay.cache_invalidated {
                let mut cfg = self.planner.config().clone();
                cfg.cache_epoch = replay.cache_epoch;
                self.planner = PromptPlanner::new(cfg);
            }
            self.last_replay = Some(replay);

            // `M11`: On a genuinely new user turn when memory retrieval is enabled (live session
            // Turn 2+ or resumed session with `retrieve_memory_on_resume == true`), retrieve fresh
            // turn-local (`TurnLocalRecall` / `VolatileTail`) contributions without touching
            // frozen `SessionStartMemory` receipts!
            if allow_memory_retrieval {
                if let Some(ref mem) = self.memory {
                    let retrieved = mem
                        .retrieve_contributions(
                            self.session_id,
                            self.branch_id,
                            &user_prompt,
                            &self.context_scope,
                        )
                        .await?;
                    let turn_local: Vec<_> = retrieved
                        .into_iter()
                        .filter(|contribution| {
                            matches!(
                                contribution.placement,
                                PromptRegion::TurnLocalRecall | PromptRegion::VolatileTail
                            )
                        })
                        .collect();
                    if !turn_local.is_empty() {
                        let frozen_plan = self.plan_contributions_for_session(turn_local)?;
                        for (receipt, rendered_bytes) in frozen_plan.frozen_receipts {
                            let _ = self.stage_frozen_receipt(
                                receipt,
                                &rendered_bytes,
                                first_provider_effect_id,
                                &mut active_frozen_contributions,
                                &mut replayed_adopted_receipts,
                            )?;
                        }
                    }
                }
            }
        }

        // `M10`: Always recompute live `Middleware::contribute_prompt` contributions fresh on
        // EVERY turn (including recovered sessions!), completely separate from historical
        // memory receipt replay, so switching `ModeGateMiddleware` (e.g. `Plan` -> `Normal`)
        // never replays obsolete instructions!
        if !self.middlewares.is_empty() {
            let mut mw_contribs = Vec::new();
            for mw in &self.middlewares {
                let mut contributed = mw
                    .contribute_prompt(self.session_id, self.branch_id, &self.context_scope)
                    .await?;
                mw_contribs.append(&mut contributed);
            }
            if !mw_contribs.is_empty() {
                let mw_plan = self.plan_contributions_for_session(mw_contribs)?;
                for (receipt, rendered_bytes) in mw_plan.frozen_receipts {
                    let staged_id = self.stage_frozen_receipt(
                        receipt,
                        &rendered_bytes,
                        first_provider_effect_id,
                        &mut active_frozen_contributions,
                        &mut current_turn_middleware_receipts,
                    )?;
                    self.historical_middleware_injection_ids
                        .insert(staged_id.clone());
                    if !current_turn_middleware_ids.contains(&staged_id) {
                        current_turn_middleware_ids.push(staged_id);
                    }
                }
            }
        }

        // Track aggregates across the multi-turn agentic loop.
        let mut all_tool_results: Vec<ToolResultBlock> = Vec::new();
        let mut all_frozen_receipts: Vec<InjectionReceipt> = Vec::new();
        let mut total_approval_invalidations: usize = 0;
        let mut total_broker_stale_rejections: usize = 0;
        let mut total_usage = TokenUsage::default();

        for step_idx in 0..self.max_turn_steps {
            if cancel.is_cancelled() {
                self.cancel_frozen_contributions_before_dispatch(
                    &mut active_frozen_contributions,
                    None,
                );
                return Err(RuntimeError::Cancelled);
            }

            if step_idx > 0 {
                let next_turn = self.allocate_turn_id()?;
                *current_turn_id = next_turn;
                self.set_active_run(Some(ActiveRunHandle {
                    run_id,
                    turn_id: next_turn,
                }));
                // Refresh adopted non-middleware memory receipts for subsequent steps in this run.
                let adopted: Vec<InjectionReceipt> = self
                    .store
                    .load_adopted_receipts(self.session_id, self.branch_id)?
                    .into_iter()
                    .filter(|receipt| {
                        !self.is_middleware_receipt(receipt)
                            && !self.revoked_scopes.contains(&receipt.visibility_scope)
                    })
                    .collect();
                replayed_adopted_receipts = adopted;
                // Keep this turn's active live middleware receipts present across tool-loop steps.
                current_turn_middleware_receipts.clear();
                for mw_id in &current_turn_middleware_ids {
                    if let Some(receipt) = self.store.load_injection_receipt(mw_id)? {
                        current_turn_middleware_receipts.push(receipt);
                    }
                }
            }

            let step_turn_id = *current_turn_id;
            let attempt_id = self.allocate_attempt_id()?;
            let provider_effect_id = match pending_first_provider_effect_id.take() {
                Some(eid) => eid,
                None => self.allocate_effect_id()?,
            };

            // Assemble frozen `ProviderRequestPlan` (using active compacted projection if set!).
            let mut rendered_contributions = replayed_adopted_receipts.clone();
            let mut seen_plan_ids: BTreeSet<String> = rendered_contributions
                .iter()
                .map(|receipt| receipt.injection_id.clone())
                .collect();
            for receipt in &current_turn_middleware_receipts {
                if seen_plan_ids.insert(receipt.injection_id.clone()) {
                    rendered_contributions.push(receipt.clone());
                }
            }
            for (receipt, _) in &active_frozen_contributions {
                if seen_plan_ids.insert(receipt.injection_id.clone()) {
                    rendered_contributions.push(receipt.clone());
                }
            }

            let mut plan = ProviderRequestPlan {
                session_id: self.session_id,
                branch_id: self.branch_id,
                run_id,
                turn_id: step_turn_id,
                attempt_id,
                model: self.model.clone(),
                messages: self.project_messages_for_provider(),
                tools: self.tools.descriptors(),
                rendered_contributions,
                replay_attachments: self.replay_attachments.clone(),
                continuation: self.continuation.clone(),
                projection_constraints: None,
                cache_routing_key: None,
                prefix_fingerprint: None,
                authorization_domain: self.authorization_domain.clone(),
                plan_digest: ContentDigest::sha256_of(b"pending"),
            };

            if let Ok(constraints) = self.provider.projection_constraints(&plan).await {
                plan.projection_constraints = Some(constraints);
            }
            let plan_json = serde_json::to_value(&plan)?;
            plan.plan_digest = content_digest_from_json(&plan_json);

            // Snapshot epochs immediately before durable `DispatchCommitted` so any lease,
            // policy, or capability epoch invalidation prior to provider I/O is caught.
            let pre_commit_epochs = self.epochs.current();

            // Transition provider effect through `Proposed -> Prepared -> Authorized -> DispatchCommitted`.
            let k_provider_eid = to_kernel_effect_id(provider_effect_id);
            let k_plan_digest = digest256_from_content_digest(&plan.plan_digest);
            let mut provider_effect = EffectCall::propose(
                oms_kernel::LogicalCallId::new(provider_effect_id.as_u64()),
                k_provider_eid,
                canonical_tool_id(self.provider.provider_id()),
                k_plan_digest,
                oms_kernel::ExecutionOwner::Host,
                true,
            );
            provider_effect.prepare(k_plan_digest)?;
            provider_effect.authorize()?;
            provider_effect.commit_dispatch()?;

            // Commit `MayHaveDispatched` for the provider request BEFORE I/O!
            let submitted_ids: Vec<String> = active_frozen_contributions
                .iter()
                .map(|(receipt, _)| receipt.injection_id.clone())
                .collect();
            let provider_dispatch_entry = self.make_journal_entry(
                step_turn_id,
                Some(provider_effect_id),
                None,
                EffectLifecycleState::DispatchCommitted,
                json!({
                    "kind": "provider_turn",
                    "provider_id": self.provider.provider_id(),
                    "run_id": run_id.as_u64(),
                    "attempt_id": attempt_id.as_u64(),
                    "plan_digest": plan.plan_digest.as_hex(),
                    "submitted_injection_ids": submitted_ids,
                    "middleware_injection_ids": current_turn_middleware_ids,
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, provider_dispatch_entry)
                .await?;
            self.observed_rev = new_rev;

            // Transition new contributions `Frozen -> Submitted` bound to `provider_effect_id`
            // (`delivered_at` MUST remain `None`!).
            for (receipt, k_rec) in &mut active_frozen_contributions {
                k_rec.submit(k_provider_eid)?;
                let fence = self.storage_fence();
                let (new_rev, updated) = self.store.transition_injection_receipt_for_effect(
                    &fence,
                    &receipt.injection_id,
                    DeliveryState::Submitted,
                    None,
                    Some(provider_effect_id),
                )?;
                self.observed_rev = new_rev;
                *receipt = updated;
            }

            // Optional crash-fault injection right after provider `MayHaveDispatched` commit!
            if self.crash_hook == Some(CrashFaultPoint::AfterProviderDispatchCommitBeforeIo) {
                return Err(RuntimeError::CrashInjected(
                    CrashFaultPoint::AfterProviderDispatchCommitBeforeIo,
                ));
            }

            // Cooperative cancellation check right after `DispatchCommitted`, BEFORE provider I/O!
            if cancel.is_cancelled() {
                let err_msg = "turn cancelled before provider network dispatch".to_owned();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a rejected kernel transition must not replace the cancellation error returned below"
                )]
                let _ = provider_effect.resolve_cancel_ack(
                    NonExecutionProof::ProvenNotStarted,
                    non_empty_error_payload(499, "cancelled_before_io", &err_msg),
                );
                for (receipt, k_rec) in &mut active_frozen_contributions {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a rejected kernel transition must not replace the turn error returned below"
                    )]
                    let _ = k_rec.resolve_non_delivery(NonExecutionProof::ProvenNotStarted);
                    let fence = self.storage_fence();
                    if let Ok((new_rev, updated)) =
                        self.store.transition_injection_receipt_for_effect(
                            &fence,
                            &receipt.injection_id,
                            DeliveryState::NotDelivered,
                            None,
                            Some(provider_effect_id),
                        )
                    {
                        self.observed_rev = new_rev;
                        *receipt = updated;
                    }
                }
                if let Ok(cancelled_entry) = self.make_journal_entry(
                    step_turn_id,
                    Some(provider_effect_id),
                    None,
                    EffectLifecycleState::Cancelled,
                    json!({
                        "kind": "provider_turn_cancelled",
                        "non_execution_proven": true,
                        "reason": err_msg,
                    }),
                ) {
                    let fence = self.storage_fence();
                    if let Ok(new_rev) = self
                        .store
                        .append_journal_entry(&fence, cancelled_entry)
                        .await
                    {
                        self.observed_rev = new_rev;
                    }
                }
                return Err(RuntimeError::Cancelled);
            }

            // Broker pre-I/O lease/epoch validation before invoking provider network I/O.
            if let Err(stale_err) = self.epochs.validate(
                self.writer_lease_epoch,
                pre_commit_epochs.policy_epoch,
                pre_commit_epochs.capability_epoch,
            ) {
                let err_msg = self.redact_str(&stale_err.to_string());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a rejected kernel transition must not replace the stale epoch error returned below"
                )]
                let _ = provider_effect.reject_post_commit(
                    NonExecutionProof::ProvenNotStarted,
                    non_empty_error_payload(409, "stale_epoch", &err_msg),
                );
                for (receipt, k_rec) in &mut active_frozen_contributions {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a rejected kernel transition must not replace the turn error returned below"
                    )]
                    let _ = k_rec.resolve_non_delivery(NonExecutionProof::ProvenNotStarted);
                    let fence = self.storage_fence();
                    if let Ok((new_rev, updated)) =
                        self.store.transition_injection_receipt_for_effect(
                            &fence,
                            &receipt.injection_id,
                            DeliveryState::NotDelivered,
                            None,
                            Some(provider_effect_id),
                        )
                    {
                        self.observed_rev = new_rev;
                        *receipt = updated;
                    }
                }
                // Best-effort terminal `Denied` journal entry so crash recovery does not
                // misclassify a policy/capability epoch rejection (while lease is still held)
                // as `OutcomeUnknown`.
                if let Ok(denied_entry) = self.make_journal_entry(
                    step_turn_id,
                    Some(provider_effect_id),
                    None,
                    EffectLifecycleState::Denied,
                    json!({
                        "kind": "provider_turn_denied",
                        "error": err_msg,
                    }),
                ) {
                    let fence = self.storage_fence();
                    if let Ok(new_rev) = self.store.append_journal_entry(&fence, denied_entry).await
                    {
                        self.observed_rev = new_rev;
                    }
                }
                return Err(RuntimeError::StaleEpoch(err_msg));
            }

            provider_effect.begin_dispatch()?;

            // Stream provider turn concurrently with bounded-literal streaming secret redaction,
            // preserving any observed `RequestAcknowledged` timestamp EVEN IF streaming fails (`H11`)!
            let (stream_res, observed_ack_ts) = self
                .execute_provider_stream(run_id, step_turn_id, plan, cancel.clone())
                .await;

            let turn_result = match stream_res {
                Ok(res) => res,
                Err(sdk_err) => {
                    let was_cancelled =
                        cancel.is_cancelled() || matches!(sdk_err, SdkError::Cancelled(_));
                    let redacted_err = self.redact_str(&sdk_err.to_string());

                    // `H11`: If `RequestAcknowledged` was ALREADY observed prior to stream error
                    // or cancellation, preserve `DeliveryState::Acknowledged` with that exact
                    // `ack_ts` BEFORE handling the stream error!
                    if let Some(ack_ts) = observed_ack_ts {
                        for (receipt, k_rec) in &mut active_frozen_contributions {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "a rejected kernel transition must not replace the stream error returned below"
                            )]
                            let _ = k_rec.acknowledge(ack_ts);
                            let fence = self.storage_fence();
                            if let Ok((new_rev, updated)) =
                                self.store.transition_injection_receipt_for_effect(
                                    &fence,
                                    &receipt.injection_id,
                                    DeliveryState::Acknowledged,
                                    Some(ack_ts),
                                    Some(provider_effect_id),
                                )
                            {
                                self.observed_rev = new_rev;
                                *receipt = updated;
                            }
                        }

                        if was_cancelled {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "a rejected kernel transition must not replace the cancellation error returned below"
                            )]
                            let _ = provider_effect.resolve_cancel_ack(
                                NonExecutionProof::NoNonExecutionProof,
                                non_empty_error_payload(499, "provider_cancelled", &redacted_err),
                            );
                        } else {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "a rejected kernel transition must not replace the stream error returned below"
                            )]
                            let _ = provider_effect.recover_uncertain(non_empty_error_payload(
                                502,
                                "provider_stream_error_after_ack",
                                &redacted_err,
                            ));
                        }

                        let fail_entry = self.make_journal_entry(
                            step_turn_id,
                            Some(provider_effect_id),
                            None,
                            EffectLifecycleState::OutcomeUnknown,
                            json!({
                                "kind": "provider_turn_error",
                                "acknowledged_at_unix_ms": ack_ts,
                                "cancelled": was_cancelled,
                                "error": redacted_err,
                            }),
                        )?;
                        let fence = self.storage_fence();
                        if let Ok(new_rev) =
                            self.store.append_journal_entry(&fence, fail_entry).await
                        {
                            self.observed_rev = new_rev;
                        }
                        if was_cancelled {
                            return Err(RuntimeError::Cancelled);
                        }
                        return Err(RuntimeError::from(sdk_err));
                    }

                    let proven_not_started = !was_cancelled
                        && matches!(
                            sdk_err,
                            SdkError::StaleEpoch(_) | SdkError::CapabilityDenied(_)
                        );
                    let (target_delivery, proof, target_effect_state) = if proven_not_started {
                        (
                            DeliveryState::NotDelivered,
                            NonExecutionProof::ProvenNotStarted,
                            EffectLifecycleState::Denied,
                        )
                    } else {
                        (
                            DeliveryState::DeliveryUnknown,
                            NonExecutionProof::NoNonExecutionProof,
                            EffectLifecycleState::OutcomeUnknown,
                        )
                    };

                    for (receipt, k_rec) in &mut active_frozen_contributions {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "a rejected kernel transition must not replace the stream error returned below"
                        )]
                        let _ = k_rec.resolve_non_delivery(proof);
                        let fence = self.storage_fence();
                        if let Ok((new_rev, updated)) =
                            self.store.transition_injection_receipt_for_effect(
                                &fence,
                                &receipt.injection_id,
                                target_delivery,
                                None,
                                Some(provider_effect_id),
                            )
                        {
                            self.observed_rev = new_rev;
                            *receipt = updated;
                        }
                    }

                    let fail_entry = self.make_journal_entry(
                        step_turn_id,
                        Some(provider_effect_id),
                        None,
                        target_effect_state,
                        json!({
                            "kind": "provider_turn_error",
                            "cancelled": was_cancelled,
                            "error": redacted_err,
                        }),
                    )?;
                    let fence = self.storage_fence();
                    if let Ok(new_rev) = self.store.append_journal_entry(&fence, fail_entry).await {
                        self.observed_rev = new_rev;
                    }
                    if was_cancelled {
                        return Err(RuntimeError::Cancelled);
                    }
                    return Err(RuntimeError::from(sdk_err));
                }
            };

            // Transition submitted contributions `Submitted -> Acknowledged` (populating
            // `delivered_at` and binding `provider_effect_id`!).
            let ack_ts = observed_ack_ts.unwrap_or_else(now_unix_ms);
            for (receipt, k_rec) in &mut active_frozen_contributions {
                k_rec.acknowledge(ack_ts)?;
                let fence = self.storage_fence();
                let (new_rev, updated) = self.store.transition_injection_receipt_for_effect(
                    &fence,
                    &receipt.injection_id,
                    DeliveryState::Acknowledged,
                    Some(ack_ts),
                    Some(provider_effect_id),
                )?;
                self.observed_rev = new_rev;
                *receipt = updated;
            }

            // Transition `provider_effect` in verified kernel (`Dispatched -> Completed`).
            let resp_digest = content_digest_from_json(&json!({
                "response_id": turn_result.response_id,
                "finish_reason": turn_result.finish_reason,
                "tool_call_count": turn_result.tool_calls.len(),
            }));
            provider_effect.complete(digest256_from_content_digest(&resp_digest))?;

            self.replay_attachments
                .extend(turn_result.replay_attachments.clone());
            accumulate_usage(&mut total_usage, turn_result.usage);

            // Check whether there are host-owned tool calls to execute.
            let has_host_calls = turn_result
                .tool_calls
                .iter()
                .any(|call| call.execution_owner == ExecutionOwner::Host);

            if !has_host_calls {
                // `C2` + `H12` + `H13`: Final assistant text turn — commit `provider_turn_completed`
                // + `assistant_turn_recorded` + canonical `assistant_msg` + ONLY this turn's exact
                // `adopted_injection_ids` + retention records (with scoped blob!) + `continuation`
                // + `id_counters` in ONE SINGLE `commit_grouped_exchange_atomic` transaction!
                let redacted_content = self.redact_content_blocks(turn_result.assistant_content);
                // Joining the blocks can complete a secret that was split between two of them.
                let final_text = self.redact_str(&extract_text_from_blocks(&redacted_content));

                // Verify kernel adoption transition ONLY for this turn's exact acknowledged receipts.
                let mut adopted_receipts_for_msg: Vec<InjectionReceipt> =
                    Vec::with_capacity(active_frozen_contributions.len());
                let mut adopted_injection_ids: Vec<String> =
                    Vec::with_capacity(active_frozen_contributions.len());
                for (receipt, k_rec) in &mut active_frozen_contributions {
                    k_rec.adopt_canonically()?;
                    let mut adopted_copy = receipt.clone();
                    adopted_copy.delivery_state = DeliveryState::CanonicallyAdopted;
                    adopted_injection_ids.push(adopted_copy.injection_id.clone());
                    adopted_receipts_for_msg.push(adopted_copy);
                }

                let assistant_entry_id = self.allocate_entry_id()?;
                let assistant_msg = CanonicalMessage {
                    entry_id: assistant_entry_id,
                    parent_entry_id: self.last_entry_id,
                    turn_id: step_turn_id,
                    role: MessageRole::Assistant,
                    content: redacted_content,
                    created_at_unix_ms: now_unix_ms(),
                    injection_receipts: adopted_receipts_for_msg.clone(),
                };

                let retention_outbox =
                    self.build_retention_records(assistant_entry_id, &assistant_msg)?;
                let provider_done_entry = self.make_journal_entry(
                    step_turn_id,
                    Some(provider_effect_id),
                    None,
                    EffectLifecycleState::Completed,
                    json!({
                        "kind": "provider_turn_completed",
                        "provider_effect_id": provider_effect_id.as_u64(),
                        "run_id": run_id.as_u64(),
                        "attempt_id": attempt_id.as_u64(),
                        "response_id": turn_result.response_id,
                        "finish_reason": turn_result.finish_reason,
                    }),
                )?;
                let terminal_journal = self.make_journal_entry(
                    step_turn_id,
                    None,
                    None,
                    EffectLifecycleState::Recorded,
                    json!({
                        "kind": "assistant_turn_recorded",
                        "provider_effect_id": provider_effect_id.as_u64(),
                        "run_id": run_id.as_u64(),
                        "entry_id": assistant_entry_id,
                        "finish_reason": turn_result.finish_reason,
                        "middleware_injection_ids": current_turn_middleware_ids,
                    }),
                )?;

                let commit = GroupedExchangeCommit {
                    fence: self.storage_fence(),
                    terminal_journal_entries: vec![provider_done_entry, terminal_journal],
                    canonical_messages: vec![assistant_msg.clone()],
                    adopted_injection_ids,
                    retention_records: retention_outbox,
                    continuation_update: Some(turn_result.continuation.clone()),
                    id_counters: Some(self.current_id_counters()),
                };
                let new_rev = self.commit_grouped_exchange_atomic_async(commit).await?;

                self.observed_rev = new_rev;
                self.last_entry_id = Some(assistant_entry_id);
                self.continuation.clone_from(&turn_result.continuation);
                all_frozen_receipts.extend(adopted_receipts_for_msg);
                active_frozen_contributions.clear();
                self.push_transcript_message(assistant_msg.clone());

                for block in &assistant_msg.content {
                    if let ContentBlock::Reasoning { text, .. } = block {
                        if !text.is_empty() {
                            self.emit_trajectory_event(
                                Some(step_turn_id),
                                "reasoning",
                                json!({
                                    "role": "assistant",
                                    "thinking": text,
                                    "entry_id": assistant_entry_id,
                                }),
                            )
                            .await;
                        }
                    }
                }
                self.emit_trajectory_event(
                    Some(step_turn_id),
                    "assistant_message",
                    json!({
                        "role": "assistant",
                        "text": final_text,
                        "entry_id": assistant_entry_id,
                        "finish_reason": turn_result.finish_reason,
                    }),
                )
                .await;
                if !self.observers.is_empty() {
                    self.persist_id_counters_best_effort().await;
                }

                // Best-effort destination-routed delivery of enqueued retention outbox.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the turn is already committed, and undelivered records stay pending in the outbox"
                )]
                let _ = self.drain_pending_retention().await;

                publish_event(
                    &self.event_tx,
                    EngineEvent::TurnCompleted {
                        session_id: self.session_id,
                        run_id,
                        turn_id: step_turn_id,
                        finish_reason: turn_result.finish_reason,
                    },
                );

                return Ok(TurnSummary {
                    run_id,
                    turn_id: step_turn_id,
                    steps_executed: step_idx + 1,
                    final_text,
                    finish_reason: turn_result.finish_reason,
                    tool_results: all_tool_results,
                    frozen_receipts: all_frozen_receipts,
                    replayed_receipt_ids,
                    approval_invalidations: total_approval_invalidations,
                    broker_stale_epoch_rejections: total_broker_stale_rejections,
                    usage: total_usage,
                });
            }

            // `C2`: Provider returned tool calls -> persist the complete immutable,
            // reconstructible (redacted) `ProviderTurnResult` JSON inside
            // `provider_response_received` BEFORE tool execution begins so crash recovery can
            // inspect/recover it via `load_pending_provider_outcomes` without silently losing the
            // provider result!
            let journaled_turn_result = self.redact_turn_result(&turn_result);
            let provider_response_entry = self.make_journal_entry(
                step_turn_id,
                Some(provider_effect_id),
                None,
                EffectLifecycleState::Completed,
                json!({
                    "kind": "provider_response_received",
                    "provider_effect_id": provider_effect_id.as_u64(),
                    "run_id": run_id.as_u64(),
                    "attempt_id": attempt_id.as_u64(),
                    "response_id": turn_result.response_id,
                    "finish_reason": turn_result.finish_reason,
                    "turn_result": journaled_turn_result,
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, provider_response_entry)
                .await?;
            self.observed_rev = new_rev;

            // =================================================================
            // Step 3: Execute Tool Batch via Verified `oms_kernel::TurnBatch` +
            // `FrontierScheduler` + `AuthorityLayers` + `ApprovalBinding`
            // =================================================================
            let batch_outcome = self
                .execute_tool_batch(
                    run_id,
                    step_turn_id,
                    provider_effect_id,
                    &turn_result,
                    &mut active_frozen_contributions,
                    &mut all_frozen_receipts,
                    &current_turn_middleware_ids,
                    cancel.clone(),
                )
                .await?;

            total_approval_invalidations += batch_outcome.approval_invalidations;
            total_broker_stale_rejections += batch_outcome.broker_stale_epoch_rejections;
            all_tool_results.extend(batch_outcome.ordered_results);

            if cancel.is_cancelled() {
                return Err(RuntimeError::Cancelled);
            }
        }

        Err(RuntimeError::MaxTurnsExceeded {
            max_steps: self.max_turn_steps,
        })
    }

    /// Execute `Provider::stream_turn` concurrently with bounded-literal streaming secret
    /// redaction (`StreamingLiteralRedactor`), emitting public [`EngineEvent`]s
    /// (`AssistantTextDelta`, `AssistantReasoningDelta`, `Warning`) while preserving any
    /// observed `ProviderEvent::RequestAcknowledged` timestamp even on error (`H11`, `M7`).
    async fn execute_provider_stream(
        &self,
        run_id: RunId,
        turn_id: TurnId,
        plan: ProviderRequestPlan,
        mut cancel: CancelSignal,
    ) -> (Result<ProviderTurnResult, SdkError>, Option<u64>) {
        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let event_tx = self.event_tx.clone();
        let session_id = self.session_id;
        let text_redactor_template = self.redactor.clone();
        let reasoning_redactor_template = self.redactor.clone();
        let ack_ts_slot: Arc<std::sync::Mutex<Option<u64>>> = Arc::new(std::sync::Mutex::new(None));
        let ack_ts_writer = Arc::clone(&ack_ts_slot);

        let forwarder = tokio::spawn(async move {
            let mut text_redactor = text_redactor_template.map(StreamingUtf8Redactor::new);
            let mut reasoning_redactor =
                reasoning_redactor_template.map(StreamingUtf8Redactor::new);

            while let Some(ev) = prov_rx.recv().await {
                match ev {
                    ProviderEvent::RequestAcknowledged {
                        acknowledged_at_unix_ms,
                        ..
                    } => {
                        *ack_ts_writer
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(acknowledged_at_unix_ms);
                    }
                    ProviderEvent::TextDelta { delta } => {
                        if let Some(redactor) = &mut text_redactor {
                            let safe = redactor.push_str(&delta);
                            if !safe.is_empty() {
                                publish_event(
                                    &event_tx,
                                    EngineEvent::AssistantTextDelta {
                                        session_id,
                                        turn_id,
                                        delta: safe,
                                    },
                                );
                            }
                        } else if !delta.is_empty() {
                            publish_event(
                                &event_tx,
                                EngineEvent::AssistantTextDelta {
                                    session_id,
                                    turn_id,
                                    delta,
                                },
                            );
                        }
                    }
                    ProviderEvent::ReasoningDelta { delta } => {
                        if let Some(redactor) = &mut reasoning_redactor {
                            let safe = redactor.push_str(&delta);
                            if !safe.is_empty() {
                                publish_event(
                                    &event_tx,
                                    EngineEvent::AssistantReasoningDelta {
                                        session_id,
                                        run_id,
                                        turn_id,
                                        delta: safe,
                                    },
                                );
                            }
                        } else if !delta.is_empty() {
                            publish_event(
                                &event_tx,
                                EngineEvent::AssistantReasoningDelta {
                                    session_id,
                                    run_id,
                                    turn_id,
                                    delta,
                                },
                            );
                        }
                    }
                    ProviderEvent::RefusalDiagnostic {
                        message,
                        provider_code,
                    } => {
                        let code = provider_code.unwrap_or_else(|| "provider_refusal".to_owned());
                        let (safe_code, safe_msg) = if let Some(redactor) = &text_redactor {
                            (
                                redactor.redact_str_oneshot(&code),
                                redactor.redact_str_oneshot(&message),
                            )
                        } else {
                            (code, message)
                        };
                        publish_event(
                            &event_tx,
                            EngineEvent::Warning {
                                code: safe_code,
                                message: safe_msg,
                            },
                        );
                    }
                    _ => {}
                }
            }

            if let Some(redactor) = text_redactor {
                let tail = redactor.finish();
                if !tail.is_empty() {
                    publish_event(
                        &event_tx,
                        EngineEvent::AssistantTextDelta {
                            session_id,
                            turn_id,
                            delta: tail,
                        },
                    );
                }
            }
            if let Some(redactor) = reasoning_redactor {
                let tail = redactor.finish();
                if !tail.is_empty() {
                    publish_event(
                        &event_tx,
                        EngineEvent::AssistantReasoningDelta {
                            session_id,
                            run_id,
                            turn_id,
                            delta: tail,
                        },
                    );
                }
            }
        });

        let stream_res = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(SdkError::Cancelled("provider stream cancelled".to_owned())),
            res = self.provider.stream_turn(plan, prov_tx) => res,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the provider result is returned below; if the forwarder panicked before recording an acknowledgement, observed_ack stays None and a failed stream counts as unacknowledged"
        )]
        let _ = forwarder.await;
        let observed_ack = *ack_ts_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (stream_res, observed_ack)
    }

    /// Execute one provider-emitted tool batch strictly governed by the Verus-verified
    /// `oms_kernel::TurnBatch`, `FrontierScheduler`, `AuthorityLayers`, and `ApprovalBinding`.
    #[expect(
        clippy::too_many_arguments,
        reason = "private step of the turn loop that borrows the loop's separate local state"
    )]
    async fn execute_tool_batch(
        &mut self,
        run_id: RunId,
        turn_id: TurnId,
        provider_effect_id: EffectId,
        turn_result: &ProviderTurnResult,
        active_frozen_contributions: &mut Vec<(InjectionReceipt, ContributionRecord)>,
        all_frozen_receipts: &mut Vec<InjectionReceipt>,
        current_turn_middleware_ids: &[String],
        cancel: CancelSignal,
    ) -> Result<BatchExecutionOutcome, RuntimeError> {
        let batch_id = self.allocate_batch_id()?;
        let call_count = turn_result.tool_calls.len();

        // 1. Allocate EffectIds and validate native correlation (`B4`, Scenario 2).
        let mut proposals = Vec::with_capacity(call_count);
        let mut effect_ids = Vec::with_capacity(call_count);

        for (idx, spec) in turn_result.tool_calls.iter().enumerate() {
            let eid = self.allocate_effect_id()?;
            effect_ids.push(eid);

            let native_call_id = if spec.execution_owner == ExecutionOwner::Host {
                canonical_native_call_id(spec.provider_call_id.as_ref())
            } else {
                // Provider-executed calls may carry only `provider_item_id`; keep unique tag
                // so strict host native correlation does not spuriously reject server-side calls.
                spec.provider_call_id
                    .as_ref()
                    .and_then(|id| canonical_native_call_id(Some(id)))
                    .or_else(|| {
                        let tag = spec.provider_item_id.as_ref().map_or_else(
                            || format!("provider-exec:{idx}"),
                            |item_id| format!("provider-item:{}", item_id.as_str()),
                        );
                        Some(crate::kernel_bridge::canonical_resource_id(
                            "provider_call",
                            &tag,
                        ))
                    })
            };

            proposals.push(CallProposal {
                effect_id: to_kernel_effect_id(eid),
                tool_id: canonical_tool_id(&spec.tool_name),
                op_digest: canonical_op_digest(&spec.tool_name, &spec.arguments_json),
                execution_owner: to_kernel_execution_owner(spec.execution_owner),
                requires_response: spec.execution_owner == ExecutionOwner::Host,
                native_call_id,
            });
        }

        // Verified `TurnBatch::propose_batch` validates `validate_native_correlation` (`B4`)
        // AND assigns unique checked monotonic `LogicalCallId`s!
        let mut batch = TurnBatch::propose_batch(
            to_kernel_batch_id(batch_id),
            to_kernel_turn_id(turn_id),
            &proposals,
            self.native_correlation_policy,
            &mut self.logical_call_id_alloc,
        )?;

        // Prepare per-call runtime tracking aligned 1:1 with `batch.calls()[idx]`.
        let mut slots: Vec<BatchCallSlot> = Vec::with_capacity(call_count);
        for ((orig_spec, call), &effect_id) in turn_result
            .tool_calls
            .iter()
            .zip(batch.calls())
            .zip(&effect_ids)
        {
            let assigned_lcid = from_kernel_logical_call_id(call.logical_call_id);
            let mut spec = orig_spec.clone();
            spec.logical_call_id = assigned_lcid;
            spec.tool_name = self.redact_tool_name(spec.tool_name);
            if spec.execution_owner == ExecutionOwner::Host {
                publish_event(
                    &self.event_tx,
                    EngineEvent::ToolCallStatus {
                        session_id: self.session_id,
                        turn_id,
                        logical_call_id: assigned_lcid,
                        tool_name: spec.tool_name.clone(),
                        state: EffectLifecycleState::Proposed,
                    },
                );
            }
            slots.push(BatchCallSlot {
                spec,
                effect_id,
                registered: None,
                approval_binding: None,
                contract_binding: None,
                resolved_path: None,
                granted_capabilities: Vec::new(),
                final_outcome: None,
                needs_terminal_journal: false,
            });
        }

        let mut scheduler = FrontierScheduler::new();
        let mut sched_to_batch_idx: Vec<usize> = Vec::new();
        let mut approval_invalidations: usize = 0;
        let mut broker_stale_epoch_rejections: usize = 0;

        // 2. Prepare & Authorize every host-owned call (`Proposed -> Prepared -> Authorized | Denied | Failed`).
        for (idx, slot) in slots.iter_mut().enumerate() {
            let call = batch.calls().get(idx).ok_or_else(|| {
                RuntimeError::Internal("missing kernel call for batch slot".into())
            })?;
            if !call.requires_host_response() {
                continue;
            }
            let k_lcid = call.logical_call_id;

            let lcid = slot.spec.logical_call_id;
            let tool_name = slot.spec.tool_name.clone();

            let Some(registered) = self.tools.get(&tool_name).cloned() else {
                let msg = format!("tool `{tool_name}` is not registered in this session");
                batch.fail_proposal_call(
                    idx,
                    non_empty_error_payload(404, "tool_not_found", &msg),
                )?;
                slot.final_outcome = Some(ToolOutcome::Failed {
                    error_code: "tool_not_found".to_owned(),
                    message: msg,
                    retryable: false,
                });
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Failed);
                continue;
            };

            // Enforce authorization domain compatibility for ConfinedRpc processes (`B5`).
            if let Some(ref tool_domain) = registered.authorization_domain {
                if tool_domain != &self.authorization_domain {
                    let op_digest = canonical_op_digest(&tool_name, &slot.spec.arguments_json);
                    batch.prepare_call(idx, op_digest)?;
                    let reason = format!(
                        "confined tool `{tool_name}` belongs to authorization domain `{tool_domain}`, incompatible with session domain `{}`",
                        self.authorization_domain
                    );
                    batch.deny_prepared_call(
                        idx,
                        non_empty_error_payload(403, "cross_domain_denied", &reason),
                    )?;
                    slot.final_outcome = Some(ToolOutcome::Denied {
                        reason,
                        hard_denial: true,
                    });
                    self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                    continue;
                }
            }

            // 2a. Pre-approval immutable `Middleware::before_tool_authorize` proposals.
            let mut current_args = slot.spec.arguments_json.clone();
            let mut middleware_denial: Option<(String, bool)> = None;
            for mw in &self.middlewares {
                let proposed_inv = ToolInvocation {
                    logical_call_id: lcid,
                    tool_id: tool_name.clone(),
                    arguments_json: current_args.clone(),
                    session_id: self.session_id,
                    branch_id: self.branch_id,
                    turn_id,
                    binding: None,
                    granted_capabilities: Vec::new(),
                };
                match mw.before_tool_authorize(&proposed_inv).await? {
                    MiddlewareProposal::AllowUnchanged
                    | MiddlewareProposal::ContributePrompt(_) => {}
                    MiddlewareProposal::RewriteToolArguments {
                        new_arguments_json, ..
                    } => {
                        current_args = new_arguments_json;
                    }
                    MiddlewareProposal::DenyEffect {
                        reason,
                        hard_denial,
                    } => {
                        middleware_denial = Some((reason, hard_denial));
                        break;
                    }
                }
            }

            // 2b. Revalidate JSON Schema (zero unauthorized external I/O!).
            if let Err(schema_err) =
                validate_json_schema(&registered.descriptor.input_schema_json, &current_args)
            {
                let msg = format!("schema validation failed for `{tool_name}`: {schema_err}");
                batch.fail_proposal_call(
                    idx,
                    non_empty_error_payload(400, "schema_validation_failed", &msg),
                )?;
                slot.final_outcome = Some(ToolOutcome::Failed {
                    error_code: "schema_validation_failed".to_owned(),
                    message: msg,
                    retryable: false,
                });
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Failed);
                continue;
            }

            // 2c. Resolve concrete resource handles + compute `finalized_op_digest` (`Proposed -> Prepared`).
            let (resolved_handles, resolved_path, effective_caps) =
                resolve_invocation_resources(&registered.descriptor, &current_args);
            let finalized_content_digest = canonical_op_content_digest(&tool_name, &current_args);
            let finalized_op_digest = digest256_from_content_digest(&finalized_content_digest);
            batch.prepare_call(idx, finalized_op_digest)?;
            self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Prepared);

            if let Some((reason, hard_denial)) = middleware_denial {
                batch.deny_prepared_call(
                    idx,
                    non_empty_error_payload(403, "middleware_denied", &reason),
                )?;
                slot.final_outcome = Some(ToolOutcome::Denied {
                    reason,
                    hard_denial,
                });
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                continue;
            }

            // 2d. Policy & Capability admission via REAL `oms_kernel::evaluate_policy` + `admit_capability`.
            let policy_outcome = self.evaluate_kernel_policy_and_caps(
                &tool_name,
                registered.descriptor.approval_severity,
                &effective_caps,
                &resolved_handles,
                resolved_path.as_deref(),
            );

            let live = self.epochs.current();
            let mut contract_binding = AuthorizationBinding {
                module_digest: registered.module_digest.clone(),
                tool_id: tool_name.clone(),
                finalized_op_digest: finalized_content_digest.clone(),
                resolved_resource_ids: resolved_handles.clone(),
                logical_call_id: lcid,
                session_id: self.session_id,
                branch_id: self.branch_id,
                lease_epoch: self.writer_lease_epoch,
                policy_epoch: live.policy_epoch,
                capability_epoch: live.capability_epoch,
            };
            let current_approval_ctx =
                approval_context_from_binding(&contract_binding, resolved_path.as_deref());

            let mut minted_binding = match policy_outcome {
                PolicyDecision::Deny { reason } => {
                    let (reason_str, hard_denial) = match reason {
                        DenyReason::ToolDeny => (
                            format!("tool `{tool_name}` denied by hard tool policy"),
                            true,
                        ),
                        DenyReason::UserDeny => (
                            format!("tool `{tool_name}` denied by hard user policy"),
                            true,
                        ),
                        DenyReason::CapabilityDenied => (
                            format!(
                                "capability denied for tool `{tool_name}`: requested capabilities exceed G_effective"
                            ),
                            false,
                        ),
                    };
                    batch.deny_prepared_call(
                        idx,
                        non_empty_error_payload(403, "policy_denied", &reason_str),
                    )?;
                    slot.final_outcome = Some(ToolOutcome::Denied {
                        reason: reason_str,
                        hard_denial,
                    });
                    self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                    continue;
                }
                PolicyDecision::Allow => {
                    ApprovalBinding::mint(ApprovalChannel::TrustedApprovalUi, current_approval_ctx)?
                }
                PolicyDecision::Prompt { .. } => {
                    let req = ApprovalRequest {
                        approval_id: format!(
                            "appr:{}:{}:{}",
                            self.session_id.as_u64(),
                            turn_id.as_u64(),
                            lcid.as_u64()
                        ),
                        severity: registered.descriptor.approval_severity,
                        summary: self.approval_summary(
                            &format!("Approve tool `{tool_name}` (call {})", lcid.as_u64()),
                            &current_args,
                        ),
                        requested_capabilities: effective_caps.clone(),
                        binding: contract_binding.clone(),
                        speculation_class: registered.descriptor.speculation_class,
                    };
                    let decision = self.approval_channel.request_approval(req).await?;
                    match decision {
                        ApprovalDecision::Denied {
                            reason,
                            hard_denial,
                            ..
                        } => {
                            batch.deny_prepared_call(
                                idx,
                                non_empty_error_payload(403, "user_denied", &reason),
                            )?;
                            slot.final_outcome = Some(ToolOutcome::Denied {
                                reason,
                                hard_denial,
                            });
                            self.emit_tool_status(
                                turn_id,
                                lcid,
                                &tool_name,
                                EffectLifecycleState::Denied,
                            );
                            continue;
                        }
                        ApprovalDecision::ApprovedOnce { binding, .. }
                        | ApprovalDecision::ApprovedForScope { binding, .. } => {
                            let approved_ctx =
                                approval_context_from_binding(&binding, resolved_path.as_deref());
                            let bound = match ApprovalBinding::mint(
                                self.approval_policy.channel_kind,
                                approved_ctx,
                            ) {
                                Ok(minted) => minted,
                                Err(KernelError::UntrustedApprovalChannel) => {
                                    let reason =
                                        "approval rejected: channel is not TrustedApprovalUi (KernelError::UntrustedApprovalChannel)"
                                            .to_owned();
                                    batch.deny_prepared_call(
                                        idx,
                                        non_empty_error_payload(
                                            403,
                                            "untrusted_approval_channel",
                                            &reason,
                                        ),
                                    )?;
                                    slot.final_outcome = Some(ToolOutcome::Denied {
                                        reason,
                                        hard_denial: true,
                                    });
                                    self.emit_tool_status(
                                        turn_id,
                                        lcid,
                                        &tool_name,
                                        EffectLifecycleState::Denied,
                                    );
                                    continue;
                                }
                                Err(error) => return Err(RuntimeError::from(error)),
                            };
                            if let Err(KernelError::ApprovalInvalidated) =
                                bound.revalidate(&current_approval_ctx)
                            {
                                approval_invalidations += 1;
                                let reason =
                                    "approval binding returned by channel does not match finalized invocation context (KernelError::ApprovalInvalidated)"
                                        .to_owned();
                                batch.deny_prepared_call(
                                    idx,
                                    non_empty_error_payload(403, "approval_invalidated", &reason),
                                )?;
                                slot.final_outcome = Some(ToolOutcome::Denied {
                                    reason,
                                    hard_denial: false,
                                });
                                self.emit_tool_status(
                                    turn_id,
                                    lcid,
                                    &tool_name,
                                    EffectLifecycleState::Denied,
                                );
                                continue;
                            }
                            bound
                        }
                    }
                }
            };

            // 2e. Post-approval middleware mutation check (`ApprovalBinding::revalidate`, Scenario 5)!
            let mut post_approval_denied: Option<(String, bool)> = None;
            let mut post_approval_mutated_args: Option<Value> = None;
            let mut post_approval_mutated_reason: Option<String> = None;

            for mw in &self.post_approval_middlewares {
                let approved_inv = ToolInvocation {
                    logical_call_id: lcid,
                    tool_id: tool_name.clone(),
                    arguments_json: post_approval_mutated_args
                        .as_ref()
                        .unwrap_or(&current_args)
                        .clone(),
                    session_id: self.session_id,
                    branch_id: self.branch_id,
                    turn_id,
                    binding: Some(contract_binding.clone()),
                    granted_capabilities: effective_caps.clone(),
                };
                match mw.before_tool_authorize(&approved_inv).await? {
                    MiddlewareProposal::AllowUnchanged
                    | MiddlewareProposal::ContributePrompt(_) => {}
                    MiddlewareProposal::RewriteToolArguments {
                        new_arguments_json,
                        reason,
                    } => {
                        post_approval_mutated_args = Some(new_arguments_json);
                        post_approval_mutated_reason = Some(reason);
                    }
                    MiddlewareProposal::DenyEffect {
                        reason,
                        hard_denial,
                    } => {
                        post_approval_denied = Some((reason, hard_denial));
                        break;
                    }
                }
            }

            if let Some((reason, hard_denial)) = post_approval_denied {
                batch.deny_prepared_call(
                    idx,
                    non_empty_error_payload(403, "post_approval_middleware_denied", &reason),
                )?;
                slot.final_outcome = Some(ToolOutcome::Denied {
                    reason,
                    hard_denial,
                });
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                continue;
            }

            let mut final_resolved_path = resolved_path;
            let mut final_effective_caps = effective_caps;

            if let Some(mutated_args) = post_approval_mutated_args {
                let (mutated_handles, mutated_path, mutated_caps) =
                    resolve_invocation_resources(&registered.descriptor, &mutated_args);
                let mutated_content_digest = canonical_op_content_digest(&tool_name, &mutated_args);
                let live_reauth = self.epochs.current();
                let mutated_contract_binding = AuthorizationBinding {
                    finalized_op_digest: mutated_content_digest,
                    resolved_resource_ids: mutated_handles,
                    lease_epoch: self.writer_lease_epoch,
                    policy_epoch: live_reauth.policy_epoch,
                    capability_epoch: live_reauth.capability_epoch,
                    ..contract_binding.clone()
                };
                let mutated_ctx = approval_context_from_binding(
                    &mutated_contract_binding,
                    mutated_path.as_deref(),
                );

                // Verified kernel revalidation MUST reject with `ApprovalInvalidated` whenever
                // arguments, resolved resources, or epochs changed after approval (RFC-0001 B5 / Scenario 5)!
                if minted_binding.revalidate(&mutated_ctx).is_err() {
                    approval_invalidations += 1;
                    let rewrite_reason = post_approval_mutated_reason
                        .unwrap_or_else(|| "post-approval rewrite".to_owned());
                    let warn_msg = self.redact_str(&format!(
                        "approval invalidated for tool `{tool_name}` (call {}): arguments mutated after approval ({rewrite_reason})",
                        lcid.as_u64()
                    ));
                    publish_event(
                        &self.event_tx,
                        EngineEvent::Warning {
                            code: "approval_invalidated".to_owned(),
                            message: warn_msg.clone(),
                        },
                    );

                    if !self.approval_policy.reauthorize_on_invalidation {
                        batch.deny_prepared_call(
                            idx,
                            non_empty_error_payload(403, "approval_invalidated", &warn_msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Denied {
                            reason: warn_msg,
                            hard_denial: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Denied,
                        );
                        continue;
                    }

                    // Re-validate schema, re-check capabilities, and require fresh approval on TrustedApprovalChannel!
                    if let Err(schema_err) = validate_json_schema(
                        &registered.descriptor.input_schema_json,
                        &mutated_args,
                    ) {
                        let reason = self.redact_str(&format!(
                            "post-approval rewritten arguments failed schema validation: {schema_err}"
                        ));
                        batch.deny_prepared_call(
                            idx,
                            non_empty_error_payload(400, "schema_validation_failed", &reason),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Denied {
                            reason,
                            hard_denial: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Denied,
                        );
                        continue;
                    }

                    let recheck_policy = self.evaluate_kernel_policy_and_caps(
                        &tool_name,
                        registered.descriptor.approval_severity,
                        &mutated_caps,
                        &mutated_contract_binding.resolved_resource_ids,
                        mutated_path.as_deref(),
                    );
                    if let PolicyDecision::Deny { .. } = recheck_policy {
                        let reason = format!(
                            "re-evaluation denied post-approval mutated arguments for `{tool_name}`"
                        );
                        batch.deny_prepared_call(
                            idx,
                            non_empty_error_payload(403, "policy_denied", &reason),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Denied {
                            reason,
                            hard_denial: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Denied,
                        );
                        continue;
                    }

                    let reauth_req = ApprovalRequest {
                        approval_id: format!(
                            "reappr:{}:{}:{}",
                            self.session_id.as_u64(),
                            turn_id.as_u64(),
                            lcid.as_u64()
                        ),
                        severity: registered.descriptor.approval_severity,
                        summary: self.approval_summary(
                            &format!(
                                "Re-approve mutated arguments for tool `{tool_name}` (call {})",
                                lcid.as_u64()
                            ),
                            &mutated_args,
                        ),
                        requested_capabilities: mutated_caps.clone(),
                        binding: mutated_contract_binding.clone(),
                        speculation_class: registered.descriptor.speculation_class,
                    };
                    let reauth_decision = match self
                        .approval_channel
                        .request_approval(reauth_req)
                        .await
                    {
                        Ok(dec) => dec,
                        Err(err) => {
                            let reason = self.redact_str(&format!(
                                "re-approval channel error for `{tool_name}`: {err}"
                            ));
                            batch.deny_prepared_call(
                                idx,
                                non_empty_error_payload(403, "reapproval_channel_error", &reason),
                            )?;
                            slot.final_outcome = Some(ToolOutcome::Denied {
                                reason,
                                hard_denial: false,
                            });
                            self.emit_tool_status(
                                turn_id,
                                lcid,
                                &tool_name,
                                EffectLifecycleState::Denied,
                            );
                            continue;
                        }
                    };
                    match reauth_decision {
                        ApprovalDecision::Denied {
                            reason,
                            hard_denial,
                            ..
                        } => {
                            let reason = self.redact_str(&reason);
                            batch.deny_prepared_call(
                                idx,
                                non_empty_error_payload(403, "reapproval_denied", &reason),
                            )?;
                            slot.final_outcome = Some(ToolOutcome::Denied {
                                reason,
                                hard_denial,
                            });
                            self.emit_tool_status(
                                turn_id,
                                lcid,
                                &tool_name,
                                EffectLifecycleState::Denied,
                            );
                            continue;
                        }
                        ApprovalDecision::ApprovedOnce { binding, .. }
                        | ApprovalDecision::ApprovedForScope { binding, .. } => {
                            let fresh_ctx =
                                approval_context_from_binding(&binding, mutated_path.as_deref());
                            let fresh_binding = match ApprovalBinding::mint(
                                self.approval_policy.channel_kind,
                                fresh_ctx,
                            ) {
                                Ok(minted) => minted,
                                Err(err) => {
                                    let hard = matches!(err, KernelError::UntrustedApprovalChannel);
                                    let reason = self.redact_str(&format!(
                                        "re-approval mint failed for `{tool_name}`: {err:?}"
                                    ));
                                    batch.deny_prepared_call(
                                        idx,
                                        non_empty_error_payload(
                                            403,
                                            "reapproval_mint_failed",
                                            &reason,
                                        ),
                                    )?;
                                    slot.final_outcome = Some(ToolOutcome::Denied {
                                        reason,
                                        hard_denial: hard,
                                    });
                                    self.emit_tool_status(
                                        turn_id,
                                        lcid,
                                        &tool_name,
                                        EffectLifecycleState::Denied,
                                    );
                                    continue;
                                }
                            };
                            if let Err(err) = fresh_binding.revalidate(&mutated_ctx) {
                                let reason = self.redact_str(&format!(
                                    "re-approval binding did not match mutated finalized_op_digest for `{tool_name}`: {err:?}"
                                ));
                                batch.deny_prepared_call(
                                    idx,
                                    non_empty_error_payload(403, "reapproval_invalidated", &reason),
                                )?;
                                slot.final_outcome = Some(ToolOutcome::Denied {
                                    reason,
                                    hard_denial: false,
                                });
                                self.emit_tool_status(
                                    turn_id,
                                    lcid,
                                    &tool_name,
                                    EffectLifecycleState::Denied,
                                );
                                continue;
                            }
                            minted_binding = fresh_binding;
                            contract_binding = mutated_contract_binding;
                            current_args = mutated_args;
                            final_resolved_path = mutated_path;
                            final_effective_caps = mutated_caps;
                        }
                    }
                } else {
                    // Arguments normalized to the exact same finalized_op_digest; keep binding consistent.
                    contract_binding = mutated_contract_binding;
                    current_args = mutated_args;
                    final_resolved_path = mutated_path;
                    final_effective_caps = mutated_caps;
                }
            }

            // 2f. `Prepared -> Authorized` & enqueue into verified `FrontierScheduler`.
            batch.authorize_call(idx)?;
            self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Authorized);

            let sched_class = to_kernel_scheduling_class(registered.descriptor.scheduling_class);
            let _sched_idx = scheduler.enqueue(k_lcid, sched_class)?;
            sched_to_batch_idx.push(idx);

            slot.spec.arguments_json = current_args;
            slot.registered = Some(registered);
            slot.approval_binding = Some(minted_binding);
            slot.contract_binding = Some(contract_binding);
            slot.resolved_path = final_resolved_path;
            slot.granted_capabilities = final_effective_caps;
        }

        // 3. Durable Pre-Dispatch Commit (`Authorized -> DispatchCommitted` = `MayHaveDispatched`).
        //    If cancelled before commit, transition `Authorized -> Cancelled` (`ProvenNotStarted`)!
        let mut dispatched_sched_indices: Vec<(usize, usize)> =
            Vec::with_capacity(sched_to_batch_idx.len());
        for (s_idx, &b_idx) in sched_to_batch_idx.iter().enumerate() {
            let slot = slots.get_mut(b_idx).ok_or_else(missing_batch_slot)?;
            let lcid = slot.spec.logical_call_id;
            let tool_name = slot.spec.tool_name.clone();
            if cancel.is_cancelled() {
                batch.cancel_before_commit_call(b_idx)?;
                slot.final_outcome = Some(ToolOutcome::Cancelled {
                    reason: "turn cancelled before dispatch commit".to_owned(),
                    non_execution_proven: true,
                });
                scheduler.start_op(s_idx)?;
                scheduler.complete_op(s_idx)?;
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Cancelled);
                continue;
            }

            batch.commit_dispatch_call(b_idx)?;
            let eid = slot.effect_id;

            let dispatch_entry = self.make_journal_entry(
                turn_id,
                Some(eid),
                Some(lcid),
                EffectLifecycleState::DispatchCommitted,
                json!({
                    "kind": "tool_call",
                    "batch_id": batch_id.as_u64(),
                    "tool_name": tool_name,
                    "provider_call_id": slot.spec.provider_call_id.as_ref().map(oms_contracts::ProviderCallId::as_str),
                    "arguments_json": self.redact_json_value(slot.spec.arguments_json.clone()),
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, dispatch_entry)
                .await?;
            self.observed_rev = new_rev;
            slot.needs_terminal_journal = true;
            dispatched_sched_indices.push((s_idx, b_idx));

            self.emit_tool_status(
                turn_id,
                lcid,
                &tool_name,
                EffectLifecycleState::DispatchCommitted,
            );

            // Optional crash-fault injection right after `MayHaveDispatched` commit (Scenario 4)!
            if self.crash_hook == Some(CrashFaultPoint::AfterDispatchCommitBeforeIo) {
                return Err(RuntimeError::CrashInjected(
                    CrashFaultPoint::AfterDispatchCommitBeforeIo,
                ));
            }
        }
        let _ = dispatched_sched_indices;

        // 4. Concurrent Tool Execution Governed by REAL `oms_kernel::FrontierScheduler`.
        let mut join_set: JoinSet<(usize, usize, Result<ToolOutput, SdkError>)> = JoinSet::new();

        // Flush any calls already terminal before dispatch (e.g. prefix denials/failures/pre-commit cancels).
        // Note (`C1`): Public `EngineEvent::ToolCallFinished` completion events are emitted ONLY AFTER
        // the atomic `commit_grouped_exchange_atomic` transaction succeeds!
        let _ = batch.flush_canonical_publications();

        while scheduler.classify_progress() != ProgressClassification::AllDone {
            // Launch ALL currently eligible operations concurrently!
            for (s_idx, &b_idx) in sched_to_batch_idx.iter().enumerate() {
                if !scheduler.is_eligible(s_idx) {
                    continue;
                }
                let slot = slots.get_mut(b_idx).ok_or_else(missing_batch_slot)?;
                scheduler.start_op(s_idx)?;

                let lcid = slot.spec.logical_call_id;
                let eid = slot.effect_id;
                let tool_name = slot.spec.tool_name.clone();

                // Cooperative cancel check BEFORE external tool dispatch (`DispatchCommitted -> Cancelled`
                // with `NonExecutionProof::ProvenNotStarted`!).
                if cancel.is_cancelled() {
                    let reason = "turn cancelled before external tool dispatch".to_owned();
                    let _ = batch.resolve_cancel_ack_call(
                        b_idx,
                        NonExecutionProof::ProvenNotStarted,
                        non_empty_error_payload(499, "cancelled_before_io", &reason),
                    )?;
                    slot.final_outcome = Some(ToolOutcome::Cancelled {
                        reason,
                        non_execution_proven: true,
                    });
                    scheduler.complete_op(s_idx)?;
                    self.emit_tool_status(
                        turn_id,
                        lcid,
                        &tool_name,
                        EffectLifecycleState::Cancelled,
                    );
                    continue;
                }

                // Optional deterministic test hook right before broker pre-I/O revalidation!
                if let Some(ref hook) = self.pre_tool_io_hook {
                    hook(lcid);
                }

                // Broker Pre-I/O Revalidation (`B3`, `R13`, Scenario 10):
                // Revalidate live `(lease_epoch, policy_epoch, capability_epoch)` AND
                // `oms_kernel::ApprovalBinding::revalidate` BEFORE any external I/O!
                let live = self.epochs.current();
                let contract_binding = slot
                    .contract_binding
                    .clone()
                    .ok_or_else(|| RuntimeError::Internal("missing AuthorizationBinding".into()))?;
                let approval_binding = slot
                    .approval_binding
                    .ok_or_else(|| RuntimeError::Internal("missing ApprovalBinding".into()))?;

                let live_binding_snapshot = AuthorizationBinding {
                    finalized_op_digest: canonical_op_content_digest(
                        &tool_name,
                        &slot.spec.arguments_json,
                    ),
                    lease_epoch: live.lease_epoch,
                    policy_epoch: live.policy_epoch,
                    capability_epoch: live.capability_epoch,
                    ..contract_binding.clone()
                };
                let live_ctx = approval_context_from_binding(
                    &live_binding_snapshot,
                    slot.resolved_path.as_deref(),
                );

                let epoch_check = self.epochs.validate(
                    self.writer_lease_epoch,
                    contract_binding.policy_epoch,
                    contract_binding.capability_epoch,
                );
                let binding_check = approval_binding.revalidate(&live_ctx);

                let rejection = match (&epoch_check, &binding_check) {
                    (Err(error), _) => {
                        Some(format!("broker pre-I/O rejected stale epoch: {error}"))
                    }
                    (Ok(()), Err(error)) => Some(format!(
                        "broker pre-I/O approval revalidation failed: {error:?}"
                    )),
                    (Ok(()), Ok(())) => None,
                };

                if let Some(reason) = rejection {
                    // Authoritative pre-I/O rejection: `DispatchCommitted -> Denied` (`ProvenNotStarted`)!
                    if epoch_check.is_err() {
                        broker_stale_epoch_rejections += 1;
                    }
                    if binding_check.is_err() {
                        approval_invalidations += 1;
                    }
                    batch.reject_post_commit_call(
                        b_idx,
                        NonExecutionProof::ProvenNotStarted,
                        non_empty_error_payload(409, "broker_pre_io_rejected", &reason),
                    )?;
                    slot.final_outcome = Some(ToolOutcome::Denied {
                        reason,
                        hard_denial: false,
                    });
                    scheduler.complete_op(s_idx)?;
                    self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                    continue;
                }

                // Transition `DispatchCommitted -> Dispatched` and record in SQLite BEFORE spawning I/O.
                batch.begin_dispatch_call(b_idx)?;
                let dispatched_entry = self.make_journal_entry(
                    turn_id,
                    Some(eid),
                    Some(lcid),
                    EffectLifecycleState::Dispatched,
                    json!({
                        "kind": "tool_dispatched",
                        "batch_id": batch_id.as_u64(),
                        "tool_name": tool_name,
                    }),
                )?;
                let fence = self.storage_fence();
                let new_rev = self
                    .store
                    .append_journal_entry(&fence, dispatched_entry)
                    .await?;
                self.observed_rev = new_rev;
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Dispatched);

                if self.crash_hook == Some(CrashFaultPoint::AfterToolDispatchedBeforeOutcome) {
                    return Err(RuntimeError::CrashInjected(
                        CrashFaultPoint::AfterToolDispatchedBeforeOutcome,
                    ));
                }

                // Spawn external tool execution outside the serialized reducer!
                let registered = slot
                    .registered
                    .clone()
                    .ok_or_else(|| RuntimeError::Internal("missing RegisteredTool".into()))?;
                let invocation = ToolInvocation {
                    logical_call_id: lcid,
                    tool_id: tool_name,
                    arguments_json: slot.spec.arguments_json.clone(),
                    session_id: self.session_id,
                    branch_id: self.branch_id,
                    turn_id,
                    binding: Some(contract_binding),
                    granted_capabilities: slot.granted_capabilities.clone(),
                };
                let host_caps = Arc::clone(&self.host_caps);
                let event_tx = self.event_tx.clone();
                let progress_redactor = self.redactor.clone();
                let tool_cancel = cancel.clone();

                join_set.spawn(async move {
                    let result = match registered.backend {
                        ToolBackend::TrustedStatic(tool) => {
                            let sink = Arc::new(BroadcastProgressSink {
                                event_tx,
                                redactor: progress_redactor,
                            });
                            let ctx = ToolExecutionContext {
                                host_caps,
                                progress: ProgressReporter::new(lcid, sink),
                                cancel: tool_cancel,
                            };
                            tool.execute(invocation, ctx).await
                        }
                        ToolBackend::ConfinedRpc(handle) => {
                            handle
                                .invoke_tool_with_events_redacted_cancellable(
                                    invocation,
                                    Some(&event_tx),
                                    progress_redactor.as_ref(),
                                    tool_cancel,
                                )
                                .await
                        }
                        ToolBackend::ConfinedWasm(wasm_tool) => {
                            let sink = Arc::new(BroadcastProgressSink {
                                event_tx,
                                redactor: progress_redactor,
                            });
                            let ctx = ToolExecutionContext {
                                host_caps,
                                progress: ProgressReporter::new(lcid, sink),
                                cancel: tool_cancel,
                            };
                            wasm_tool.execute(invocation, ctx).await
                        }
                    };
                    (s_idx, b_idx, result)
                });
            }

            // Flush any newly-ready pre-I/O rejections inside verified kernel.
            let _ = batch.flush_canonical_publications();

            // Wait for the next concurrently running task (completions may arrive in ANY order!).
            if let Some(joined) = join_set.join_next().await {
                let (s_idx, b_idx, exec_res) = match joined {
                    Ok(tuple) => tuple,
                    Err(join_err) => {
                        return Err(RuntimeError::Internal(format!(
                            "tool worker task panicked or aborted: {join_err}"
                        )));
                    }
                };

                scheduler.complete_op(s_idx)?;
                let slot = slots.get_mut(b_idx).ok_or_else(missing_batch_slot)?;
                let lcid = slot.spec.logical_call_id;
                let tool_name = slot.spec.tool_name.clone();

                match exec_res {
                    Ok(mut output) => {
                        output.content_blocks = self.redact_content_blocks(output.content_blocks);
                        output.details_json = self.redact_json_value(output.details_json);
                        let out_digest = content_digest_from_json(&json!({
                            "content_blocks": output.content_blocks,
                            "details_json": output.details_json,
                            "is_error": output.is_error,
                        }));
                        batch.complete_call(b_idx, digest256_from_content_digest(&out_digest))?;
                        slot.final_outcome = Some(ToolOutcome::Completed { output });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Completed,
                        );
                    }
                    Err(SdkError::TimedOut(msg)) => {
                        // `M19`: Execution timeout after `Dispatched` -> conservatively `OutcomeUnknown`!
                        let msg = self.redact_str(&msg);
                        batch.recover_uncertain_call(
                            b_idx,
                            non_empty_error_payload(504, "tool_execution_timed_out", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::OutcomeUnknown {
                            reason: msg,
                            last_observed_state: EffectLifecycleState::Dispatched,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::OutcomeUnknown,
                        );
                    }
                    Err(SdkError::Wire(
                        err @ (WireError::ConnectionClosed(_)
                        | WireError::UnexpectedEof
                        | WireError::Io(_)
                        | WireError::WriteDeadlineExceeded
                        | WireError::InvocationDeadlineExceeded { .. }
                        | WireError::CallbackDeadlineExceeded { .. }
                        | WireError::CancelDeadlineExceeded { .. }
                        | WireError::ControlQueueBackpressure
                        | WireError::Overload(_)
                        | WireError::FlowControlViolation { .. }),
                    )) => {
                        // Mid-flight crash/disconnect/deadline/forced-teardown -> conservatively `OutcomeUnknown` (Scenario 3/8)!
                        let msg = self.redact_str(&err.to_string());
                        batch.recover_uncertain_call(
                            b_idx,
                            non_empty_error_payload(503, "plugin_outcome_unknown", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::OutcomeUnknown {
                            reason: msg,
                            last_observed_state: EffectLifecycleState::Dispatched,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::OutcomeUnknown,
                        );
                    }
                    Err(SdkError::Cancelled(msg)) => {
                        // `M20`: Without verifiable non-execution proof after `Dispatched` ->
                        // verified `resolve_cancel_ack_call(NoNonExecutionProof)` -> `OutcomeUnknown` (`B1` rule 4)!
                        let msg = self.redact_str(&msg);
                        let _ = batch.resolve_cancel_ack_call(
                            b_idx,
                            NonExecutionProof::NoNonExecutionProof,
                            non_empty_error_payload(499, "cancelled_outcome_unknown", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::OutcomeUnknown {
                            reason: msg,
                            last_observed_state: EffectLifecycleState::Dispatched,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::OutcomeUnknown,
                        );
                    }
                    Err(SdkError::CapabilityDenied(msg)) => {
                        let msg = self.redact_str(&msg);
                        batch.fail_dispatched_call(
                            b_idx,
                            non_empty_error_payload(403, "capability_denied", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Failed {
                            error_code: "capability_denied".to_owned(),
                            message: msg,
                            retryable: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Failed,
                        );
                    }
                    Err(SdkError::StaleEpoch(msg)) => {
                        broker_stale_epoch_rejections += 1;
                        let msg = self.redact_str(&msg);
                        batch.fail_dispatched_call(
                            b_idx,
                            non_empty_error_payload(409, "stale_epoch", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Failed {
                            error_code: "stale_epoch".to_owned(),
                            message: msg,
                            retryable: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Failed,
                        );
                    }
                    Err(other) => {
                        let msg = self.redact_str(&other.to_string());
                        batch.fail_dispatched_call(
                            b_idx,
                            non_empty_error_payload(500, "tool_execution_failed", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Failed {
                            error_code: "tool_execution_failed".to_owned(),
                            message: msg,
                            retryable: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Failed,
                        );
                    }
                }

                // Flush canonical publications strictly in call order `0..n` (Scenario 1)!
                let _ = batch.flush_canonical_publications();
            }
        }

        // Final flush ensures all remaining calls (including all-denied batches) are Recorded!
        let _ = batch.flush_canonical_publications();
        debug_assert!(
            batch.is_batch_complete(),
            "all host-owned calls must reach Recorded before canonical commit"
        );

        // Verify at-most-once late-evidence disposition on every recorded call (`B1` rule 5).
        for call in batch.calls() {
            if call.requires_host_response() {
                let disp = call.observe_late_evidence(oms_kernel::Digest256::zero())?;
                debug_assert_eq!(disp, LateEvidenceDisposition::JournalOnlyIgnored);
            }
        }

        // 5. Build ALL terminal tool journal entries (each carrying full reconstructible
        //    redacted `ToolOutcome` JSON!) + Assistant tool-call `CanonicalMessage` + ordered
        //    Tool-result `CanonicalMessage` + ONLY exact `adopted_injection_ids` + BOTH messages'
        //    `RetentionRecord`s + updated `id_counters` and commit in ONE SINGLE atomic
        //    `commit_grouped_exchange_atomic(...)` transaction (`C1`, `H12`, `H13`)!
        let mut terminal_journal_entries: Vec<JournalEntry> = Vec::with_capacity(slots.len() + 2);
        for (slot, call) in slots.iter().zip(batch.calls()) {
            if slot.needs_terminal_journal {
                let redacted_outcome =
                    self.redact_tool_outcome(slot.final_outcome.clone().unwrap_or_else(|| {
                        ToolOutcome::OutcomeUnknown {
                            reason: "missing runtime outcome for recorded kernel effect".to_owned(),
                            last_observed_state: EffectLifecycleState::Recorded,
                        }
                    }));
                let terminal_state = match &redacted_outcome {
                    ToolOutcome::Completed { .. } => EffectLifecycleState::Completed,
                    ToolOutcome::Failed { .. } => EffectLifecycleState::Failed,
                    ToolOutcome::Denied { .. } => EffectLifecycleState::Denied,
                    ToolOutcome::Cancelled { .. } => EffectLifecycleState::Cancelled,
                    ToolOutcome::OutcomeUnknown { .. } => EffectLifecycleState::OutcomeUnknown,
                };
                let term_entry = self.make_journal_entry(
                    turn_id,
                    Some(slot.effect_id),
                    Some(slot.spec.logical_call_id),
                    terminal_state,
                    json!({
                        "kind": "tool_terminal",
                        "batch_id": batch_id.as_u64(),
                        "tool_name": slot.spec.tool_name,
                        "state": terminal_state,
                        "kernel_state": from_kernel_effect_state(call.state),
                        "outcome": &redacted_outcome,
                    }),
                )?;
                terminal_journal_entries.push(term_entry);
            }
        }

        // Build ordered Assistant `CanonicalMessage` (with kernel-assigned `LogicalCallId`s).
        let mut assistant_blocks = Vec::new();
        let mut tool_call_cursor = 0usize;
        let mut saw_tool_call_blocks = false;
        for block in &turn_result.assistant_content {
            match block {
                ContentBlock::ToolCall(_) => {
                    saw_tool_call_blocks = true;
                    if let Some(slot) = slots.get(tool_call_cursor) {
                        assistant_blocks.push(ContentBlock::ToolCall(slot.spec.clone()));
                        tool_call_cursor += 1;
                    }
                }
                other => {
                    assistant_blocks.push(other.clone());
                }
            }
        }
        if !saw_tool_call_blocks {
            for slot in &slots {
                assistant_blocks.push(ContentBlock::ToolCall(slot.spec.clone()));
            }
        }
        let assistant_blocks = self.redact_content_blocks(assistant_blocks);

        // Adopt ONLY this turn's exact acknowledged contributions in kernel records (`H12`).
        let mut adopted_receipts_for_msg: Vec<InjectionReceipt> =
            Vec::with_capacity(active_frozen_contributions.len());
        let mut adopted_injection_ids: Vec<String> =
            Vec::with_capacity(active_frozen_contributions.len());
        for (receipt, k_rec) in active_frozen_contributions.iter_mut() {
            k_rec.adopt_canonically()?;
            let mut adopted = receipt.clone();
            adopted.delivery_state = DeliveryState::CanonicallyAdopted;
            adopted_injection_ids.push(adopted.injection_id.clone());
            adopted_receipts_for_msg.push(adopted);
        }

        let assistant_entry_id = self.allocate_entry_id()?;
        let assistant_msg = CanonicalMessage {
            entry_id: assistant_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id,
            role: MessageRole::Assistant,
            content: assistant_blocks,
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: adopted_receipts_for_msg.clone(),
        };
        let assistant_retention =
            self.build_retention_records(assistant_entry_id, &assistant_msg)?;
        let assistant_journal = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "assistant_tool_call_turn_recorded",
                "provider_effect_id": provider_effect_id.as_u64(),
                "run_id": run_id.as_u64(),
                "entry_id": assistant_entry_id,
                "batch_id": batch_id.as_u64(),
                "middleware_injection_ids": current_turn_middleware_ids,
            }),
        )?;

        // Build ToolResultBlocks strictly in `batch.published_outcomes()` canonical order!
        let mut ordered_results: Vec<ToolResultBlock> =
            Vec::with_capacity(batch.published_outcomes().len());
        let mut tool_content_blocks: Vec<ContentBlock> =
            Vec::with_capacity(batch.published_outcomes().len());

        for published in batch.published_outcomes() {
            let slot = slots
                .get(published.canonical_index)
                .ok_or_else(missing_batch_slot)?;
            let outcome =
                self.redact_tool_outcome(slot.final_outcome.clone().unwrap_or_else(|| {
                    ToolOutcome::OutcomeUnknown {
                        reason: "missing runtime outcome for recorded kernel effect".to_owned(),
                        last_observed_state: EffectLifecycleState::Recorded,
                    }
                }));
            let block = ToolResultBlock {
                logical_call_id: from_kernel_logical_call_id(published.logical_call_id),
                provider_call_id: slot.spec.provider_call_id.clone(),
                provider_item_id: slot.spec.provider_item_id.clone(),
                tool_name: slot.spec.tool_name.clone(),
                outcome,
            };
            tool_content_blocks.push(ContentBlock::ToolResult(block.clone()));
            ordered_results.push(block);
        }

        let tool_entry_id = self.allocate_entry_id()?;
        let tool_msg = CanonicalMessage {
            entry_id: tool_entry_id,
            parent_entry_id: Some(assistant_entry_id),
            turn_id,
            role: MessageRole::Tool,
            content: tool_content_blocks,
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let tool_retention = self.build_retention_records(tool_entry_id, &tool_msg)?;
        let batch_journal = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "tool_batch_recorded",
                "provider_effect_id": provider_effect_id.as_u64(),
                "run_id": run_id.as_u64(),
                "batch_id": batch_id.as_u64(),
                "entry_id": tool_entry_id,
                "published_count": ordered_results.len(),
            }),
        )?;

        terminal_journal_entries.push(assistant_journal);
        terminal_journal_entries.push(batch_journal);

        let mut combined_retention = assistant_retention;
        combined_retention.extend(tool_retention);

        let grouped_commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries,
            canonical_messages: vec![assistant_msg.clone(), tool_msg.clone()],
            adopted_injection_ids,
            retention_records: combined_retention,
            continuation_update: Some(turn_result.continuation.clone()),
            id_counters: Some(self.current_id_counters()),
        };

        // ONE SINGLE atomic SQLite transaction committing terminal tool journals, both canonical
        // messages + their scoped blobs, exact adopted receipts, retention outbox, continuation,
        // and monotonic ID counters (`C1`, `H9`, `H12`, `H13`)!
        let new_rev = self
            .commit_grouped_exchange_atomic_async(grouped_commit)
            .await?;

        self.observed_rev = new_rev;
        self.last_entry_id = Some(tool_entry_id);
        self.continuation.clone_from(&turn_result.continuation);
        all_frozen_receipts.extend(adopted_receipts_for_msg);
        active_frozen_contributions.clear();
        self.push_transcript_message(assistant_msg.clone());
        self.push_transcript_message(tool_msg);

        // Emit final public `EngineEvent::ToolCallFinished` completion events ONLY AFTER
        // storage accepts the atomic grouped transaction (`C1`, `M22`)!
        let mut published_emitted_count: usize = 0;
        self.emit_newly_published_events(turn_id, &batch, &slots, &mut published_emitted_count);

        for block in &assistant_msg.content {
            match block {
                ContentBlock::Reasoning { text, .. } if !text.is_empty() => {
                    self.emit_trajectory_event(
                        Some(turn_id),
                        "reasoning",
                        json!({
                            "role": "assistant",
                            "thinking": text,
                            "entry_id": assistant_entry_id,
                        }),
                    )
                    .await;
                }
                ContentBlock::ToolCall(spec) => {
                    self.emit_trajectory_event(
                        Some(turn_id),
                        "tool_call",
                        json!({
                            "role": "assistant",
                            "entry_id": assistant_entry_id,
                            "logical_call_id": spec.logical_call_id.as_u64(),
                            "tool_name": spec.tool_name,
                            "arguments": spec.arguments_json,
                            "providerItemId": spec.provider_item_id.as_ref().map(oms_contracts::ProviderItemId::as_str),
                        }),
                    )
                    .await;
                }
                _ => {}
            }
        }
        for block in &ordered_results {
            let summary_text = match &block.outcome {
                ToolOutcome::Completed { output } => {
                    extract_text_from_blocks(&output.content_blocks)
                }
                ToolOutcome::Failed { message, .. } => message.clone(),
                ToolOutcome::Denied { reason, .. }
                | ToolOutcome::Cancelled { reason, .. }
                | ToolOutcome::OutcomeUnknown { reason, .. } => reason.clone(),
            };
            self.emit_trajectory_event(
                Some(turn_id),
                "tool_result",
                json!({
                    "role": "tool",
                    "entry_id": tool_entry_id,
                    "logical_call_id": block.logical_call_id.as_u64(),
                    "tool_name": block.tool_name,
                    "text": summary_text,
                    "outcome": block.outcome,
                    "providerItemId": block.provider_item_id.as_ref().map(oms_contracts::ProviderItemId::as_str),
                }),
            )
            .await;
        }

        // Best-effort destination-routed delivery of enqueued retention records.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the batch is already committed, and undelivered records stay pending in the outbox"
        )]
        let _ = self.drain_pending_retention().await;

        Ok(BatchExecutionOutcome {
            ordered_results,
            approval_invalidations,
            broker_stale_epoch_rejections,
        })
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    fn evaluate_kernel_policy_and_caps(
        &self,
        tool_name: &str,
        severity: ApprovalSeverity,
        effective_caps: &[CapabilitySpec],
        resolved_handles: &[ResourceHandleId],
        resolved_path: Option<&str>,
    ) -> PolicyDecision {
        let tool_deny = self.approval_policy.denied_tools.contains(tool_name);
        let user_deny = self.approval_policy.user_denied_tools.contains(tool_name);
        let restricted_folder = is_restricted_target(
            &self.approval_policy.restricted_paths,
            resolved_handles,
            resolved_path,
        );
        let requires_prompt = severity >= self.approval_policy.prompt_severity_threshold;

        let cap_sets = capability_sets_from_specs(effective_caps);
        let mut combined = PolicyDecision::Allow;

        for requested in cap_sets {
            let decision = evaluate_policy(&PolicyEvalInput {
                layers: self.authority_layers,
                requested,
                tool_deny,
                user_deny,
                restricted_folder,
                requires_prompt,
                approval_mode: self.approval_policy.mode,
            });
            match decision {
                PolicyDecision::Deny { reason } => return PolicyDecision::Deny { reason },
                PolicyDecision::Prompt {
                    cacheable,
                    extension_answerable,
                } => {
                    // Explicit defense-in-depth verification via `admit_capability`.
                    if admit_capability(&self.authority_layers, &requested).is_err() {
                        return PolicyDecision::Deny {
                            reason: DenyReason::CapabilityDenied,
                        };
                    }
                    combined = match combined {
                        PolicyDecision::Prompt {
                            cacheable: prev_cacheable,
                            ..
                        } => PolicyDecision::Prompt {
                            cacheable: prev_cacheable && cacheable,
                            extension_answerable: false,
                        },
                        _ => PolicyDecision::Prompt {
                            cacheable,
                            extension_answerable,
                        },
                    };
                }
                PolicyDecision::Allow => {
                    if admit_capability(&self.authority_layers, &requested).is_err() {
                        return PolicyDecision::Deny {
                            reason: DenyReason::CapabilityDenied,
                        };
                    }
                }
            }
        }

        combined
    }

    fn emit_tool_status(
        &self,
        turn_id: TurnId,
        logical_call_id: LogicalCallId,
        tool_name: &str,
        state: EffectLifecycleState,
    ) {
        publish_event(
            &self.event_tx,
            EngineEvent::ToolCallStatus {
                session_id: self.session_id,
                turn_id,
                logical_call_id,
                tool_name: tool_name.to_owned(),
                state,
            },
        );
    }

    /// Emit `EngineEvent::ToolCallFinished` strictly for newly published canonical outcomes
    /// by indexing `&[BatchCallSlot]` directly with zero quadratic cloning (`M22`).
    fn emit_newly_published_events(
        &self,
        turn_id: TurnId,
        batch: &TurnBatch,
        slots: &[BatchCallSlot],
        emitted_count: &mut usize,
    ) {
        for item in batch.published_outcomes().iter().skip(*emitted_count) {
            #[expect(
                clippy::indexing_slicing,
                reason = "canonical_index is an index into the kernel batch, which has one call per slot"
            )]
            let slot = &slots[item.canonical_index];
            let outcome =
                self.redact_tool_outcome(slot.final_outcome.clone().unwrap_or_else(|| {
                    ToolOutcome::OutcomeUnknown {
                        reason: "outcome unavailable at publication".to_owned(),
                        last_observed_state: EffectLifecycleState::Recorded,
                    }
                }));
            let result = ToolResultBlock {
                logical_call_id: from_kernel_logical_call_id(item.logical_call_id),
                provider_call_id: slot.spec.provider_call_id.clone(),
                provider_item_id: slot.spec.provider_item_id.clone(),
                tool_name: slot.spec.tool_name.clone(),
                outcome,
            };
            publish_event(
                &self.event_tx,
                EngineEvent::ToolCallFinished {
                    session_id: self.session_id,
                    turn_id,
                    result,
                },
            );
            *emitted_count += 1;
        }
    }

    fn set_active_run(&self, handle: Option<ActiveRunHandle>) {
        *self
            .active_run
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = handle;
    }

    fn current_id_counters(&self) -> SessionIdCounters {
        SessionIdCounters {
            next_run_id: self.next_run_id.as_u64(),
            next_attempt_id: self.next_attempt_id.as_u64(),
            next_batch_id: self.next_batch_id.as_u64(),
            next_trajectory_seq: self.next_trajectory_event_id.load(Ordering::Acquire).max(1),
        }
    }

    async fn commit_grouped_exchange_atomic_async(
        &self,
        commit: GroupedExchangeCommit,
    ) -> Result<u64, RuntimeError> {
        let store = self.store.clone();
        let res = tokio::task::spawn_blocking(move || store.commit_grouped_exchange_atomic(commit))
            .await
            .map_err(|error| {
                RuntimeError::Internal(format!("storage grouped commit task failed: {error}"))
            })?;
        res.map_err(RuntimeError::from)
    }

    async fn persist_id_counters_best_effort(&self) {
        let store = self.store.clone();
        let session_id = self.session_id;
        let fence = self.storage_fence();
        let counters = self.current_id_counters();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort counter update that must not replace the turn result"
        )]
        let _ = tokio::task::spawn_blocking(move || {
            store.advance_session_id_counters(session_id, &fence, counters)
        })
        .await;
    }

    fn push_transcript_message(&mut self, msg: CanonicalMessage) {
        if let Some(ref mut overlay) = self.active_compacted_transcript {
            overlay.push(msg.clone());
        }
        self.transcript.push(msg);
    }

    /// Build the read-only transcript projection sent in [`ProviderRequestPlan::messages`].
    ///
    /// Uses `active_compacted_transcript` when compaction is active (`H27`), and strips
    /// inline `injection_receipts` on projected `Assistant` copies (leaving SQLite and
    /// `self.transcript` intact!) because assistant message text does NOT embed frozen
    /// contribution bytes — providers resolve contributions authoritatively via
    /// `ProviderRequestPlan::rendered_contributions`.
    fn project_messages_for_provider(&self) -> Vec<CanonicalMessage> {
        let base = self
            .active_compacted_transcript
            .as_deref()
            .unwrap_or(&self.transcript);
        base.iter()
            .map(|msg| {
                if msg.role == MessageRole::Assistant && !msg.injection_receipts.is_empty() {
                    let mut projected = msg.clone();
                    projected.injection_receipts.clear();
                    projected
                } else {
                    msg.clone()
                }
            })
            .collect()
    }

    fn is_middleware_receipt(&self, receipt: &InjectionReceipt) -> bool {
        if self
            .historical_middleware_injection_ids
            .contains(&receipt.injection_id)
        {
            return true;
        }
        // Backwards compatibility for legacy DBs created before `middleware_injection_ids`
        // journal tracking: identify `ModeGateMiddleware` receipts by ordering key suffix.
        receipt.ordering_key.contains(":mode-gate-")
    }

    fn plan_contributions_for_session(
        &self,
        contributions: Vec<oms_contracts::PromptContribution>,
    ) -> Result<oms_memory_local::FrozenPromptPlan, RuntimeError> {
        let tool_defs = self.tools.descriptors();
        let loader = self.contribution_loader.clone();
        let store_clone = self.store.clone();
        let sid = self.session_id;
        let ctx_scope = context_blob_scope(&self.context_scope);
        let redactor = self.redactor.as_ref();
        let frozen_plan = self.planner.plan_for_session(
            self.session_id,
            self.branch_id,
            &self.system_instructions,
            &tool_defs,
            contributions,
            &self.transcript,
            self.prompt_budget_bytes,
            |blob_ref| {
                let bytes = if let Some(custom_loader) = &loader {
                    custom_loader.load_bytes(blob_ref)?
                } else {
                    store_clone
                        .load_blob_scoped(blob_ref, &session_blob_scope(sid))
                        .or_else(|_| store_clone.load_blob_scoped(blob_ref, &ctx_scope))
                        .or_else(|_| store_clone.load_blob_scoped(blob_ref, UNSCOPED_BLOB_SCOPE))?
                };
                // The planner digests, stores and sends these bytes, so redact them first.
                Ok(match redactor {
                    Some(active) => active.redact_bytes(&bytes),
                    None => bytes,
                })
            },
        )?;
        Ok(frozen_plan)
    }

    fn stage_frozen_receipt(
        &mut self,
        mut receipt: InjectionReceipt,
        rendered_bytes: &[u8],
        provider_effect_id: Option<EffectId>,
        active_frozen_contributions: &mut Vec<(InjectionReceipt, ContributionRecord)>,
        reused_receipts: &mut Vec<InjectionReceipt>,
    ) -> Result<String, RuntimeError> {
        if let Some(existing) = self.store.load_injection_receipt(&receipt.injection_id)? {
            let existing_id = existing.injection_id.clone();
            match existing.delivery_state {
                DeliveryState::CanonicallyAdopted => {
                    if !reused_receipts
                        .iter()
                        .any(|reused| reused.injection_id == existing_id)
                    {
                        reused_receipts.push(existing);
                    }
                    return Ok(existing_id);
                }
                DeliveryState::Frozen => {
                    let cid = self.contribution_id_alloc.allocate()?;
                    let k_rec = ContributionRecord::freeze(
                        cid,
                        digest256_from_content_digest(&existing.rendered_content_digest),
                    );
                    active_frozen_contributions.push((existing, k_rec));
                    return Ok(existing_id);
                }
                DeliveryState::Acknowledged => {
                    // Prior failed attempt left this exact receipt `Acknowledged` (`H11`);
                    // reuse its content cleanly in the request plan without re-inserting or
                    // mutating the prior attempt's audit record.
                    if !reused_receipts
                        .iter()
                        .any(|reused| reused.injection_id == existing_id)
                    {
                        reused_receipts.push(existing);
                    }
                    return Ok(existing_id);
                }
                DeliveryState::Submitted
                | DeliveryState::NotDelivered
                | DeliveryState::DeliveryUnknown => {
                    // Preserve the prior failed/cancelled attempt's immutable audit row and
                    // mint a distinct attempt-scoped ID for this retry!
                    let suffix = provider_effect_id.map_or(0, EffectId::as_u64);
                    receipt.injection_id = format!("{}:e{suffix}", receipt.injection_id);
                }
            }
        }

        let staged_id = receipt.injection_id.clone();
        let cid = self.contribution_id_alloc.allocate()?;
        let k_rec = ContributionRecord::freeze(
            cid,
            digest256_from_content_digest(&receipt.rendered_content_digest),
        );
        let fence = self.storage_fence();
        let new_rev = self.store.store_frozen_receipt_for_effect(
            &fence,
            &receipt,
            rendered_bytes,
            provider_effect_id,
        )?;
        self.observed_rev = new_rev;
        active_frozen_contributions.push((receipt, k_rec));
        Ok(staged_id)
    }

    fn cancel_frozen_contributions_before_dispatch(
        &mut self,
        active_frozen_contributions: &mut [(InjectionReceipt, ContributionRecord)],
        provider_effect_id: Option<EffectId>,
    ) {
        for (receipt, _k_rec) in active_frozen_contributions.iter_mut() {
            if receipt.delivery_state == DeliveryState::Frozen {
                let fence = self.storage_fence();
                if let Ok((new_rev, updated)) = self.store.transition_injection_receipt_for_effect(
                    &fence,
                    &receipt.injection_id,
                    DeliveryState::NotDelivered,
                    None,
                    provider_effect_id,
                ) {
                    self.observed_rev = new_rev;
                    *receipt = updated;
                }
            }
        }
    }

    fn redact_str(&self, text: &str) -> String {
        let Some(ref redactor) = self.redactor else {
            return text.to_owned();
        };
        let safe = redactor.redact_bytes(text.as_bytes());
        String::from_utf8_lossy(&safe).into_owned()
    }

    /// Redact a tool name written by the model. Registered names come from the host and stay as
    /// they are.
    fn redact_tool_name(&self, tool_name: String) -> String {
        if self.redactor.is_none() || self.tools.get(&tool_name).is_some() {
            return tool_name;
        }
        let redacted = self.redact_str(&tool_name);
        if redacted == tool_name {
            return tool_name;
        }
        // Providers reject a history whose tool names contain other characters.
        redacted
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
                    ch
                } else {
                    '_'
                }
            })
            .collect()
    }

    /// Redact a tool call for storage, events and the provider. The tool itself runs with the
    /// original arguments.
    fn redact_tool_call(&self, mut spec: ToolCallSpec) -> ToolCallSpec {
        spec.tool_name = self.redact_tool_name(spec.tool_name);
        spec.arguments_json = self.redact_json_value(spec.arguments_json);
        spec
    }

    fn redact_turn_result<'turn>(
        &self,
        turn_result: &'turn ProviderTurnResult,
    ) -> Cow<'turn, ProviderTurnResult> {
        if self.redactor.is_none() {
            return Cow::Borrowed(turn_result);
        }
        let mut redacted = turn_result.clone();
        redacted.assistant_content = self.redact_content_blocks(redacted.assistant_content);
        redacted.tool_calls = redacted
            .tool_calls
            .into_iter()
            .map(|spec| self.redact_tool_call(spec))
            .collect();
        Cow::Owned(redacted)
    }

    /// Build the text of an approval prompt: `title`, then the redacted tool arguments.
    ///
    /// Only an argument name starts in the first column. Further lines of a value are indented,
    /// so a value cannot pass for another argument, and each value is cut on its own, so a long
    /// one cannot push another argument out of the prompt.
    fn approval_summary(&self, title: &str, arguments: &Value) -> String {
        let (fields, hidden_fields) = match arguments {
            Value::Object(map) if !map.is_empty() => {
                let fields: Vec<(String, String)> = map
                    .iter()
                    .take(MAX_APPROVAL_FIELDS)
                    .map(|(name, value)| {
                        let text = match value {
                            Value::String(text) => self.redact_str(text),
                            other => self.redact_json_value(other.clone()).to_string(),
                        };
                        (
                            approval_field_label(&self.redact_str(name)),
                            mark_hidden_characters(&text),
                        )
                    })
                    .collect();
                (fields, map.len().saturating_sub(MAX_APPROVAL_FIELDS))
            }
            other => {
                let text = self.redact_json_value(other.clone()).to_string();
                (vec![(String::new(), mark_hidden_characters(&text))], 0)
            }
        };

        let value_limit = fair_value_limit(fields.iter().map(|(_, value)| value.len()).collect());
        let mut summary = title.to_owned();
        for (label, value) in &fields {
            let (shown, hidden_bytes) = cut_at_char_boundary(value, value_limit);
            summary.push('\n');
            summary.push_str(label);
            summary.push_str(&shown.replace('\n', "\n    "));
            if hidden_bytes > 0 {
                let note = format!("\n    [cut: {hidden_bytes} more bytes are not shown]");
                summary.push_str(&note);
            }
        }
        if hidden_fields > 0 {
            let note = format!("\n[cut: {hidden_fields} more arguments are not shown]");
            summary.push_str(&note);
        }
        summary
    }

    fn redact_tool_outcome(&self, outcome: ToolOutcome) -> ToolOutcome {
        if self.redactor.is_none() {
            return outcome;
        }
        match outcome {
            ToolOutcome::Completed { mut output } => {
                output.content_blocks = self.redact_content_blocks(output.content_blocks);
                output.details_json = self.redact_json_value(output.details_json);
                for artifact in &mut output.artifacts {
                    artifact.name = self.redact_str(&artifact.name);
                }
                ToolOutcome::Completed { output }
            }
            ToolOutcome::Failed {
                error_code,
                message,
                retryable,
            } => ToolOutcome::Failed {
                error_code,
                message: self.redact_str(&message),
                retryable,
            },
            ToolOutcome::Denied {
                reason,
                hard_denial,
            } => ToolOutcome::Denied {
                reason: self.redact_str(&reason),
                hard_denial,
            },
            ToolOutcome::OutcomeUnknown {
                reason,
                last_observed_state,
            } => ToolOutcome::OutcomeUnknown {
                reason: self.redact_str(&reason),
                last_observed_state,
            },
            ToolOutcome::Cancelled {
                reason,
                non_execution_proven,
            } => ToolOutcome::Cancelled {
                reason: self.redact_str(&reason),
                non_execution_proven,
            },
        }
    }

    fn redact_json_value(&self, value: Value) -> Value {
        let Some(ref redactor) = self.redactor else {
            return value;
        };
        redact_json_value_recursive(value, redactor)
    }

    async fn emit_trajectory_event(&self, turn_id: Option<TurnId>, category: &str, payload: Value) {
        if self.observers.is_empty() {
            return;
        }
        let event_id = self
            .next_trajectory_event_id
            .fetch_add(1, Ordering::Relaxed);
        let redacted_payload_json = self.redact_json_value(payload);
        let event = TrajectoryEvent {
            event_id,
            session_id: self.session_id,
            turn_id,
            category: category.to_owned(),
            redacted_payload_json,
            timestamp_unix_ms: now_unix_ms(),
        };
        for obs in &self.observers {
            // Bounded non-blocking delivery: observer slowness or errors never stall or fail a turn.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "observer timeouts and errors must not fail the turn"
            )]
            let _ =
                tokio::time::timeout(Duration::from_millis(25), obs.observe(event.clone())).await;
        }
    }

    fn redact_content_blocks(&self, blocks: Vec<ContentBlock>) -> Vec<ContentBlock> {
        let Some(ref redactor) = self.redactor else {
            return blocks;
        };
        blocks
            .into_iter()
            .map(|block| match block {
                ContentBlock::Text { text } => {
                    let safe = redactor.redact_bytes(text.as_bytes());
                    ContentBlock::Text {
                        text: String::from_utf8_lossy(&safe).into_owned(),
                    }
                }
                ContentBlock::Reasoning { text, signature } => {
                    let safe = redactor.redact_bytes(text.as_bytes());
                    ContentBlock::Reasoning {
                        text: String::from_utf8_lossy(&safe).into_owned(),
                        signature,
                    }
                }
                ContentBlock::ToolCall(spec) => ContentBlock::ToolCall(self.redact_tool_call(spec)),
                ContentBlock::ToolResult(mut result) => {
                    result.tool_name = self.redact_tool_name(result.tool_name);
                    result.outcome = self.redact_tool_outcome(result.outcome);
                    ContentBlock::ToolResult(result)
                }
                ContentBlock::ArtifactRef {
                    blob_ref,
                    media_type,
                    label,
                } => ContentBlock::ArtifactRef {
                    blob_ref,
                    media_type,
                    label: label.map(|text| self.redact_str(&text)),
                },
                ContentBlock::Redacted { reason, digest } => ContentBlock::Redacted {
                    reason: self.redact_str(&reason),
                    digest,
                },
                image @ ContentBlock::ImageRef { .. } => image,
            })
            .collect()
    }

    fn build_retention_records(
        &self,
        entry_id: u64,
        msg: &CanonicalMessage,
    ) -> Result<Vec<RetentionRecord>, RuntimeError> {
        let Some(ref mem) = self.memory else {
            return Ok(Vec::new());
        };
        let module_id: ModuleId = mem.module_identity().module_id.clone();
        let bytes = serde_json::to_vec(msg)?;
        let digest = ContentDigest::sha256_of(&bytes);
        let payload_ref = BlobRef::new(format!("blob:sha256:{}", digest.as_hex()))?;
        let idem_key = IdempotencyKey::new(format!(
            "ret:{}:{}:{}:{}",
            self.session_id.as_u64(),
            self.branch_id.as_u64(),
            entry_id,
            module_id.as_str()
        ))?;
        Ok(vec![RetentionRecord {
            idempotency_key: idem_key,
            exchange_entry_id: entry_id,
            module_id,
            session_id: self.session_id,
            branch_id: self.branch_id,
            status: RetentionStatus::RetentionRequested,
            payload_ref,
            created_at_unix_ms: now_unix_ms(),
            acknowledged_at_unix_ms: None,
        }])
    }

    fn storage_fence(&self) -> StorageFence {
        StorageFence {
            session_id: self.session_id,
            branch_id: self.branch_id,
            writer_id: self.engine_id,
            expected_rev: self.observed_rev,
            expected_lease_epoch: self.writer_lease_epoch,
        }
    }

    fn make_journal_entry(
        &mut self,
        turn_id: TurnId,
        effect_id: Option<EffectId>,
        logical_call_id: Option<LogicalCallId>,
        state: EffectLifecycleState,
        payload_json: Value,
    ) -> Result<JournalEntry, RuntimeError> {
        let seq = self.next_journal_seq;
        self.next_journal_seq = seq
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        let payload_digest = content_digest_from_json(&payload_json);
        Ok(JournalEntry {
            journal_seq: seq,
            session_id: self.session_id,
            branch_id: self.branch_id,
            turn_id,
            effect_id,
            logical_call_id,
            state,
            payload_digest,
            payload_json,
            recorded_at_unix_ms: now_unix_ms(),
        })
    }

    fn allocate_run_id(&mut self) -> Result<RunId, RuntimeError> {
        let id = self.next_run_id;
        self.next_run_id = id.checked_next()?;
        Ok(id)
    }

    fn allocate_turn_id(&mut self) -> Result<TurnId, RuntimeError> {
        let id = self.next_turn_id;
        self.next_turn_id = id.checked_next()?;
        Ok(id)
    }

    fn allocate_attempt_id(&mut self) -> Result<oms_contracts::AttemptId, RuntimeError> {
        let id = self.next_attempt_id;
        self.next_attempt_id = id.checked_next()?;
        Ok(id)
    }

    fn allocate_batch_id(&mut self) -> Result<BatchId, RuntimeError> {
        let id = self.next_batch_id;
        self.next_batch_id = id.checked_next()?;
        Ok(id)
    }

    fn allocate_effect_id(&mut self) -> Result<EffectId, RuntimeError> {
        let id = self.next_effect_id;
        self.next_effect_id = id.checked_next()?;
        Ok(id)
    }

    fn allocate_entry_id(&mut self) -> Result<u64, RuntimeError> {
        let id = self.next_entry_id;
        self.next_entry_id = id
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        Ok(id)
    }
}

struct BatchExecutionOutcome {
    ordered_results: Vec<ToolResultBlock>,
    approval_invalidations: usize,
    broker_stale_epoch_rejections: usize,
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "send fails only when no event subscriber is attached"
)]
fn publish_event(event_tx: &broadcast::Sender<EngineEvent>, event: EngineEvent) {
    let _ = event_tx.send(event);
}

/// Whether `ch` could hide or reorder text in an approval prompt: control characters other than
/// newline and tab, Unicode line separators, bidirectional controls and invisible characters.
fn is_hidden_in_approval(ch: char) -> bool {
    (ch.is_control() && !matches!(ch, '\n' | '\t'))
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'
                | '\u{200C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Replace every character of `text` that a prompt would not show with U+FFFD.
fn mark_hidden_characters(text: &str) -> String {
    let mut marked = String::with_capacity(text.len());
    let mut previous: Option<char> = None;
    let mut rest = text.chars().peekable();
    while let Some(ch) = rest.next() {
        let hidden = if ch == '\u{200D}' {
            // Joined emoji need the zero-width joiner. Next to ASCII it only hides.
            previous.is_none_or(|near| near.is_ascii()) || rest.peek().is_none_or(char::is_ascii)
        } else {
            is_hidden_in_approval(ch)
        };
        marked.push(if hidden { '\u{FFFD}' } else { ch });
        previous = Some(ch);
    }
    marked
}

/// Split `text` at `limit` bytes or just before, and count the bytes left out.
fn cut_at_char_boundary(text: &str, limit: usize) -> (&str, usize) {
    text.split_at_checked(text.floor_char_boundary(limit))
        .map_or((text, 0), |(shown, hidden)| (shown, hidden.len()))
}

/// Format an argument name as the start of its line. A line break in it could pass for another
/// argument, so it is replaced.
fn approval_field_label(name: &str) -> String {
    let marked = mark_hidden_characters(name).replace('\n', "\u{FFFD}");
    let (shown, hidden_bytes) = cut_at_char_boundary(&marked, MAX_APPROVAL_NAME_BYTES);
    if hidden_bytes == 0 {
        format!("{shown}: ")
    } else {
        format!("{shown} [cut: {hidden_bytes} more bytes of this name are not shown]: ")
    }
}

/// Longest value that may be shown so that all values fit in [`MAX_APPROVAL_ARGUMENT_BYTES`].
/// Space that short values do not use goes to the longer ones.
fn fair_value_limit(mut lengths: Vec<usize>) -> usize {
    lengths.sort_unstable();
    let mut unused_bytes = MAX_APPROVAL_ARGUMENT_BYTES;
    let mut values_left = lengths.len();
    for length in lengths {
        let share = unused_bytes / values_left;
        if length > share {
            return share;
        }
        unused_bytes -= length;
        values_left -= 1;
    }
    MAX_APPROVAL_ARGUMENT_BYTES
}

fn missing_batch_slot() -> RuntimeError {
    RuntimeError::Internal("missing batch slot for kernel call".to_owned())
}

fn runtime_error_code(err: &RuntimeError) -> &'static str {
    match err {
        RuntimeError::Cancelled | RuntimeError::Sdk(SdkError::Cancelled(_)) => "CANCELLED",
        RuntimeError::StaleEpoch(_) => "STALE_EPOCH",
        RuntimeError::FenceConflict(_) => "FENCE_CONFLICT",
        RuntimeError::MalformedNativeCorrelation(_) => "MALFORMED_NATIVE_CORRELATION",
        RuntimeError::ApprovalInvalidated(_) => "APPROVAL_INVALIDATED",
        RuntimeError::UntrustedApprovalChannel(_) => "UNTRUSTED_APPROVAL_CHANNEL",
        RuntimeError::CapabilityDenied(_) => "CAPABILITY_DENIED",
        RuntimeError::DelegationDenied => "DELEGATION_DENIED",
        RuntimeError::AuthorityAmplification => "AUTHORITY_AMPLIFICATION",
        RuntimeError::SessionNotFound(_) => "SESSION_NOT_FOUND",
        RuntimeError::ToolNotFound(_) => "TOOL_NOT_FOUND",
        RuntimeError::SchemaValidation { .. } => "SCHEMA_VALIDATION",
        RuntimeError::MaxTurnsExceeded { .. } => "MAX_TURNS_EXCEEDED",
        RuntimeError::CrashInjected(_) => "CRASH_INJECTED",
        RuntimeError::Sdk(SdkError::TimedOut(_)) => "TIMED_OUT",
        _ => "TURN_FAILED",
    }
}

// ============================================================================
// Coordinator-Owned Verified Compaction Helpers (`H27`)
// ============================================================================

fn estimate_message_tokens(msg: &CanonicalMessage) -> u64 {
    let bytes = serde_json::to_vec(msg).map_or(0, |encoded| encoded.len() as u64);
    bytes.div_ceil(4).saturating_add(4)
}

fn assign_atomic_exchange_groups(messages: &[CanonicalMessage]) -> Vec<u64> {
    let mut groups = vec![0u64; messages.len()];
    let mut next_group_id = 1u64;
    let mut open_tool_group: Option<u64> = None;

    for (msg, group) in messages.iter().zip(&mut groups) {
        let has_tool_call = msg.role == MessageRole::Assistant
            && msg
                .content
                .iter()
                .any(|block| matches!(block, ContentBlock::ToolCall(_)));
        if has_tool_call {
            let gid = next_group_id;
            next_group_id = next_group_id.saturating_add(1);
            *group = gid;
            open_tool_group = Some(gid);
        } else if msg.role == MessageRole::Tool {
            if let Some(gid) = open_tool_group.take() {
                *group = gid;
            }
        } else {
            open_tool_group = None;
        }
    }

    groups
}

fn compute_protected_flags(
    messages: &[CanonicalMessage],
    group_ids: &[u64],
    context_limit_tokens: u64,
) -> Vec<bool> {
    let mut protected = vec![false; messages.len()];
    let Some(&tail_gid) = group_ids.last() else {
        return protected;
    };

    // Protect the most recent complete atomic exchange at the tail!
    if tail_gid != 0 {
        for (flag, &gid) in protected.iter_mut().zip(group_ids) {
            if gid == tail_gid {
                *flag = true;
            }
        }
    } else if let Some(last_flag) = protected.last_mut() {
        *last_flag = true;
    }

    // Also protect System instructions when adding them keeps protected tokens within 80% ceiling.
    let mut protected_tokens: u64 = messages
        .iter()
        .zip(&protected)
        .filter(|(_, flag)| **flag)
        .map(|(msg, _)| estimate_message_tokens(msg))
        .sum();

    for (msg, flag) in messages.iter().zip(&mut protected) {
        if !*flag && msg.role == MessageRole::System {
            let cost = estimate_message_tokens(msg);
            if let Some(next_total) = protected_tokens.checked_add(cost) {
                if fits_hysteresis_budget(next_total, context_limit_tokens) {
                    *flag = true;
                    protected_tokens = next_total;
                }
            }
        }
    }

    protected
}

fn compact_stage1_prune_tool_outputs(msg: &CanonicalMessage) -> CanonicalMessage {
    if msg.role != MessageRole::Tool {
        return msg.clone();
    }
    let mut cloned = msg.clone();
    for block in &mut cloned.content {
        if let ContentBlock::ToolResult(ref mut res) = block {
            if let ToolOutcome::Completed { ref mut output } = res.outcome {
                let raw_text_len: usize = output
                    .content_blocks
                    .iter()
                    .map(|content| match content {
                        ContentBlock::Text { text } => text.len(),
                        _ => 0,
                    })
                    .sum();
                if raw_text_len > 64 || !output.details_json.is_null() {
                    output.content_blocks = vec![ContentBlock::Text {
                        text: format!("[compacted tool output: {}]", res.tool_name),
                    }];
                    output.details_json = Value::Null;
                }
            }
        }
    }
    cloned
}

fn compact_stage2_fold_reasoning(msg: &CanonicalMessage) -> CanonicalMessage {
    let has_reasoning = msg
        .content
        .iter()
        .any(|block| matches!(block, ContentBlock::Reasoning { .. }));
    if !has_reasoning {
        return msg.clone();
    }
    let mut cloned = msg.clone();
    cloned
        .content
        .retain(|block| !matches!(block, ContentBlock::Reasoning { .. }));
    if cloned.content.is_empty() {
        cloned.content.push(ContentBlock::Text {
            text: "[compacted reasoning]".to_owned(),
        });
    }
    cloned
}

fn build_compaction_summary_message(
    dropped: &[&CanonicalMessage],
    fallback_entry_id: u64,
    fallback_turn_id: TurnId,
) -> CanonicalMessage {
    let entry_id = dropped
        .first()
        .map_or(fallback_entry_id.max(1), |msg| msg.entry_id);
    let turn_id = dropped.first().map_or(fallback_turn_id, |msg| msg.turn_id);
    let summary_text = format!(
        "[compacted {} earlier transcript message(s) (entries {}..={})]",
        dropped.len(),
        dropped.first().map_or(entry_id, |msg| msg.entry_id),
        dropped.last().map_or(entry_id, |msg| msg.entry_id),
    );
    CanonicalMessage {
        entry_id,
        parent_entry_id: None,
        turn_id,
        role: MessageRole::Developer,
        content: vec![ContentBlock::Text { text: summary_text }],
        created_at_unix_ms: now_unix_ms(),
        injection_receipts: Vec::new(),
    }
}

fn build_stage3_middle_span_projection(
    messages: &[CanonicalMessage],
    shake_items: &[ShakeSpanItem],
    branch_id: BranchId,
    context_limit_tokens: u64,
) -> Result<Vec<CanonicalMessage>, RuntimeError> {
    let Some(first_msg) = messages.first() else {
        return Ok(Vec::new());
    };

    // Build a verified `oms_kernel::SessionArena` to validate atomic exchange-group cuts
    // through `oms_kernel::plan_compaction`!
    let k_branch = to_kernel_branch_id(branch_id);
    let writer = KernelWriterId::new(1);
    let lease = LeaseState {
        holder: writer,
        epoch: oms_kernel::LeaseEpoch::new(1),
        is_valid: true,
    };
    let mut arena = SessionArena::new(KernelRevision::new(0));
    let mut prev_idx: Option<usize> = None;

    for (msg, item) in messages.iter().zip(shake_items) {
        let kind = match msg.role {
            MessageRole::User => EntryKind::UserTurn,
            MessageRole::Assistant => EntryKind::AssistantTurn,
            MessageRole::Tool => EntryKind::ToolExchange,
            MessageRole::System | MessageRole::Developer => EntryKind::Root,
        };
        let digest = digest256_from_bytes(&serde_json::to_vec(msg).unwrap_or_default());
        let guard = FencedWriteGuard {
            expected_rev: arena.revision(),
            writer_id: writer,
            expected_epoch: lease.epoch,
        };
        let pushed_idx = arena.append_fenced(
            prev_idx,
            k_branch,
            kind,
            digest,
            item.stage2_tokens,
            item.exchange_group_id,
            item.protected,
            &lease,
            KernelMoveState::Active,
            &guard,
        )?;
        prev_idx = Some(pushed_idx);
    }

    let tip = messages.len() - 1;
    let stub_msg =
        build_compaction_summary_message(&[first_msg], first_msg.entry_id, first_msg.turn_id);
    let summary_cost = estimate_message_tokens(&stub_msg).saturating_add(4);

    if let Ok(plan) = oms_kernel::plan_compaction(
        &arena,
        tip,
        arena.revision(),
        context_limit_tokens,
        summary_cost,
    ) {
        let retained_set: BTreeSet<usize> = plan.retained_indices.iter().copied().collect();
        let dropped: Vec<&CanonicalMessage> = messages
            .iter()
            .enumerate()
            .filter(|(i, _)| !retained_set.contains(i))
            .map(|(_, msg)| msg)
            .collect();
        let retained: Vec<&CanonicalMessage> = plan
            .retained_indices
            .iter()
            .map(|&idx| {
                messages.get(idx).ok_or_else(|| {
                    RuntimeError::Internal("compaction plan index out of range".to_owned())
                })
            })
            .collect::<Result<_, _>>()?;

        let mut out = Vec::with_capacity(retained.len() + 1);
        if !dropped.is_empty() {
            let summary_msg =
                build_compaction_summary_message(&dropped, first_msg.entry_id, first_msg.turn_id);
            let retained_tokens: u64 = retained
                .iter()
                .map(|msg| estimate_message_tokens(msg))
                .sum();
            let sum_tokens = estimate_message_tokens(&summary_msg);
            if fits_hysteresis_budget(
                retained_tokens.saturating_add(sum_tokens),
                context_limit_tokens,
            ) {
                out.push(summary_msg);
            }
        }
        out.extend(retained.into_iter().cloned());
        return Ok(out);
    }

    // Fallback to verified `oms_compaction_kernel::find_valid_middle_cut` if summary cost
    // prevented `plan_compaction` from admitting a summary stub.
    let desired = messages.len() / 2;
    let cut =
        find_valid_middle_cut(shake_items, 0, desired, messages.len()).unwrap_or(messages.len());
    let mut out = Vec::new();
    for (idx, (msg, item)) in messages.iter().zip(shake_items).enumerate() {
        if idx >= cut || item.protected {
            out.push(msg.clone());
        }
    }
    Ok(out)
}

fn build_stage4_tail_only_projection(
    messages: &[CanonicalMessage],
    shake_items: &[ShakeSpanItem],
    context_limit_tokens: u64,
) -> Vec<CanonicalMessage> {
    let mut retained = Vec::new();
    let mut dropped = Vec::new();
    for (msg, item) in messages.iter().zip(shake_items) {
        if item.protected {
            retained.push(msg.clone());
        } else {
            dropped.push(msg);
        }
    }

    if let Some(first_dropped) = dropped.first() {
        let summary_msg = build_compaction_summary_message(
            &dropped,
            first_dropped.entry_id,
            first_dropped.turn_id,
        );
        let retained_tokens: u64 = retained.iter().map(estimate_message_tokens).sum();
        let sum_tokens = estimate_message_tokens(&summary_msg);
        if fits_hysteresis_budget(
            retained_tokens.saturating_add(sum_tokens),
            context_limit_tokens,
        ) {
            let mut out = Vec::with_capacity(retained.len() + 1);
            out.push(summary_msg);
            out.extend(retained);
            return out;
        }
    }

    retained
}

struct BroadcastProgressSink {
    event_tx: broadcast::Sender<EngineEvent>,
    redactor: Option<StreamingLiteralRedactor>,
}

#[async_trait]
impl ProgressSink for BroadcastProgressSink {
    async fn report(
        &self,
        mut update: ToolProgressUpdate,
        _chunk: Vec<u8>,
    ) -> Result<(), SdkError> {
        if let Some(ref redactor) = self.redactor {
            let safe = redactor.redact_bytes(update.message.as_bytes());
            update.message = String::from_utf8_lossy(&safe).into_owned();
        }
        publish_event(&self.event_tx, EngineEvent::ToolProgress(update));
        Ok(())
    }
}

fn redact_json_value_recursive(value: Value, redactor: &StreamingLiteralRedactor) -> Value {
    match value {
        Value::String(text) => {
            let safe = redactor.redact_bytes(text.as_bytes());
            Value::String(String::from_utf8_lossy(&safe).into_owned())
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| redact_json_value_recursive(item, redactor))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, item) in map {
                let safe_key = redactor.redact_bytes(key.as_bytes());
                let clean_key = String::from_utf8_lossy(&safe_key).into_owned();
                out.insert(clean_key, redact_json_value_recursive(item, redactor));
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// UTF-8 boundary-safe wrapper around [`StreamingLiteralRedactor`] guaranteeing every
/// emitted streaming chunk is valid UTF-8 and EOF output equals `redact_whole` byte-for-byte.
struct StreamingUtf8Redactor {
    inner: StreamingLiteralRedactor,
    utf8_tail: Vec<u8>,
}

impl StreamingUtf8Redactor {
    fn new(inner: StreamingLiteralRedactor) -> Self {
        Self {
            inner,
            utf8_tail: Vec::new(),
        }
    }

    fn push_str(&mut self, chunk: &str) -> String {
        let safe_bytes = self.inner.push_chunk(chunk.as_bytes());
        if safe_bytes.is_empty() {
            return String::new();
        }
        self.utf8_tail.extend_from_slice(&safe_bytes);
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.utf8_tail) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.utf8_tail.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Some(Ok(prefix)) =
                            self.utf8_tail.get(..valid_up_to).map(std::str::from_utf8)
                        {
                            out.push_str(prefix);
                        }
                        self.utf8_tail.drain(..valid_up_to);
                    }
                    if let Some(invalid_len) = err.error_len() {
                        out.push('\u{FFFD}');
                        self.utf8_tail.drain(..invalid_len);
                    } else {
                        // Incomplete multi-byte UTF-8 sequence at tail; wait for next chunk.
                        break;
                    }
                }
            }
        }
        out
    }

    fn redact_str_oneshot(&self, text: &str) -> String {
        let safe = self.inner.redact_bytes(text.as_bytes());
        String::from_utf8_lossy(&safe).into_owned()
    }

    fn finish(mut self) -> String {
        let flushed = self.inner.finish();
        self.utf8_tail.extend_from_slice(&flushed);
        String::from_utf8_lossy(&self.utf8_tail).into_owned()
    }
}

fn resolve_invocation_resources(
    descriptor: &oms_contracts::ToolDescriptor,
    args_json: &Value,
) -> (Vec<ResourceHandleId>, Option<String>, Vec<CapabilitySpec>) {
    let arg_root_handle = args_json
        .get("root_handle")
        .and_then(Value::as_str)
        .and_then(|raw| ResourceHandleId::new(raw).ok());

    let arg_path = args_json
        .get("path")
        .or_else(|| args_json.get("rel_path"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let mut handles: Vec<ResourceHandleId> = Vec::new();
    let mut effective_caps: Vec<CapabilitySpec> =
        Vec::with_capacity(descriptor.required_capabilities.len());

    for cap in &descriptor.required_capabilities {
        let resolved_cap = match cap {
            CapabilitySpec::FsRead {
                root_handle,
                subpath,
                constraints,
            } => {
                let effective_root = arg_root_handle
                    .clone()
                    .unwrap_or_else(|| root_handle.clone());
                handles.push(effective_root.clone());
                CapabilitySpec::FsRead {
                    root_handle: effective_root,
                    subpath: subpath.clone(),
                    constraints: constraints.clone(),
                }
            }
            CapabilitySpec::FsWrite {
                root_handle,
                subpath,
                max_write_bytes,
            } => {
                let effective_root = arg_root_handle
                    .clone()
                    .unwrap_or_else(|| root_handle.clone());
                handles.push(effective_root.clone());
                CapabilitySpec::FsWrite {
                    root_handle: effective_root,
                    subpath: subpath.clone(),
                    max_write_bytes: *max_write_bytes,
                }
            }
            other => other.clone(),
        };
        effective_caps.push(resolved_cap);
    }

    if let Some(root_handle) = arg_root_handle {
        if !handles.contains(&root_handle) {
            handles.push(root_handle);
        }
    }

    handles.sort();
    handles.dedup();
    (handles, arg_path, effective_caps)
}

fn canonicalize_restricted_path(raw: &str) -> Option<RelativeResourcePath> {
    if raw.bytes().any(|byte| byte == 0) || raw.starts_with('/') || raw.contains('\\') {
        return None;
    }
    if matches!(raw.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()) {
        return None;
    }
    let mut clean: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        clean.push(seg);
    }
    let joined = clean.join("/");
    RelativeResourcePath::parse(&joined).ok()
}

fn is_restricted_target(
    restricted_paths: &[String],
    handles: &[ResourceHandleId],
    path: Option<&str>,
) -> bool {
    if restricted_paths.is_empty() {
        return false;
    }

    let normalized_target = match path {
        Some(raw_path) => match canonicalize_restricted_path(raw_path) {
            Some(norm) => Some(norm),
            // Any `..`, absolute path, backslash, NUL, or unparseable path fails closed as restricted!
            None => return true,
        },
        None => None,
    };

    for restricted in restricted_paths {
        if let Some(ref target) = normalized_target {
            let Some(norm_restricted) = canonicalize_restricted_path(restricted) else {
                return true;
            };
            let target_path = target.as_str();
            let prefix = norm_restricted.as_str();
            if prefix.is_empty()
                || target_path == prefix
                || target_path.starts_with(&format!("{prefix}/"))
            {
                return true;
            }
        }
        for handle in handles {
            if handle.as_str() == restricted {
                return true;
            }
        }
    }
    false
}

fn extract_text_from_blocks(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        if let ContentBlock::Text { text } = block {
            if !text.is_empty() {
                parts.push(text.as_str());
            }
        }
    }
    parts.join("")
}

fn accumulate_usage(total: &mut TokenUsage, delta: TokenUsage) {
    total.input_tokens = total.input_tokens.saturating_add(delta.input_tokens);
    total.output_tokens = total.output_tokens.saturating_add(delta.output_tokens);
    total.cached_input_tokens = total
        .cached_input_tokens
        .saturating_add(delta.cached_input_tokens);
    total.reasoning_tokens = total
        .reasoning_tokens
        .saturating_add(delta.reasoning_tokens);
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Standalone audited helper for testing/verifying post-approval argument or resource mutation
/// directly against `oms_kernel::ApprovalBinding::revalidate` (RFC-0001 Scenario 5).
pub fn revalidate_approval_for_args(
    approved_binding: &ApprovalBinding,
    original_contract_binding: &AuthorizationBinding,
    new_args_json: &Value,
    resolved_path: Option<&str>,
    live_epochs: oms_security_runtime::LiveEpochs,
) -> Result<(), RuntimeError> {
    let updated_contract = AuthorizationBinding {
        finalized_op_digest: canonical_op_content_digest(
            &original_contract_binding.tool_id,
            new_args_json,
        ),
        lease_epoch: live_epochs.lease_epoch,
        policy_epoch: live_epochs.policy_epoch,
        capability_epoch: live_epochs.capability_epoch,
        ..original_contract_binding.clone()
    };
    let updated_ctx = approval_context_from_binding(&updated_contract, resolved_path);
    approved_binding
        .revalidate(&updated_ctx)
        .map_err(RuntimeError::from)
}

/// Convenience helper for minting a verified `oms_kernel::ApprovalBinding` from a contract
/// [`AuthorizationBinding`] over an explicit [`ApprovalChannel`].
pub fn mint_kernel_approval(
    channel: ApprovalChannel,
    binding: &AuthorizationBinding,
    resolved_path: Option<&str>,
) -> Result<ApprovalBinding, RuntimeError> {
    let ctx = approval_context_from_binding(binding, resolved_path);
    ApprovalBinding::mint(channel, ctx).map_err(RuntimeError::from)
}

/// Convenience helper constructing an [`ArtifactDigest`] for custom in-process modules.
pub fn static_module_digest(label: &str) -> ArtifactDigest {
    ArtifactDigest::sha256_of(format!("oms-static-module:{label}").as_bytes())
}

struct BatchCallSlot {
    spec: ToolCallSpec,
    effect_id: EffectId,
    registered: Option<RegisteredTool>,
    approval_binding: Option<ApprovalBinding>,
    contract_binding: Option<AuthorizationBinding>,
    resolved_path: Option<String>,
    granted_capabilities: Vec<CapabilitySpec>,
    final_outcome: Option<ToolOutcome>,
    needs_terminal_journal: bool,
}
