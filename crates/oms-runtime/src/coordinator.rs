//! Single serialized mutation authority (`SessionCoordinator`) orchestrating the
//! Verus-verified `oms-kernel` reducer, durable SQLite WAL storage, deterministic
//! `PromptPlanner`, streaming secret redactor, and concurrent tool execution
//! (RFC-0001 §§2–4, §7 Phases 1B–1E, Scenarios 1–15).

use crate::error::{CrashFaultPoint, RuntimeError};
use crate::kernel_bridge::{
    approval_context_from_binding, canonical_native_call_id, canonical_op_content_digest,
    canonical_op_digest, canonical_tool_id, capability_sets_from_specs, content_digest_from_json,
    digest256_from_content_digest, from_kernel_effect_state, from_kernel_logical_call_id,
    non_empty_error_payload, to_kernel_batch_id, to_kernel_effect_id, to_kernel_execution_owner,
    to_kernel_logical_call_id, to_kernel_scheduling_class, to_kernel_turn_id,
    unbounded_authority_layers, validate_json_schema,
};
use crate::tool_host::{RegisteredTool, ToolBackend, ToolRegistry};
use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, ArtifactDigest, AuthorizationBinding,
    AuthorizationDomain, BatchId, BlobRef, BranchId, CanonicalMessage, CapabilitySpec,
    ContentBlock, ContentDigest, Continuation, DeliveryState, EffectId, EffectLifecycleState,
    EngineEvent, EngineId, ExecutionContextScope, ExecutionOwner, IdempotencyKey,
    InjectionReceipt, JournalEntry, LeaseEpoch, LogicalCallId, MessageRole, MiddlewareProposal,
    ModuleId, ProviderEvent, ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult,
    RelativeResourcePath, ReplayAttachment, ResourceHandleId, RetentionRecord, RetentionStatus,
    RunId, SessionHeader,
    SessionId, StorageFence, TokenUsage, ToolCallSpec, ToolInvocation, ToolOutcome, ToolOutput,
    ToolProgressUpdate, ToolResultBlock, TrajectoryEvent, TurnId, SESSION_SCHEMA_VERSION,
};
use oms_kernel::{
    self, admit_capability, evaluate_policy, ApprovalBinding, ApprovalChannel, ApprovalMode,
    AuthorityLayers, CallProposal, ContributionIdAllocator, ContributionRecord, DenyReason,
    EffectCall, FrontierScheduler, KernelError, LateEvidenceDisposition,
    LogicalCallIdAllocator as KernelLogicalCallIdAllocator, NativeCorrelationPolicy,
    NonExecutionProof, PolicyDecision, PolicyEvalInput, ProgressClassification, TurnBatch,
};
use oms_memory_local::{LocalMemorySystem, PromptPlanner, ReplayResult};
use oms_sdk::{
    CancelSignal, HostCapProxy, MemorySystem, Middleware, ProgressReporter, ProgressSink, Provider,
    SdkError, SessionStore, Tool, ToolExecutionContext, TrajectoryObserver, TrustedApprovalChannel,
};
use oms_security_runtime::{ConfinedFsCapBroker, LiveEpochFence, StreamingLiteralRedactor};
use oms_storage_sqlite::{session_blob_scope, SqliteSessionStore, UNSCOPED_BLOB_SCOPE};
use oms_wire::WireError;
use semver::Version;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinSet;

/// Default prompt byte budget for [`PromptPlanner::plan`].
pub const DEFAULT_PROMPT_BUDGET_BYTES: usize = 256 * 1024;

/// Default maximum multi-turn provider/tool loop steps per [`SessionCoordinator::run_turn`].
pub const DEFAULT_MAX_TURN_STEPS: usize = 16;

/// Default broadcast channel capacity for public [`EngineEvent`] subscribers.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;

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

/// Result returned by [`SessionCoordinator::recover_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub lease_epoch: LeaseEpoch,
    pub revision: u64,
    pub recovered_effects: Vec<RecoveredEffect>,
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
        let loader: Arc<dyn ContributionBlobLoader> = Arc::clone(&memory) as Arc<dyn ContributionBlobLoader>;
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

        let created =
            self.store
                .create_session(header, self.config.engine_id, initial_lease)?;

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
            last_replay: None,
            has_frozen_session_contributions: false,
            resumed_from_storage: false,
            next_run_id: RunId::initial(),
            next_turn_id: TurnId::initial(),
            next_attempt_id: oms_contracts::AttemptId::initial(),
            next_batch_id: BatchId::initial(),
            next_effect_id: EffectId::initial(),
            logical_call_id_alloc: KernelLogicalCallIdAllocator::starting_at_one(),
            contribution_id_alloc: ContributionIdAllocator::starting_at_one(),
            next_entry_id: 1,
            last_entry_id: None,
            next_journal_seq: 1,
            next_trajectory_event_id: AtomicU64::new(1),
        };

        let _ = coordinator.event_tx.send(EngineEvent::SessionReady {
            session_id: coordinator.session_id,
            branch_id: coordinator.branch_id,
            lease_epoch: coordinator.writer_lease_epoch,
        });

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

        // Reconstruct checked monotonic allocators strictly above all persisted IDs.
        let max_entry_id = transcript.iter().map(|m| m.entry_id).max().unwrap_or(0);
        let last_entry_id = transcript.last().map(|m| m.entry_id);
        let max_journal_seq = journal.iter().map(|j| j.journal_seq).max().unwrap_or(0);
        let max_turn_id = journal
            .iter()
            .map(|j| j.turn_id.as_u64())
            .chain(transcript.iter().map(|m| m.turn_id.as_u64()))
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
            .chain(transcript.iter().flat_map(|m| {
                m.content.iter().filter_map(|b| match b {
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
            transcript,
            last_replay: None,
            has_frozen_session_contributions: false,
            resumed_from_storage: true,
            next_run_id: RunId::initial(),
            next_turn_id: TurnId::new(max_turn_id.checked_add(1).ok_or_else(|| {
                RuntimeError::Kernel(KernelError::IdExhausted)
            })?),
            next_attempt_id: oms_contracts::AttemptId::initial(),
            next_batch_id: BatchId::initial(),
            next_effect_id: EffectId::new(max_effect_id.checked_add(1).ok_or_else(|| {
                RuntimeError::Kernel(KernelError::IdExhausted)
            })?),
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
            next_trajectory_event_id: AtomicU64::new(1),
        };

        // 1. Reconcile pending `DispatchCommitted` / `Dispatched` journal entries -> `OutcomeUnknown`.
        let pending = coordinator
            .store
            .load_pending_dispatches(coordinator.session_id)?;
        let mut recovered_effects = Vec::with_capacity(pending.len());
        let mut recovered_unknown_receipts = Vec::new();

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
            let k_eid =
                to_kernel_effect_id(entry.effect_id.unwrap_or_else(EffectId::initial));
            let k_tid = canonical_tool_id(tool_name.as_deref().unwrap_or("provider_turn"));
            let k_digest = digest256_from_content_digest(&entry.payload_digest);

            let mut effect_call = EffectCall::propose(
                k_lcid,
                k_eid,
                k_tid,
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

            // If this pending dispatch was a provider request with `Submitted` receipts,
            // transition them conservatively to `DeliveryUnknown` (`delivered_at = None`).
            if let Some(ids) = entry
                .payload_json
                .get("submitted_injection_ids")
                .and_then(Value::as_array)
            {
                for id_val in ids {
                    if let Some(inj_id) = id_val.as_str() {
                        if let Some(existing) = coordinator.store.load_injection_receipt(inj_id)? {
                            if existing.delivery_state == DeliveryState::Submitted {
                                let cid = coordinator.contribution_id_alloc.allocate()?;
                                let mut rec = ContributionRecord::freeze(
                                    cid,
                                    digest256_from_content_digest(
                                        &existing.rendered_content_digest,
                                    ),
                                );
                                rec.submit(k_eid)?;
                                rec.mark_delivery_unknown()?;
                                let fence = coordinator.storage_fence();
                                let (new_rev, _) = coordinator.store.transition_injection_receipt(
                                    &fence,
                                    inj_id,
                                    DeliveryState::DeliveryUnknown,
                                    None,
                                )?;
                                coordinator.observed_rev = new_rev;
                                recovered_unknown_receipts.push(inj_id.to_owned());
                            }
                        }
                    }
                }
            }

            // Persist terminal OutcomeUnknown journal entry + canonical recovery notice atomically.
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

            let fence = coordinator.storage_fence();
            let new_rev = coordinator
                .store
                .commit_exchange_atomic(&fence, notice_msg.clone(), terminal_journal, Vec::new())
                .await?;
            coordinator.observed_rev = new_rev;
            coordinator.last_entry_id = Some(notice_entry_id);
            coordinator.transcript.push(notice_msg);

            let _ = coordinator.event_tx.send(EngineEvent::Warning {
                code: "crash_recovery_outcome_unknown".to_owned(),
                message: err_msg,
            });

            recovered_effects.push(RecoveredEffect {
                effect_id: entry.effect_id,
                logical_call_id: entry.logical_call_id,
                tool_name,
                previous_state: entry.state,
                final_state: EffectLifecycleState::OutcomeUnknown,
            });
        }

        // 2. Replay frozen `CanonicallyAdopted` receipts WITHOUT calling `MemorySystem::retrieve_contributions`!
        let adopted_receipts = coordinator
            .store
            .load_adopted_receipts(coordinator.session_id, coordinator.branch_id)?;
        let sid = coordinator.session_id;
        let store_ref = &coordinator.store;
        let replayed = coordinator.planner.replay_from_frozen_receipts(
            &adopted_receipts,
            &coordinator.revoked_scopes,
            |receipt| store_ref.load_receipt_content(&receipt.injection_id, sid),
        )?;

        if !adopted_receipts.is_empty() {
            coordinator.has_frozen_session_contributions = true;
        }
        if replayed.cache_invalidated {
            let mut cfg = coordinator.planner.config().clone();
            cfg.cache_epoch = replayed.cache_epoch;
            coordinator.planner = PromptPlanner::new(cfg);
        }
        coordinator.last_replay = Some(replayed.clone());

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
            recovered_unknown_receipts,
            replayed_contributions: replayed,
            pending_retention_count,
        };

        let _ = coordinator.event_tx.send(EngineEvent::SessionReady {
            session_id: coordinator.session_id,
            branch_id: coordinator.branch_id,
            lease_epoch: coordinator.writer_lease_epoch,
        });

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
    last_replay: Option<ReplayResult>,
    has_frozen_session_contributions: bool,
    resumed_from_storage: bool,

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
        Ok(erased)
    }

    /// Deliver all pending (`RetentionRequested`) retention outbox records for this session
    /// idempotently to the configured [`MemorySystem`] and acknowledge them in SQLite.
    pub async fn drain_pending_retention(&self) -> Result<usize, RuntimeError> {
        let Some(ref mem) = self.memory else {
            return Ok(0);
        };
        let pending = self.store.load_pending_retention(self.session_id)?;
        let mut acked = 0usize;
        for record in pending {
            let key = record.idempotency_key.clone();
            mem.retain_exchange(record).await?;
            if self.store.ack_retention(&key)? {
                acked += 1;
            }
        }
        Ok(acked)
    }

    // =========================================================================
    // Exact Durable Multi-Turn Execution Loop
    // =========================================================================

    /// Execute one complete user turn (looping across provider turns and tool batches
    /// until the assistant emits a final response with no pending host tool calls).
    pub async fn run_turn(&mut self, user_prompt: &str) -> Result<TurnSummary, RuntimeError> {
        let run_id = self.allocate_run_id()?;
        let initial_turn_id = self.allocate_turn_id()?;

        let _ = self.event_tx.send(EngineEvent::TurnStarted {
            session_id: self.session_id,
            run_id,
            turn_id: initial_turn_id,
        });

        // 1. Persist canonical User message atomically under fenced CAS.
        let user_entry_id = self.allocate_entry_id()?;
        let user_msg = CanonicalMessage {
            entry_id: user_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: initial_turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: user_prompt.to_owned(),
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
                "entry_id": user_entry_id,
            }),
        )?;
        let fence = self.storage_fence();
        let new_rev = self
            .store
            .commit_exchange_atomic(&fence, user_msg.clone(), user_journal, Vec::new())
            .await?;
        self.observed_rev = new_rev;
        self.last_entry_id = Some(user_entry_id);
        self.transcript.push(user_msg);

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

        // 2. Prompt planning & pre-dispatch freezing (`B1`, `R12`, Scenario 11).
        let mut active_frozen_contributions: Vec<(InjectionReceipt, ContributionRecord)> =
            Vec::new();
        let mut replayed_adopted_receipts: Vec<InjectionReceipt> = Vec::new();
        let mut replayed_receipt_ids: Vec<String> = Vec::new();

        let should_retrieve_fresh =
            !self.has_frozen_session_contributions && (!self.resumed_from_storage || self.retrieve_memory_on_resume);

        if should_retrieve_fresh {
            let mut contributions = Vec::new();
            if let Some(ref mem) = self.memory {
                let mut retrieved = mem
                    .retrieve_contributions(
                        self.session_id,
                        self.branch_id,
                        user_prompt,
                        &self.context_scope,
                    )
                    .await?;
                contributions.append(&mut retrieved);
            }
            for mw in &self.middlewares {
                let mut mw_contribs = mw
                    .contribute_prompt(self.session_id, self.branch_id, &self.context_scope)
                    .await?;
                contributions.append(&mut mw_contribs);
            }

            let tool_defs = self.tools.descriptors();
            let loader = self.contribution_loader.clone();
            let store_clone = self.store.clone();
            let sid = self.session_id;
            let frozen_plan = self.planner.plan(
                &self.system_instructions,
                &tool_defs,
                contributions,
                &self.transcript,
                self.prompt_budget_bytes,
                |blob_ref| {
                    if let Some(ref l) = loader {
                        l.load_bytes(blob_ref)
                    } else {
                        store_clone
                            .load_blob_scoped(blob_ref, &session_blob_scope(sid))
                            .or_else(|_| store_clone.load_blob_scoped(blob_ref, UNSCOPED_BLOB_SCOPE))
                    }
                },
            )?;

            // Freeze & persist each contribution receipt + content bytes BEFORE MayHaveDispatched!
            for (receipt, rendered_bytes) in frozen_plan.frozen_receipts {
                let cid = self.contribution_id_alloc.allocate()?;
                let k_rec = ContributionRecord::freeze(
                    cid,
                    digest256_from_content_digest(&receipt.rendered_content_digest),
                );
                let fence = self.storage_fence();
                let new_rev = self
                    .store
                    .store_frozen_receipt(&fence, &receipt, &rendered_bytes)?;
                self.observed_rev = new_rev;
                active_frozen_contributions.push((receipt, k_rec));
            }
            self.has_frozen_session_contributions = true;
        } else {
            // Replay canonically adopted frozen receipts WITHOUT re-querying `MemorySystem`!
            let adopted = self
                .store
                .load_adopted_receipts(self.session_id, self.branch_id)?;
            let sid = self.session_id;
            let store_ref = &self.store;
            let replay = self.planner.replay_from_frozen_receipts(
                &adopted,
                &self.revoked_scopes,
                |r| store_ref.load_receipt_content(&r.injection_id, sid),
            )?;
            let active_ids: BTreeSet<&str> = replay
                .replayed_injection_ids
                .iter()
                .map(String::as_str)
                .collect();
            replayed_adopted_receipts = adopted
                .into_iter()
                .filter(|r| active_ids.contains(r.injection_id.as_str()))
                .collect();
            replayed_receipt_ids = replay.replayed_injection_ids.clone();
            if replay.cache_invalidated {
                let mut cfg = self.planner.config().clone();
                cfg.cache_epoch = replay.cache_epoch;
                self.planner = PromptPlanner::new(cfg);
            }
            self.last_replay = Some(replay);
        }

        // Track aggregates across the multi-turn agentic loop.
        let mut all_tool_results: Vec<ToolResultBlock> = Vec::new();
        let mut all_frozen_receipts: Vec<InjectionReceipt> = Vec::new();
        let mut total_approval_invalidations: usize = 0;
        let mut total_broker_stale_rejections: usize = 0;
        let mut total_usage = TokenUsage::default();
        let mut current_turn_id = initial_turn_id;

        for step_idx in 0..self.max_turn_steps {
            if step_idx > 0 {
                current_turn_id = self.allocate_turn_id()?;
                // Refresh adopted receipts for subsequent turns in this run.
                let adopted = self
                    .store
                    .load_adopted_receipts(self.session_id, self.branch_id)?;
                replayed_adopted_receipts = adopted;
            }

            let attempt_id = self.allocate_attempt_id()?;
            let provider_effect_id = self.allocate_effect_id()?;

            // Assemble frozen `ProviderRequestPlan`.
            let mut rendered_contributions = replayed_adopted_receipts.clone();
            for (receipt, _) in &active_frozen_contributions {
                rendered_contributions.push(receipt.clone());
            }

            let mut plan = ProviderRequestPlan {
                session_id: self.session_id,
                branch_id: self.branch_id,
                run_id,
                turn_id: current_turn_id,
                attempt_id,
                model: self.model.clone(),
                messages: self.transcript.clone(),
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
                .map(|(r, _)| r.injection_id.clone())
                .collect();
            let provider_dispatch_entry = self.make_journal_entry(
                current_turn_id,
                Some(provider_effect_id),
                None,
                EffectLifecycleState::DispatchCommitted,
                json!({
                    "kind": "provider_turn",
                    "provider_id": self.provider.provider_id(),
                    "attempt_id": attempt_id.as_u64(),
                    "plan_digest": plan.plan_digest.as_hex(),
                    "submitted_injection_ids": submitted_ids,
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, provider_dispatch_entry)
                .await?;
            self.observed_rev = new_rev;

            // Transition new contributions `Frozen -> Submitted` (`delivered_at` MUST remain `None`!).
            for (receipt, k_rec) in &mut active_frozen_contributions {
                k_rec.submit(k_provider_eid)?;
                let fence = self.storage_fence();
                let (new_rev, updated) = self.store.transition_injection_receipt(
                    &fence,
                    &receipt.injection_id,
                    DeliveryState::Submitted,
                    None,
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

            // Broker pre-I/O lease/epoch validation before invoking provider network I/O.
            if let Err(stale_err) = self.epochs.validate(
                self.writer_lease_epoch,
                pre_commit_epochs.policy_epoch,
                pre_commit_epochs.capability_epoch,
            ) {
                let err_msg = self.redact_str(&stale_err.to_string());
                let _ = provider_effect.reject_post_commit(
                    NonExecutionProof::ProvenNotStarted,
                    non_empty_error_payload(409, "stale_epoch", &err_msg),
                );
                for (receipt, k_rec) in &mut active_frozen_contributions {
                    let _ = k_rec.resolve_non_delivery(NonExecutionProof::ProvenNotStarted);
                    let fence = self.storage_fence();
                    if let Ok((new_rev, updated)) = self.store.transition_injection_receipt(
                        &fence,
                        &receipt.injection_id,
                        DeliveryState::NotDelivered,
                        None,
                    ) {
                        self.observed_rev = new_rev;
                        *receipt = updated;
                    }
                }
                // Best-effort terminal `Denied` journal entry so crash recovery does not
                // misclassify a policy/capability epoch rejection (while lease is still held)
                // as `OutcomeUnknown`.
                if let Ok(denied_entry) = self.make_journal_entry(
                    current_turn_id,
                    Some(provider_effect_id),
                    None,
                    EffectLifecycleState::Denied,
                    json!({
                        "kind": "provider_turn_denied",
                        "error": err_msg,
                    }),
                ) {
                    let fence = self.storage_fence();
                    if let Ok(new_rev) =
                        self.store.append_journal_entry(&fence, denied_entry).await
                    {
                        self.observed_rev = new_rev;
                    }
                }
                return Err(RuntimeError::StaleEpoch(err_msg));
            }

            provider_effect.begin_dispatch()?;

            // Stream provider turn concurrently with bounded-literal streaming secret redaction!
            let (turn_result, ack_timestamp_opt) =
                match self.execute_provider_stream(current_turn_id, plan).await {
                    Ok(res) => res,
                    Err(sdk_err) => {
                        let proven_not_started = matches!(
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
                            let _ = k_rec.resolve_non_delivery(proof);
                            let fence = self.storage_fence();
                            if let Ok((new_rev, updated)) = self.store.transition_injection_receipt(
                                &fence,
                                &receipt.injection_id,
                                target_delivery,
                                None,
                            ) {
                                self.observed_rev = new_rev;
                                *receipt = updated;
                            }
                        }

                        let redacted_err = self.redact_str(&sdk_err.to_string());
                        let fail_entry = self.make_journal_entry(
                            current_turn_id,
                            Some(provider_effect_id),
                            None,
                            target_effect_state,
                            json!({
                                "kind": "provider_turn_error",
                                "error": redacted_err,
                            }),
                        )?;
                        let fence = self.storage_fence();
                        if let Ok(new_rev) =
                            self.store.append_journal_entry(&fence, fail_entry).await
                        {
                            self.observed_rev = new_rev;
                        }
                        return Err(RuntimeError::from(sdk_err));
                    }
                };

            // Provider completed cleanly! Record terminal journal entry for `provider_effect_id`.
            let resp_digest = content_digest_from_json(&json!({
                "response_id": turn_result.response_id,
                "finish_reason": turn_result.finish_reason,
                "tool_call_count": turn_result.tool_calls.len(),
            }));
            provider_effect.complete(digest256_from_content_digest(&resp_digest))?;
            let provider_done_entry = self.make_journal_entry(
                current_turn_id,
                Some(provider_effect_id),
                None,
                EffectLifecycleState::Completed,
                json!({
                    "kind": "provider_turn_completed",
                    "response_id": turn_result.response_id,
                    "finish_reason": turn_result.finish_reason,
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, provider_done_entry)
                .await?;
            self.observed_rev = new_rev;

            // Transition submitted contributions `Submitted -> Acknowledged` (populating `delivered_at`!).
            let ack_ts = ack_timestamp_opt.unwrap_or_else(now_unix_ms);
            for (receipt, k_rec) in &mut active_frozen_contributions {
                k_rec.acknowledge(ack_ts)?;
                let fence = self.storage_fence();
                let (new_rev, updated) = self.store.transition_injection_receipt(
                    &fence,
                    &receipt.injection_id,
                    DeliveryState::Acknowledged,
                    Some(ack_ts),
                )?;
                self.observed_rev = new_rev;
                *receipt = updated;
            }

            // Update continuation & durable ReplayAttachments.
            self.continuation = turn_result.continuation.clone();
            self.replay_attachments
                .extend(turn_result.replay_attachments.clone());
            accumulate_usage(&mut total_usage, turn_result.usage);

            // Check whether there are host-owned tool calls to execute.
            let has_host_calls = turn_result
                .tool_calls
                .iter()
                .any(|c| c.execution_owner == ExecutionOwner::Host);

            if !has_host_calls {
                // Final assistant turn — redact text blocks and commit atomically!
                let redacted_content = self.redact_content_blocks(turn_result.assistant_content);
                let final_text = extract_text_from_blocks(&redacted_content);

                let assistant_entry_id = self.allocate_entry_id()?;
                let assistant_msg = CanonicalMessage {
                    entry_id: assistant_entry_id,
                    parent_entry_id: self.last_entry_id,
                    turn_id: current_turn_id,
                    role: MessageRole::Assistant,
                    content: redacted_content,
                    created_at_unix_ms: now_unix_ms(),
                    injection_receipts: Vec::new(),
                };

                let retention_outbox = self.build_retention_records(assistant_entry_id, &assistant_msg)?;
                let terminal_journal = self.make_journal_entry(
                    current_turn_id,
                    None,
                    None,
                    EffectLifecycleState::Recorded,
                    json!({
                        "kind": "assistant_turn_recorded",
                        "entry_id": assistant_entry_id,
                        "finish_reason": turn_result.finish_reason,
                    }),
                )?;

                // Verify kernel adoption transition for acknowledged contributions.
                for (receipt, k_rec) in &mut active_frozen_contributions {
                    k_rec.adopt_canonically()?;
                    let mut adopted_copy = receipt.clone();
                    adopted_copy.delivery_state = DeliveryState::CanonicallyAdopted;
                    all_frozen_receipts.push(adopted_copy);
                }
                active_frozen_contributions.clear();

                let fence = self.storage_fence();
                let new_rev = self
                    .store
                    .commit_exchange_atomic(
                        &fence,
                        assistant_msg.clone(),
                        terminal_journal,
                        retention_outbox,
                    )
                    .await?;
                self.observed_rev = new_rev;
                self.last_entry_id = Some(assistant_entry_id);
                for block in &assistant_msg.content {
                    if let ContentBlock::Reasoning { text, .. } = block {
                        if !text.is_empty() {
                            self.emit_trajectory_event(
                                Some(current_turn_id),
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
                    Some(current_turn_id),
                    "assistant_message",
                    json!({
                        "role": "assistant",
                        "text": final_text,
                        "entry_id": assistant_entry_id,
                        "finish_reason": turn_result.finish_reason,
                    }),
                )
                .await;
                self.transcript.push(assistant_msg);

                // Best-effort delivery of enqueued retention outbox to local memory backend.
                let _ = self.drain_pending_retention().await;

                let _ = self.event_tx.send(EngineEvent::TurnCompleted {
                    session_id: self.session_id,
                    run_id,
                    turn_id: current_turn_id,
                    finish_reason: turn_result.finish_reason,
                });

                return Ok(TurnSummary {
                    run_id,
                    turn_id: current_turn_id,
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

            // =================================================================
            // Step 3: Execute Tool Batch via Verified `oms_kernel::TurnBatch` +
            // `FrontierScheduler` + `AuthorityLayers` + `ApprovalBinding`
            // =================================================================
            let batch_outcome = self
                .execute_tool_batch(
                    current_turn_id,
                    &turn_result,
                    &mut active_frozen_contributions,
                    &mut all_frozen_receipts,
                )
                .await?;

            total_approval_invalidations += batch_outcome.approval_invalidations;
            total_broker_stale_rejections += batch_outcome.broker_stale_epoch_rejections;
            all_tool_results.extend(batch_outcome.ordered_results);
        }

        Err(RuntimeError::MaxTurnsExceeded {
            max_steps: self.max_turn_steps,
        })
    }

    /// Execute `Provider::stream_turn` concurrently with bounded-literal streaming secret
    /// redaction (`StreamingLiteralRedactor`), emitting public [`EngineEvent`]s.
    async fn execute_provider_stream(
        &self,
        turn_id: TurnId,
        plan: ProviderRequestPlan,
    ) -> Result<(ProviderTurnResult, Option<u64>), SdkError> {
        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let event_tx = self.event_tx.clone();
        let session_id = self.session_id;
        let redactor_template = self.redactor.clone();

        let forwarder = tokio::spawn(async move {
            let mut utf8_redactor = redactor_template.map(StreamingUtf8Redactor::new);
            let mut ack_ts: Option<u64> = None;

            while let Some(ev) = prov_rx.recv().await {
                match ev {
                    ProviderEvent::RequestAcknowledged {
                        acknowledged_at_unix_ms,
                        ..
                    } => {
                        ack_ts = Some(acknowledged_at_unix_ms);
                    }
                    ProviderEvent::TextDelta { delta } => {
                        if let Some(ref mut r) = utf8_redactor {
                            let safe = r.push_str(&delta);
                            if !safe.is_empty() {
                                let _ = event_tx.send(EngineEvent::AssistantTextDelta {
                                    session_id,
                                    turn_id,
                                    delta: safe,
                                });
                            }
                        } else if !delta.is_empty() {
                            let _ = event_tx.send(EngineEvent::AssistantTextDelta {
                                session_id,
                                turn_id,
                                delta,
                            });
                        }
                    }
                    ProviderEvent::RefusalDiagnostic {
                        message,
                        provider_code,
                    } => {
                        let safe_msg = if let Some(ref r) = utf8_redactor {
                            r.redact_str_oneshot(&message)
                        } else {
                            message
                        };
                        let _ = event_tx.send(EngineEvent::Warning {
                            code: provider_code
                                .unwrap_or_else(|| "provider_refusal".to_owned()),
                            message: safe_msg,
                        });
                    }
                    _ => {}
                }
            }

            if let Some(r) = utf8_redactor {
                let tail = r.finish();
                if !tail.is_empty() {
                    let _ = event_tx.send(EngineEvent::AssistantTextDelta {
                        session_id,
                        turn_id,
                        delta: tail,
                    });
                }
            }

            ack_ts
        });

        let stream_res = self.provider.stream_turn(plan, prov_tx).await;
        let ack_ts = forwarder.await.unwrap_or(None);
        stream_res.map(|result| (result, ack_ts))
    }

    /// Execute one provider-emitted tool batch strictly governed by the Verus-verified
    /// `oms_kernel::TurnBatch`, `FrontierScheduler`, `AuthorityLayers`, and `ApprovalBinding`.
    async fn execute_tool_batch(
        &mut self,
        turn_id: TurnId,
        turn_result: &ProviderTurnResult,
        active_frozen_contributions: &mut Vec<(InjectionReceipt, ContributionRecord)>,
        all_frozen_receipts: &mut Vec<InjectionReceipt>,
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
                        let tag = spec
                            .provider_item_id
                            .as_ref()
                            .map(|p| format!("provider-item:{}", p.as_str()))
                            .unwrap_or_else(|| format!("provider-exec:{idx}"));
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
        for (idx, orig_spec) in turn_result.tool_calls.iter().enumerate() {
            let assigned_lcid = from_kernel_logical_call_id(batch.calls()[idx].logical_call_id);
            let mut spec = orig_spec.clone();
            spec.logical_call_id = assigned_lcid;
            if spec.execution_owner == ExecutionOwner::Host {
                let _ = self.event_tx.send(EngineEvent::ToolCallStatus {
                    session_id: self.session_id,
                    turn_id,
                    logical_call_id: assigned_lcid,
                    tool_name: spec.tool_name.clone(),
                    state: EffectLifecycleState::Proposed,
                });
            }
            slots.push(BatchCallSlot {
                spec,
                effect_id: effect_ids[idx],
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
        for idx in 0..batch.len() {
            if !batch.calls()[idx].requires_host_response() {
                continue;
            }

            let lcid = slots[idx].spec.logical_call_id;
            let tool_name = slots[idx].spec.tool_name.clone();

            let Some(registered) = self.tools.get(&tool_name).cloned() else {
                let msg = format!("tool `{tool_name}` is not registered in this session");
                batch.fail_proposal_call(
                    idx,
                    non_empty_error_payload(404, "tool_not_found", &msg),
                )?;
                slots[idx].final_outcome = Some(ToolOutcome::Failed {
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
                    let op_digest =
                        canonical_op_digest(&tool_name, &slots[idx].spec.arguments_json);
                    batch.prepare_call(idx, op_digest)?;
                    let reason = format!(
                        "confined tool `{tool_name}` belongs to authorization domain `{tool_domain}`, incompatible with session domain `{}`",
                        self.authorization_domain
                    );
                    batch.deny_prepared_call(
                        idx,
                        non_empty_error_payload(403, "cross_domain_denied", &reason),
                    )?;
                    slots[idx].final_outcome = Some(ToolOutcome::Denied {
                        reason,
                        hard_denial: true,
                    });
                    self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                    continue;
                }
            }

            // 2a. Pre-approval immutable `Middleware::before_tool_authorize` proposals.
            let mut current_args = slots[idx].spec.arguments_json.clone();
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
                slots[idx].final_outcome = Some(ToolOutcome::Failed {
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
                slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                    slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                        summary: format!(
                            "Approve tool `{tool_name}` (call {})",
                            lcid.as_u64()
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
                            slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                            let approved_ctx = approval_context_from_binding(
                                &binding,
                                resolved_path.as_deref(),
                            );
                            let bound = match ApprovalBinding::mint(
                                self.approval_policy.channel_kind,
                                approved_ctx,
                            ) {
                                Ok(b) => b,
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
                                    slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                                Err(e) => return Err(RuntimeError::from(e)),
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
                                slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                let mutated_content_digest =
                    canonical_op_content_digest(&tool_name, &mutated_args);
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
                if let Err(_) = minted_binding.revalidate(&mutated_ctx) {
                    approval_invalidations += 1;
                    let rewrite_reason = post_approval_mutated_reason
                        .unwrap_or_else(|| "post-approval rewrite".to_owned());
                    let warn_msg = self.redact_str(&format!(
                        "approval invalidated for tool `{tool_name}` (call {}): arguments mutated after approval ({rewrite_reason})",
                        lcid.as_u64()
                    ));
                    let _ = self.event_tx.send(EngineEvent::Warning {
                        code: "approval_invalidated".to_owned(),
                        message: warn_msg.clone(),
                    });

                    if !self.approval_policy.reauthorize_on_invalidation {
                        batch.deny_prepared_call(
                            idx,
                            non_empty_error_payload(403, "approval_invalidated", &warn_msg),
                        )?;
                        slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                        slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                        slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                        summary: format!(
                            "Re-approve mutated arguments for tool `{tool_name}` (call {})",
                            lcid.as_u64()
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
                            slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                            slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                            let fresh_ctx = approval_context_from_binding(
                                &binding,
                                mutated_path.as_deref(),
                            );
                            let fresh_binding = match ApprovalBinding::mint(
                                self.approval_policy.channel_kind,
                                fresh_ctx,
                            ) {
                                Ok(b) => b,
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
                                    slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
                                    non_empty_error_payload(
                                        403,
                                        "reapproval_invalidated",
                                        &reason,
                                    ),
                                )?;
                                slots[idx].final_outcome = Some(ToolOutcome::Denied {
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
            let _sched_idx = scheduler.enqueue(batch.calls()[idx].logical_call_id, sched_class)?;
            sched_to_batch_idx.push(idx);

            slots[idx].spec.arguments_json = current_args;
            slots[idx].registered = Some(registered);
            slots[idx].approval_binding = Some(minted_binding);
            slots[idx].contract_binding = Some(contract_binding);
            slots[idx].resolved_path = final_resolved_path;
            slots[idx].granted_capabilities = final_effective_caps;
        }

        // 3. Durable Pre-Dispatch Commit (`Authorized -> DispatchCommitted` = `MayHaveDispatched`).
        for &b_idx in &sched_to_batch_idx {
            batch.commit_dispatch_call(b_idx)?;
            let lcid = slots[b_idx].spec.logical_call_id;
            let eid = slots[b_idx].effect_id;
            let tool_name = slots[b_idx].spec.tool_name.clone();

            let dispatch_entry = self.make_journal_entry(
                turn_id,
                Some(eid),
                Some(lcid),
                EffectLifecycleState::DispatchCommitted,
                json!({
                    "kind": "tool_call",
                    "tool_name": tool_name,
                    "provider_call_id": slots[b_idx].spec.provider_call_id.as_ref().map(|p| p.as_str()),
                    "arguments_json": slots[b_idx].spec.arguments_json,
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, dispatch_entry)
                .await?;
            self.observed_rev = new_rev;
            slots[b_idx].needs_terminal_journal = true;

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

        // 4. Concurrent Tool Execution Governed by REAL `oms_kernel::FrontierScheduler`.
        let mut join_set: JoinSet<(usize, usize, Result<ToolOutput, SdkError>)> = JoinSet::new();
        let mut published_emitted_count: usize = 0;

        // Flush any calls already terminal before dispatch (e.g. prefix denials/failures).
        let _ = batch.flush_canonical_publications();
        self.emit_newly_published_events(
            turn_id,
            &batch,
            &slots_to_metadata(&slots),
            &mut published_emitted_count,
        );

        while scheduler.classify_progress() != ProgressClassification::AllDone {
            // Launch ALL currently eligible operations concurrently!
            for s_idx in 0..scheduler.len() {
                if !scheduler.is_eligible(s_idx) {
                    continue;
                }
                let b_idx = sched_to_batch_idx[s_idx];
                scheduler.start_op(s_idx)?;

                let lcid = slots[b_idx].spec.logical_call_id;
                let eid = slots[b_idx].effect_id;
                let tool_name = slots[b_idx].spec.tool_name.clone();

                // Optional deterministic test hook right before broker pre-I/O revalidation!
                if let Some(ref hook) = self.pre_tool_io_hook {
                    hook(lcid);
                }

                // Broker Pre-I/O Revalidation (`B3`, `R13`, Scenario 10):
                // Revalidate live `(lease_epoch, policy_epoch, capability_epoch)` AND
                // `oms_kernel::ApprovalBinding::revalidate` BEFORE any external I/O!
                let live = self.epochs.current();
                let contract_binding = slots[b_idx]
                    .contract_binding
                    .clone()
                    .ok_or_else(|| RuntimeError::Internal("missing AuthorizationBinding".into()))?;
                let approval_binding = slots[b_idx]
                    .approval_binding
                    .ok_or_else(|| RuntimeError::Internal("missing ApprovalBinding".into()))?;

                let live_binding_snapshot = AuthorizationBinding {
                    finalized_op_digest: canonical_op_content_digest(
                        &tool_name,
                        &slots[b_idx].spec.arguments_json,
                    ),
                    lease_epoch: live.lease_epoch,
                    policy_epoch: live.policy_epoch,
                    capability_epoch: live.capability_epoch,
                    ..contract_binding.clone()
                };
                let live_ctx = approval_context_from_binding(
                    &live_binding_snapshot,
                    slots[b_idx].resolved_path.as_deref(),
                );

                let epoch_check = self.epochs.validate(
                    self.writer_lease_epoch,
                    contract_binding.policy_epoch,
                    contract_binding.capability_epoch,
                );
                let binding_check = approval_binding.revalidate(&live_ctx);

                if epoch_check.is_err() || binding_check.is_err() {
                    // Authoritative pre-I/O rejection: `DispatchCommitted -> Denied` (`ProvenNotStarted`)!
                    if epoch_check.is_err() {
                        broker_stale_epoch_rejections += 1;
                    }
                    if binding_check.is_err() {
                        approval_invalidations += 1;
                    }
                    let reason = match (epoch_check, binding_check) {
                        (Err(e), _) => format!("broker pre-I/O rejected stale epoch: {e}"),
                        (_, Err(e)) => format!("broker pre-I/O approval revalidation failed: {e:?}"),
                        _ => unreachable!(),
                    };
                    batch.reject_post_commit_call(
                        b_idx,
                        NonExecutionProof::ProvenNotStarted,
                        non_empty_error_payload(409, "broker_pre_io_rejected", &reason),
                    )?;
                    slots[b_idx].final_outcome = Some(ToolOutcome::Denied {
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
                let registered = slots[b_idx]
                    .registered
                    .clone()
                    .ok_or_else(|| RuntimeError::Internal("missing RegisteredTool".into()))?;
                let invocation = ToolInvocation {
                    logical_call_id: lcid,
                    tool_id: tool_name,
                    arguments_json: slots[b_idx].spec.arguments_json.clone(),
                    session_id: self.session_id,
                    branch_id: self.branch_id,
                    turn_id,
                    binding: Some(contract_binding),
                    granted_capabilities: slots[b_idx].granted_capabilities.clone(),
                };
                let host_caps = Arc::clone(&self.host_caps);
                let event_tx = self.event_tx.clone();
                let progress_redactor = self.redactor.clone();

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
                                cancel: CancelSignal::never(),
                            };
                            tool.execute(invocation, ctx).await
                        }
                        ToolBackend::ConfinedRpc(handle) => {
                            handle
                                .invoke_tool_with_events_redacted(
                                    invocation,
                                    Some(&event_tx),
                                    progress_redactor.as_ref(),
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
                                cancel: CancelSignal::never(),
                            };
                            wasm_tool.execute(invocation, ctx).await
                        }
                    };
                    (s_idx, b_idx, result)
                });
            }

            // Flush any newly-ready pre-I/O rejections.
            let _ = batch.flush_canonical_publications();
            self.emit_newly_published_events(
                turn_id,
                &batch,
                &slots_to_metadata(&slots),
                &mut published_emitted_count,
            );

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
                let lcid = slots[b_idx].spec.logical_call_id;
                let tool_name = slots[b_idx].spec.tool_name.clone();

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
                        slots[b_idx].final_outcome = Some(ToolOutcome::Completed { output });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Completed,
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
                        slots[b_idx].final_outcome = Some(ToolOutcome::OutcomeUnknown {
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
                        // Without verifiable non-execution proof -> conservatively `OutcomeUnknown` (`B1` rule 4)!
                        let msg = self.redact_str(&msg);
                        let _ = batch.resolve_cancel_ack_call(
                            b_idx,
                            NonExecutionProof::NoNonExecutionProof,
                            non_empty_error_payload(499, "cancelled_outcome_unknown", &msg),
                        )?;
                        slots[b_idx].final_outcome = Some(ToolOutcome::OutcomeUnknown {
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
                        slots[b_idx].final_outcome = Some(ToolOutcome::Failed {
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
                        slots[b_idx].final_outcome = Some(ToolOutcome::Failed {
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
                        slots[b_idx].final_outcome = Some(ToolOutcome::Failed {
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
                self.emit_newly_published_events(
                    turn_id,
                    &batch,
                    &slots_to_metadata(&slots),
                    &mut published_emitted_count,
                );
            }
        }

        // Final flush ensures all remaining calls (including all-denied batches) are Recorded!
        let _ = batch.flush_canonical_publications();
        self.emit_newly_published_events(
            turn_id,
            &batch,
            &slots_to_metadata(&slots),
            &mut published_emitted_count,
        );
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

        // 5. Persist terminal journal entries for every dispatched effect so `load_pending_dispatches`
        //    accurately sees every `effect_id` resolved (and stale writers fail closed here or at commit!).
        for (idx, slot) in slots.iter().enumerate() {
            if slot.needs_terminal_journal {
                let terminal_state = match slot.final_outcome.as_ref() {
                    Some(ToolOutcome::Completed { .. }) => EffectLifecycleState::Completed,
                    Some(ToolOutcome::Failed { .. }) => EffectLifecycleState::Failed,
                    Some(ToolOutcome::Denied { .. }) => EffectLifecycleState::Denied,
                    Some(ToolOutcome::Cancelled { .. }) => EffectLifecycleState::Cancelled,
                    Some(ToolOutcome::OutcomeUnknown { .. }) => EffectLifecycleState::OutcomeUnknown,
                    None => from_kernel_effect_state(batch.calls()[idx].state),
                };
                let term_entry = self.make_journal_entry(
                    turn_id,
                    Some(slot.effect_id),
                    Some(slot.spec.logical_call_id),
                    terminal_state,
                    json!({
                        "kind": "tool_terminal",
                        "tool_name": slot.spec.tool_name,
                        "state": terminal_state,
                    }),
                )?;
                let fence = self.storage_fence();
                let new_rev = self
                    .store
                    .append_journal_entry(&fence, term_entry)
                    .await?;
                self.observed_rev = new_rev;
            }
        }

        // 6. Build ordered Assistant `CanonicalMessage` (with kernel-assigned `LogicalCallId`s)
        //    and ordered Tool `CanonicalMessage` strictly from `batch.published_outcomes()`!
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

        // Adopt acknowledged contributions in kernel records.
        for (receipt, k_rec) in active_frozen_contributions.iter_mut() {
            k_rec.adopt_canonically()?;
            let mut adopted = receipt.clone();
            adopted.delivery_state = DeliveryState::CanonicallyAdopted;
            all_frozen_receipts.push(adopted);
        }
        active_frozen_contributions.clear();

        // Commit Assistant message atomically (also adopting all Acknowledged injection receipts!).
        let assistant_entry_id = self.allocate_entry_id()?;
        let assistant_msg = CanonicalMessage {
            entry_id: assistant_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id,
            role: MessageRole::Assistant,
            content: assistant_blocks,
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let assistant_retention = self.build_retention_records(assistant_entry_id, &assistant_msg)?;
        let assistant_journal = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "assistant_tool_call_turn_recorded",
                "entry_id": assistant_entry_id,
                "batch_id": batch_id.as_u64(),
            }),
        )?;
        let fence = self.storage_fence();
        let new_rev = self
            .store
            .commit_exchange_atomic(
                &fence,
                assistant_msg.clone(),
                assistant_journal,
                assistant_retention,
            )
            .await?;
        self.observed_rev = new_rev;
        self.last_entry_id = Some(assistant_entry_id);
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
                            "providerItemId": spec.provider_item_id.as_ref().map(|p| p.as_str()),
                        }),
                    )
                    .await;
                }
                _ => {}
            }
        }
        self.transcript.push(assistant_msg);

        // Build ToolResultBlocks strictly in `batch.published_outcomes()` canonical order!
        let mut ordered_results: Vec<ToolResultBlock> =
            Vec::with_capacity(batch.published_outcomes().len());
        let mut tool_content_blocks: Vec<ContentBlock> =
            Vec::with_capacity(batch.published_outcomes().len());

        for published in batch.published_outcomes() {
            let slot = &slots[published.canonical_index];
            let outcome = self.redact_tool_outcome(slot.final_outcome.clone().unwrap_or_else(|| {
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

        // Commit ordered Tool results + batch Recorded journal + Retention outbox atomically!
        let tool_entry_id = self.allocate_entry_id()?;
        let tool_msg = CanonicalMessage {
            entry_id: tool_entry_id,
            parent_entry_id: self.last_entry_id,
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
                "batch_id": batch_id.as_u64(),
                "entry_id": tool_entry_id,
                "published_count": ordered_results.len(),
            }),
        )?;
        let fence = self.storage_fence();
        let new_rev = self
            .store
            .commit_exchange_atomic(&fence, tool_msg.clone(), batch_journal, tool_retention)
            .await?;
        self.observed_rev = new_rev;
        self.last_entry_id = Some(tool_entry_id);
        for block in &ordered_results {
            let summary_text = match &block.outcome {
                ToolOutcome::Completed { output } => extract_text_from_blocks(&output.content_blocks),
                ToolOutcome::Failed { message, .. } => message.clone(),
                ToolOutcome::Denied { reason, .. } => reason.clone(),
                ToolOutcome::Cancelled { reason, .. } => reason.clone(),
                ToolOutcome::OutcomeUnknown { reason, .. } => reason.clone(),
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
                    "providerItemId": block.provider_item_id.as_ref().map(|p| p.as_str()),
                }),
            )
            .await;
        }
        self.transcript.push(tool_msg);

        // Best-effort delivery of enqueued retention records.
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
        let _ = self.event_tx.send(EngineEvent::ToolCallStatus {
            session_id: self.session_id,
            turn_id,
            logical_call_id,
            tool_name: tool_name.to_owned(),
            state,
        });
    }

    fn emit_newly_published_events(
        &self,
        turn_id: TurnId,
        batch: &TurnBatch,
        meta: &[SlotPublishMeta],
        emitted_count: &mut usize,
    ) {
        let published = batch.published_outcomes();
        while *emitted_count < published.len() {
            let item = published[*emitted_count];
            let slot_meta = &meta[item.canonical_index];
            let outcome = self.redact_tool_outcome(slot_meta.outcome.clone().unwrap_or_else(|| {
                ToolOutcome::OutcomeUnknown {
                    reason: "outcome unavailable at publication".to_owned(),
                    last_observed_state: EffectLifecycleState::Recorded,
                }
            }));
            let result = ToolResultBlock {
                logical_call_id: from_kernel_logical_call_id(item.logical_call_id),
                provider_call_id: slot_meta.provider_call_id.clone(),
                provider_item_id: slot_meta.provider_item_id.clone(),
                tool_name: slot_meta.tool_name.clone(),
                outcome,
            };
            let _ = self.event_tx.send(EngineEvent::ToolCallFinished {
                session_id: self.session_id,
                turn_id,
                result,
            });
            *emitted_count += 1;
        }
    }

    fn redact_str(&self, text: &str) -> String {
        let Some(ref redactor) = self.redactor else {
            return text.to_owned();
        };
        let safe = redactor.redact_bytes(text.as_bytes());
        String::from_utf8_lossy(&safe).into_owned()
    }

    fn redact_tool_outcome(&self, outcome: ToolOutcome) -> ToolOutcome {
        if self.redactor.is_none() {
            return outcome;
        }
        match outcome {
            ToolOutcome::Completed { mut output } => {
                output.content_blocks = self.redact_content_blocks(output.content_blocks);
                output.details_json = self.redact_json_value(output.details_json);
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

    async fn emit_trajectory_event(
        &self,
        turn_id: Option<TurnId>,
        category: &str,
        payload: Value,
    ) {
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
            let _ = tokio::time::timeout(Duration::from_millis(25), obs.observe(event.clone())).await;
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
                other => other,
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

struct SlotPublishMeta {
    tool_name: String,
    provider_call_id: Option<oms_contracts::ProviderCallId>,
    provider_item_id: Option<oms_contracts::ProviderItemId>,
    outcome: Option<ToolOutcome>,
}

fn slots_to_metadata<T>(slots: &[T]) -> Vec<SlotPublishMeta>
where
    T: HasPublishMeta,
{
    slots.iter().map(HasPublishMeta::publish_meta).collect()
}

trait HasPublishMeta {
    fn publish_meta(&self) -> SlotPublishMeta;
}

// Local helper wrapper for `SlotPublishMeta` construction inside `execute_tool_batch`.
struct BroadcastProgressSink {
    event_tx: broadcast::Sender<EngineEvent>,
    redactor: Option<StreamingLiteralRedactor>,
}

#[async_trait]
impl ProgressSink for BroadcastProgressSink {
    async fn report(&self, mut update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        if let Some(ref redactor) = self.redactor {
            let safe = redactor.redact_bytes(update.message.as_bytes());
            update.message = String::from_utf8_lossy(&safe).into_owned();
        }
        let _ = self.event_tx.send(EngineEvent::ToolProgress(update));
        Ok(())
    }
}

fn redact_json_value_recursive(value: Value, redactor: &StreamingLiteralRedactor) -> Value {
    match value {
        Value::String(s) => {
            let safe = redactor.redact_bytes(s.as_bytes());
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
            for (k, v) in map {
                let safe_k = redactor.redact_bytes(k.as_bytes());
                let clean_k = String::from_utf8_lossy(&safe_k).into_owned();
                out.insert(clean_k, redact_json_value_recursive(v, redactor));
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
                        if let Ok(prefix) = std::str::from_utf8(&self.utf8_tail[..valid_up_to]) {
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

    if let Some(h) = arg_root_handle {
        if !handles.contains(&h) {
            handles.push(h);
        }
    }

    handles.sort();
    handles.dedup();
    (handles, arg_path, effective_caps)
}

fn canonicalize_restricted_path(raw: &str) -> Option<RelativeResourcePath> {
    if raw.bytes().any(|b| b == 0) || raw.starts_with('/') || raw.contains('\\') {
        return None;
    }
    if raw.as_bytes().get(1) == Some(&b':') && raw.as_bytes()[0].is_ascii_alphabetic() {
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
        Some(p) => match canonicalize_restricted_path(p) {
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
            let t = target.as_str();
            let r = norm_restricted.as_str();
            if r.is_empty() || t == r || t.starts_with(&format!("{r}/")) {
                return true;
            }
        }
        for h in handles {
            if h.as_str() == restricted {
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
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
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

// Keep `CallSlot` module-private so `HasPublishMeta` can be implemented cleanly.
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

impl HasPublishMeta for BatchCallSlot {
    fn publish_meta(&self) -> SlotPublishMeta {
        SlotPublishMeta {
            tool_name: self.spec.tool_name.clone(),
            provider_call_id: self.spec.provider_call_id.clone(),
            provider_item_id: self.spec.provider_item_id.clone(),
            outcome: self.final_outcome.clone(),
        }
    }
}
