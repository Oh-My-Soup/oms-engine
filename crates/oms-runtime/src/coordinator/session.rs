//! The coordinator itself: its state, accessors, ID counters, fence and commits.

use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use oms_contracts::{
    AuthorizationDomain, BatchId, BranchId, CanonicalMessage, CapabilitySpec, Continuation,
    EffectId, EffectLifecycleState, EngineEvent, EngineId, ExecutionContextScope, JournalEntry,
    LeaseEpoch, LogicalCallId, MessageRole, ModelRequestOptions, ReplayAttachment, RunId,
    SessionHeader, SessionId, StorageFence, TokenUsage, TurnId,
};
use oms_kernel::{
    AuthorityLayers, ContributionIdAllocator, KernelError,
    LogicalCallIdAllocator as KernelLogicalCallIdAllocator, NativeCorrelationPolicy,
};
use oms_memory_local::{LocalMemorySystem, PromptPlanner};
use oms_sdk::{
    HostCapProxy, MemorySystem, Middleware, Provider, TrajectoryObserver, TrustedApprovalChannel,
};
use oms_security_runtime::{LiveEpochFence, StreamingLiteralRedactor};
use oms_storage_sqlite::{GroupedExchangeCommit, SessionIdCounters, SqliteSessionStore};
use serde_json::Value;
use tokio::sync::broadcast;

use super::{
    approval::ApprovalPolicyConfig,
    builder::{PreToolIoHook, SessionCoordinatorBuilder, SessionCoordinatorConfig},
    compaction::{CompactionPolicyConfig, ConfiguredCompactionSummarizer, HandoffCompactionHook},
    contribution_blobs::ContributionBlobLoader,
    daemon_lease::DaemonSessionLease,
    events::ObserverLosses,
    late_evidence::LateEvidence,
    recovery::StaleMoveForkOrigin,
    request_plan::project_message,
    retention::RetentionWorker,
    retry_fallback::RetryFallbackChain,
    session_approvals::SessionApprovalMemory,
    speculative_compaction::IdleCompactionGate,
    turn_recovery::TurnRecoveryPolicy,
};
use crate::{
    error::{CrashFaultPoint, RuntimeError},
    kernel_bridge::content_digest_from_json,
    tool_host::ToolRegistry,
    xdev::LazyToolCatalog,
};

/// The `(run_id, turn_id)` that a coordinator is executing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveRunHandle {
    pub run_id: RunId,
    pub turn_id: TurnId,
}

/// Frontends see a run until this is dropped, which also happens if the caller drops the run.
pub(super) struct ShownRun {
    slot: Arc<Mutex<Option<ActiveRunHandle>>>,
}

impl Drop for ShownRun {
    fn drop(&mut self) {
        *self.slot.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// Whether the user message of the latest run is part of the stored transcript.
///
/// A frontend that put a steering note into the message may send the note again only if the message
/// was not committed (RFC-0001 §3.2 `queue`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserMessageState {
    /// The run ended before the message was stored.
    NotCommitted,
    /// The message is in the transcript, also if the run failed later.
    Committed,
    /// The storage did not report whether the message was stored.
    Unknown,
}

/// Single serialized mutation authority governing one active OMS v2 session.
///
/// All state transitions flow through the Verus-verified `oms-kernel` reducer
/// (`TurnBatch`, `FrontierScheduler`, `AuthorityLayers`, `ApprovalBinding`,
/// `ContributionRecord`), while external tool I/O executes concurrently in Tokio tasks
/// outside the reducer.
pub struct SessionCoordinator {
    pub(super) engine_id: EngineId,
    pub(super) session_id: SessionId,
    pub(super) branch_id: BranchId,
    pub(super) context_scope: ExecutionContextScope,
    pub(super) authorization_domain: AuthorizationDomain,
    pub(super) model: String,
    pub(super) system_instructions: String,
    pub(super) prompt_budget_bytes: usize,
    pub(super) max_turn_steps: usize,
    pub(super) native_correlation_policy: NativeCorrelationPolicy,

    pub(super) store: SqliteSessionStore,
    pub(super) epochs: LiveEpochFence,
    pub(super) writer_lease_epoch: LeaseEpoch,
    pub(super) observed_rev: u64,
    pub(super) daemon_lease: Option<DaemonSessionLease>,

    pub(super) memory: Option<Arc<dyn MemorySystem>>,
    pub(super) local_memory: Option<Arc<LocalMemorySystem>>,
    pub(super) contribution_loader: Option<Arc<dyn ContributionBlobLoader>>,
    pub(super) planner: PromptPlanner,
    pub(super) provider: Arc<dyn Provider>,
    pub(super) provider_capabilities: Vec<CapabilitySpec>,
    pub(super) model_request_options: ModelRequestOptions,
    pub(super) middlewares: Vec<Arc<dyn Middleware>>,
    pub(super) post_approval_middlewares: Vec<Arc<dyn Middleware>>,
    pub(super) observers: Vec<Arc<dyn TrajectoryObserver>>,
    pub(super) approval_channel: Arc<dyn TrustedApprovalChannel>,
    pub(super) authority_layers: AuthorityLayers,
    pub(super) approval_policy: ApprovalPolicyConfig,
    pub(super) redactor: Option<StreamingLiteralRedactor>,
    pub(super) event_tx: broadcast::Sender<EngineEvent>,
    pub(super) tools: ToolRegistry,
    pub(super) lazy_tool_catalog: Option<LazyToolCatalog>,
    pub(super) forced_fork_origin: Option<StaleMoveForkOrigin>,
    pub(super) host_caps: Arc<dyn HostCapProxy>,
    pub(super) compaction_policy: CompactionPolicyConfig,
    pub(super) compaction_summarizer: Option<ConfiguredCompactionSummarizer>,
    /// Billed by compaction summaries since the latest turn started, also by those that failed.
    pub(super) summary_usage: TokenUsage,
    pub(super) handoff_compaction_hook: Option<Arc<dyn HandoffCompactionHook>>,
    pub(super) retry_fallback_chain: RetryFallbackChain,
    pub(super) turn_recovery_policy: TurnRecoveryPolicy,
    pub(super) idle_compaction_gate: Option<IdleCompactionGate>,
    pub(super) session_approvals: SessionApprovalMemory,
    pub(super) context_reset_after_entry_id: u64,

    pub(super) continuation: Option<Continuation>,
    pub(super) replay_attachments: Vec<ReplayAttachment>,
    pub(super) crash_hook: Option<CrashFaultPoint>,
    pub(super) pre_tool_io_hook: Option<PreToolIoHook>,
    pub(super) revoked_scopes: Vec<ExecutionContextScope>,
    /// Strictly post-erasure millisecond floor so exchanges created immediately after
    /// `erase_memory_scope` within the same wall-clock millisecond sort strictly after `erased_at`.
    pub(super) post_erasure_timestamp_floor_ms: u64,

    pub(super) transcript: Vec<CanonicalMessage>,
    pub(super) active_compacted_transcript: Option<Vec<CanonicalMessage>>,
    pub(super) session_start_memory_retrieved: bool,
    /// Whether every run queries the memory, and not only the first one of the session.
    pub(super) retrieve_memory_every_run: bool,
    pub(super) historical_middleware_injection_ids: BTreeSet<String>,
    pub(super) active_run: Arc<Mutex<Option<ActiveRunHandle>>>,
    pub(super) user_message_state: UserMessageState,
    /// Set while the state here can lag behind the storage: a commit whose answer is not known, a
    /// provider call without a terminal state, or a response that is not in the transcript.
    pub(super) needs_reconciliation: bool,
    pub(super) observer_losses: Mutex<ObserverLosses>,
    pub(super) retention: RetentionWorker,
    pub(super) late_evidence: LateEvidence,

    pub(super) next_run_id: RunId,
    pub(super) next_turn_id: TurnId,
    pub(super) next_attempt_id: oms_contracts::AttemptId,
    pub(super) next_batch_id: BatchId,
    pub(super) next_effect_id: EffectId,
    pub(super) logical_call_id_alloc: KernelLogicalCallIdAllocator,
    pub(super) contribution_id_alloc: ContributionIdAllocator,
    pub(super) next_entry_id: u64,
    pub(super) last_entry_id: Option<u64>,
    pub(super) next_journal_seq: u64,
    pub(super) next_trajectory_event_id: AtomicU64,
}

impl SessionCoordinator {
    /// Explicitly release any active `oms-daemon` session lease held by this coordinator and
    /// stop its background heartbeat task.
    pub async fn release_daemon_lease(&mut self) -> Result<(), RuntimeError> {
        if let Some(lease) = self.daemon_lease.take() {
            lease.release().await?;
        }
        Ok(())
    }

    /// Wall-clock unix millisecond timestamp clamped above any prior in-session memory erasure
    /// floor so rapid post-erasure turns never collide with `erased_at` in the same millisecond.
    pub(super) fn current_timestamp_unix_ms(&self) -> u64 {
        now_unix_ms().max(self.post_erasure_timestamp_floor_ms)
    }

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

    /// Optional [`LazyToolCatalog`] mounted for `xd://` lazy tool resolution in this session.
    pub const fn lazy_tool_catalog(&self) -> Option<&LazyToolCatalog> {
        self.lazy_tool_catalog.as_ref()
    }

    /// If recovering a moved session triggered an automatic forced fork, returns metadata
    /// identifying the original moved session and destination label.
    pub const fn forced_fork_origin(&self) -> Option<&StaleMoveForkOrigin> {
        self.forced_fork_origin.as_ref()
    }

    /// Top-level eager tool descriptors advertised in [`oms_contracts::ProviderRequestPlan::tools`].
    ///
    /// Tools mounted as [`oms_contracts::MountMode::LazyXdev`] stay omitted from eager schemas
    /// and are resolved on demand through [`crate::xdev::XdevDispatcher`].
    pub(super) fn provider_tool_descriptors(&self) -> Vec<oms_contracts::ToolDescriptor> {
        self.tools.eager_descriptors()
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

    /// The transcript as the last [`Self::compact_session`] left it, with the messages since then.
    pub fn active_compacted_transcript(&self) -> Option<&[CanonicalMessage]> {
        self.active_compacted_transcript.as_deref()
    }

    /// The run that is executing, if there is one.
    pub fn active_run(&self) -> Option<ActiveRunHandle> {
        *self
            .active_run
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Shared slot with the value of [`Self::active_run`].
    ///
    /// Frontends such as ACP/TUI can read it while a run borrows the coordinator.
    pub fn active_run_tracker(&self) -> Arc<Mutex<Option<ActiveRunHandle>>> {
        Arc::clone(&self.active_run)
    }

    /// Whether the user message of the latest [`Self::run_turn`] was committed. It is reset when a
    /// run starts.
    pub fn last_user_message_state(&self) -> UserMessageState {
        self.user_message_state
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

    /// Borrow the active [`RetryFallbackChain`].
    pub const fn retry_fallback_chain(&self) -> &RetryFallbackChain {
        &self.retry_fallback_chain
    }

    /// Replace the active [`RetryFallbackChain`] for subsequent turns.
    pub fn set_retry_fallback_chain(&mut self, chain: RetryFallbackChain) {
        self.retry_fallback_chain = chain;
    }

    /// Borrow the active [`ModelRequestOptions`] bound into sealed request envelopes.
    pub const fn model_request_options(&self) -> &ModelRequestOptions {
        &self.model_request_options
    }

    /// Replace the active [`ModelRequestOptions`] after validating them fail-closed.
    pub fn set_model_request_options(
        &mut self,
        options: ModelRequestOptions,
    ) -> Result<(), RuntimeError> {
        options.validate()?;
        self.model_request_options = options;
        Ok(())
    }

    /// Borrow all configured [`TrajectoryObserver`]s attached to this coordinator.
    pub fn observers(&self) -> &[Arc<dyn TrajectoryObserver>] {
        &self.observers
    }

    /// Show a new run to frontends until the returned guard is dropped.
    pub(super) fn show_active_run(&self, handle: ActiveRunHandle) -> ShownRun {
        self.set_active_run(handle);
        ShownRun {
            slot: Arc::clone(&self.active_run),
        }
    }

    pub(super) fn set_active_run(&self, handle: ActiveRunHandle) {
        *self
            .active_run
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(handle);
    }

    pub(super) fn current_id_counters(&self) -> SessionIdCounters {
        SessionIdCounters {
            next_run_id: self.next_run_id.as_u64(),
            next_attempt_id: self.next_attempt_id.as_u64(),
            next_batch_id: self.next_batch_id.as_u64(),
            next_trajectory_seq: self.next_trajectory_event_id.load(Ordering::Acquire).max(1),
            next_turn_id: self.next_turn_id.as_u64(),
            next_effect_id: self.next_effect_id.as_u64(),
            next_logical_call_id: self.logical_call_id_alloc.peek_next().as_u64(),
        }
    }

    /// Fail with [`RuntimeError::CrashInjected`] if a test asked for a crash at `point`.
    pub(super) fn crash_at(&self, point: CrashFaultPoint) -> Result<(), RuntimeError> {
        if self.crash_hook == Some(point) {
            return Err(RuntimeError::CrashInjected(point));
        }
        Ok(())
    }

    pub(super) async fn commit_grouped_exchange_atomic_async(
        &self,
        commit: GroupedExchangeCommit,
    ) -> Result<u64, RuntimeError> {
        let adopts_exchange = commit
            .canonical_messages
            .iter()
            .any(|message| message.role == MessageRole::Assistant);
        if adopts_exchange {
            self.crash_at(CrashFaultPoint::BeforeExchangeCommit)?;
        }
        let store = self.store.clone();
        let res = tokio::task::spawn_blocking(move || store.commit_grouped_exchange_atomic(commit))
            .await
            .map_err(|error| {
                RuntimeError::Internal(format!("storage grouped commit task failed: {error}"))
            })?;
        let new_rev = res.map_err(RuntimeError::from)?;
        if adopts_exchange {
            self.crash_at(CrashFaultPoint::AfterExchangeCommit)?;
        }
        Ok(new_rev)
    }

    /// The attachments whose payload is stored in this session. The others are replayed only while
    /// this process lives, for example because the provider keeps payloads in memory.
    pub(super) fn storable_replay_attachments(
        &self,
        attachments: &[ReplayAttachment],
    ) -> Vec<ReplayAttachment> {
        attachments
            .iter()
            .filter(|attachment| {
                self.store
                    .has_replay_payload(self.session_id, &attachment.payload_ref)
                    .unwrap_or(false)
            })
            .cloned()
            .collect()
    }

    pub(super) async fn persist_id_counters_best_effort(&self) {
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

    pub(super) fn push_transcript_message(&mut self, msg: CanonicalMessage) {
        if let Some(ref mut overlay) = self.active_compacted_transcript {
            overlay.push(msg.clone());
        }
        self.transcript.push(msg);
    }

    /// Build the read-only transcript projection sent in [`ProviderRequestPlan::messages`].
    ///
    /// Uses `active_compacted_transcript` when compaction is active, and strips
    /// inline `injection_receipts` on projected `Assistant` copies (leaving SQLite and
    /// `self.transcript` intact!) because assistant message text does NOT embed frozen
    /// contribution bytes — providers resolve contributions authoritatively via
    /// `ProviderRequestPlan::rendered_contributions`.
    ///
    /// [`ProviderRequestPlan::messages`]: oms_contracts::ProviderRequestPlan::messages
    pub(super) fn project_messages_for_provider(&self) -> Vec<CanonicalMessage> {
        let base = self.active_history_messages();
        base.iter().map(project_message).collect()
    }

    pub(super) fn storage_fence(&self) -> StorageFence {
        StorageFence {
            session_id: self.session_id,
            branch_id: self.branch_id,
            writer_id: self.engine_id,
            expected_rev: self.observed_rev,
            expected_lease_epoch: self.writer_lease_epoch,
        }
    }

    pub(super) fn make_journal_entry(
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

    pub(super) fn allocate_run_id(&mut self) -> Result<RunId, RuntimeError> {
        let id = self.next_run_id;
        self.next_run_id = id.checked_next()?;
        Ok(id)
    }

    pub(super) fn allocate_turn_id(&mut self) -> Result<TurnId, RuntimeError> {
        let id = self.next_turn_id;
        self.next_turn_id = id.checked_next()?;
        Ok(id)
    }

    pub(super) fn allocate_attempt_id(&mut self) -> Result<oms_contracts::AttemptId, RuntimeError> {
        let id = self.next_attempt_id;
        self.next_attempt_id = id.checked_next()?;
        Ok(id)
    }

    pub(super) fn allocate_batch_id(&mut self) -> Result<BatchId, RuntimeError> {
        let id = self.next_batch_id;
        self.next_batch_id = id.checked_next()?;
        Ok(id)
    }

    pub(super) fn allocate_effect_id(&mut self) -> Result<EffectId, RuntimeError> {
        let id = self.next_effect_id;
        self.next_effect_id = id.checked_next()?;
        Ok(id)
    }

    pub(super) fn allocate_entry_id(&mut self) -> Result<u64, RuntimeError> {
        let id = self.next_entry_id;
        self.next_entry_id = id
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        Ok(id)
    }

    /// Advance the prompt planner cache epoch after a compaction, rewind, or context reset.
    pub(super) fn bump_planner_cache_epoch(&mut self) -> Result<(), RuntimeError> {
        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);
        Ok(())
    }
}

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
