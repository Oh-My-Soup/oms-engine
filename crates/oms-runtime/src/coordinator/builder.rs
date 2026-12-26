//! Configuration of a session, and the start of a new one.

use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{Arc, atomic::AtomicU64},
};

use oms_contracts::{
    AuthorizationDomain, BatchId, BranchId, CapabilitySpec, EffectId, EngineEvent, EngineId,
    ExecutionContextScope, LogicalCallId, ModelRequestOptions, RunId, SESSION_SCHEMA_VERSION,
    SessionHeader, SessionId, TokenUsage, TurnId,
};
use oms_kernel::{
    AuthorityLayers, ContributionIdAllocator,
    LogicalCallIdAllocator as KernelLogicalCallIdAllocator, NativeCorrelationPolicy,
};
use oms_memory_local::{LocalMemorySystem, PromptPlanner};
use oms_sdk::{
    HostCapProxy, MemorySystem, Middleware, Provider, TrajectoryObserver, TrustedApprovalChannel,
};
use oms_security_runtime::{ConfinedFsCapBroker, LiveEpochFence, StreamingLiteralRedactor};
use oms_storage_sqlite::{SessionIdCounters, SqliteSessionStore};
use semver::Version;
use tokio::sync::broadcast;

use super::{
    approval::{ApprovalPolicyConfig, DenyAllApprovalChannel},
    compaction::{
        CompactionPolicyConfig, CompactionSummarizer, ConfiguredCompactionSummarizer,
        HandoffCompactionHook, ProviderCompactionStrategy, ProviderCompactionSummarizer,
    },
    contribution_blobs::ContributionBlobLoader,
    daemon_lease::{DEFAULT_DAEMON_LEASE_TTL_MS, DaemonSessionLease},
    events::{ObserverLosses, publish_event},
    late_evidence::LateEvidence,
    retention::RetentionWorker,
    retry_fallback::{FallbackTarget, RetryFallbackChain},
    session::{SessionCoordinator, UserMessageState, now_unix_ms},
    session_approvals::SessionApprovalMemory,
    speculative_compaction::IdleCompactionGate,
    turn_recovery::TurnRecoveryPolicy,
};
use crate::{
    error::{CrashFaultPoint, RuntimeError},
    kernel_bridge::unbounded_authority_layers,
    tool_host::ToolRegistry,
    xdev::LazyToolCatalog,
};

/// Default prompt byte budget for [`PromptPlanner::plan`].
const DEFAULT_PROMPT_BUDGET_BYTES: usize = 256 * 1024;

/// Default maximum multi-turn provider/tool loop steps per [`SessionCoordinator::run_turn`].
const DEFAULT_MAX_TURN_STEPS: usize = 16;

/// Default broadcast channel capacity for public [`EngineEvent`] subscribers.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Optional deterministic test hook invoked immediately after durable `DispatchCommitted`
/// and immediately before broker pre-I/O revalidation (e.g. for Scenario 10 lease takeover tests).
pub type PreToolIoHook = Arc<dyn Fn(LogicalCallId) + Send + Sync>;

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

/// Deferred configuration for [`SessionCoordinatorBuilder::with_provider_compaction_summarizer`]
/// materialized inside `into_coordinator` so call order relative to `.with_redactor(...)` and
/// `.with_provider_capabilities(...)` never drops security controls.
struct DeferredProviderSummarizer {
    target: Option<FallbackTarget>,
    model_override: Option<String>,
}

/// Fluent builder for constructing or recovering a [`SessionCoordinator`].
pub struct SessionCoordinatorBuilder {
    pub(super) config: SessionCoordinatorConfig,
    pub(super) store: SqliteSessionStore,
    provider: Arc<dyn Provider>,
    provider_capabilities: Vec<CapabilitySpec>,
    model_request_options: ModelRequestOptions,
    pub(super) epochs: LiveEpochFence,
    pub(super) daemon_socket: Option<PathBuf>,
    pub(super) daemon_lease_data_dir: Option<PathBuf>,
    pub(super) daemon_lease_ttl_ms: u64,
    memory: Option<Arc<dyn MemorySystem>>,
    local_memory: Option<Arc<LocalMemorySystem>>,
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
    lazy_tool_catalog: Option<LazyToolCatalog>,
    host_caps: Option<Arc<dyn HostCapProxy>>,
    compaction_policy: CompactionPolicyConfig,
    compaction_summarizer: Option<ConfiguredCompactionSummarizer>,
    provider_compaction_summarizer: Option<DeferredProviderSummarizer>,
    handoff_compaction_hook: Option<Arc<dyn HandoffCompactionHook>>,
    retry_fallback_chain: RetryFallbackChain,
    turn_recovery_policy: TurnRecoveryPolicy,
    idle_compaction_gate: Option<IdleCompactionGate>,
    crash_hook: Option<CrashFaultPoint>,
    pre_tool_io_hook: Option<PreToolIoHook>,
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
            provider_capabilities: Vec::new(),
            model_request_options: ModelRequestOptions::default(),
            epochs: LiveEpochFence::initial(),
            daemon_socket: None,
            daemon_lease_data_dir: None,
            daemon_lease_ttl_ms: DEFAULT_DAEMON_LEASE_TTL_MS,
            memory: None,
            local_memory: None,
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
            lazy_tool_catalog: None,
            host_caps: None,
            compaction_policy: CompactionPolicyConfig::default(),
            compaction_summarizer: None,
            provider_compaction_summarizer: None,
            handoff_compaction_hook: None,
            retry_fallback_chain: RetryFallbackChain::default(),
            turn_recovery_policy: TurnRecoveryPolicy::default(),
            idle_compaction_gate: None,
            crash_hook: None,
            pre_tool_io_hook: None,
        }
    }

    /// Declare which origin the provider connects to and which secret it uses, from the trusted
    /// provider configuration. The kernel checks these before every request.
    ///
    /// Only `NetworkConnect` and `SecretUse` are admitted. With an empty list only the plan and
    /// the epochs of a request are checked. With any other list, fallback targets and summarizers
    /// with a provider of their own must declare their capabilities too, or their requests fail
    /// with [`RuntimeError::CapabilityDenied`].
    pub fn with_provider_capabilities(mut self, capabilities: Vec<CapabilitySpec>) -> Self {
        self.provider_capabilities = capabilities;
        self
    }

    pub fn with_epochs(mut self, epochs: LiveEpochFence) -> Self {
        self.epochs = epochs;
        self
    }

    /// Claim and heartbeat an exclusive `session:<id>` lease against a live `oms-daemon` socket
    /// when creating or recovering the session so storage GC observes the active session (`R14`).
    pub fn with_daemon_socket(mut self, socket: impl Into<PathBuf>) -> Self {
        self.daemon_socket = Some(socket.into());
        self
    }

    /// Scope the `oms-daemon` session lease claimed via [`Self::with_daemon_socket`] to `data_dir`
    /// so independent profiles starting at `SessionId(1)` do not collide.
    pub fn with_daemon_lease_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.daemon_lease_data_dir = Some(data_dir.into());
        self
    }

    /// Override the TTL (in milliseconds) requested when claiming a session lease from
    /// `oms-daemon` via [`Self::with_daemon_socket`].
    pub const fn with_daemon_lease_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.daemon_lease_ttl_ms = ttl_ms;
        self
    }

    pub fn with_memory(
        mut self,
        memory: Arc<dyn MemorySystem>,
        loader: Option<Arc<dyn ContributionBlobLoader>>,
    ) -> Self {
        self.memory = Some(memory);
        self.local_memory = None;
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
        let mem: Arc<dyn MemorySystem> = Arc::clone(&memory) as Arc<dyn MemorySystem>;
        self.memory = Some(mem);
        self.local_memory = Some(memory);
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
    ///
    /// [`TrajectoryEvent`]: oms_contracts::TrajectoryEvent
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

    /// Attach a [`LazyToolCatalog`] for on-demand `xd://` lazy tool resolution while preserving
    /// full runtime approval and capability admission (`R13`).
    pub fn with_lazy_tool_catalog(mut self, catalog: LazyToolCatalog) -> Self {
        self.lazy_tool_catalog = Some(catalog);
        self
    }

    pub fn with_host_caps(mut self, host_caps: Arc<dyn HostCapProxy>) -> Self {
        self.host_caps = Some(host_caps);
        self
    }

    /// Configure automatic, mid-turn tool-loop, manual-below-hysteresis, and overflow-recovery
    /// compaction policy, failing closed if the configuration is invalid.
    pub fn with_compaction_policy(
        mut self,
        policy: CompactionPolicyConfig,
    ) -> Result<Self, RuntimeError> {
        policy.validate()?;
        self.compaction_policy = policy;
        Ok(self)
    }

    /// Configure a custom local/offline [`CompactionSummarizer`] (such as
    /// [`crate::LocalHandoffSummarizer`]).
    pub fn with_compaction_summarizer(mut self, summarizer: Arc<dyn CompactionSummarizer>) -> Self {
        self.compaction_summarizer = Some(ConfiguredCompactionSummarizer::Local(summarizer));
        self.provider_compaction_summarizer = None;
        self
    }

    /// Configure a custom [`ProviderCompactionStrategy`] (such as
    /// [`ProviderCompactionSummarizer`]) whose outbound requests are sealed, authorized,
    /// journaled, cancelled, timed out, and metered by [`SessionCoordinator`].
    pub fn with_provider_compaction_strategy(
        mut self,
        strategy: Arc<dyn ProviderCompactionStrategy>,
    ) -> Self {
        self.compaction_summarizer = Some(ConfiguredCompactionSummarizer::Provider(strategy));
        self.provider_compaction_summarizer = None;
        self
    }

    /// Convenience helper wiring a [`ProviderCompactionSummarizer`] backed by an explicit
    /// [`FallbackTarget`] (carrying provider, model, and admission capabilities together) or by
    /// the session's primary provider (`target == None`), with automatic secret redaction and
    /// provider capability propagation resolved at coordinator build time regardless of builder
    /// method ordering.
    pub fn with_provider_compaction_summarizer(
        mut self,
        target: Option<FallbackTarget>,
        model_override: Option<String>,
    ) -> Self {
        self.compaction_summarizer = None;
        self.provider_compaction_summarizer = Some(DeferredProviderSummarizer {
            target,
            model_override,
        });
        self
    }

    /// Configure validated [`ModelRequestOptions`] bound into `plan_digest` via
    /// [`super::request_plan::seal_envelope`] and forwarded to
    /// [`Provider::stream_turn_with_options`].
    pub fn with_model_request_options(
        mut self,
        options: ModelRequestOptions,
    ) -> Result<Self, RuntimeError> {
        options.validate()?;
        self.model_request_options = options;
        Ok(self)
    }

    /// Attach a [`HandoffCompactionHook`] evaluated before committing compaction/handoff epochs.
    pub fn with_handoff_compaction_hook(mut self, hook: Arc<dyn HandoffCompactionHook>) -> Self {
        self.handoff_compaction_hook = Some(hook);
        self
    }

    /// Configure the Verus-verified [`oms_kernel::RetryController`]-backed [`RetryFallbackChain`]
    /// for bounded pre-delta retries and ordered model/provider fallbacks.
    pub fn with_retry_fallback_chain(mut self, chain: RetryFallbackChain) -> Self {
        self.retry_fallback_chain = chain;
        self
    }

    /// Configure [`TurnRecoveryPolicy`] governing stream healing, thinking-loop interruption,
    /// stream-stall timeouts, and bounded recovery nudges.
    pub fn with_turn_recovery_policy(mut self, policy: TurnRecoveryPolicy) -> Self {
        self.turn_recovery_policy = policy;
        self
    }

    /// Configure an optional warm-prefix [`IdleCompactionGate`] for idle compaction eligibility.
    pub fn with_idle_compaction_gate(mut self, gate: IdleCompactionGate) -> Self {
        self.idle_compaction_gate = Some(gate);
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

    /// Create a brand-new durable session in SQLite WAL and return a ready [`SessionCoordinator`].
    pub async fn create_session(self) -> Result<SessionCoordinator, RuntimeError> {
        let daemon_lease = if let Some(sock) = &self.daemon_socket {
            let lease = DaemonSessionLease::acquire(
                sock,
                self.daemon_lease_data_dir.as_deref(),
                self.config.session_id,
                self.config.engine_id,
                self.daemon_lease_ttl_ms,
                false,
            )
            .await?;
            self.epochs.advance_lease(lease.lease_epoch());
            Some(lease)
        } else {
            None
        };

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

        let created = match self
            .store
            .create_session(header, self.config.engine_id, initial_lease)
        {
            Ok(created) => created,
            Err(error) => {
                if let Some(lease) = daemon_lease {
                    let _released = lease.release().await;
                }
                return Err(error.into());
            }
        };
        let id_counters = match self.store.load_session_id_counters(self.config.session_id) {
            Ok(counters) => counters,
            Err(error) => {
                if let Some(lease) = daemon_lease {
                    let _released = lease.release().await;
                }
                return Err(error.into());
            }
        };

        let coordinator = self.into_coordinator(&created, &id_counters, daemon_lease);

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

    /// Build the coordinator that holds the lease in `header`, with a session that has no
    /// transcript or journal yet. Recovery replaces those parts.
    pub(super) fn into_coordinator(
        self,
        header: &SessionHeader,
        id_counters: &SessionIdCounters,
        daemon_lease: Option<DaemonSessionLease>,
    ) -> SessionCoordinator {
        let event_tx = self
            .event_tx
            .unwrap_or_else(|| broadcast::channel(DEFAULT_EVENT_CHANNEL_CAPACITY).0);
        let host_caps = self.host_caps.unwrap_or_else(|| {
            Arc::new(ConfinedFsCapBroker::new(self.epochs.clone())) as Arc<dyn HostCapProxy>
        });
        let compaction_summarizer = match self.provider_compaction_summarizer {
            Some(spec) => {
                let (provider, capabilities, target_model) = match spec.target {
                    Some(target) => (target.provider, target.capabilities, Some(target.model)),
                    None => (
                        Arc::clone(&self.provider),
                        self.provider_capabilities.clone(),
                        None,
                    ),
                };
                let mut summarizer = ProviderCompactionSummarizer::new(provider);
                if !capabilities.is_empty() {
                    summarizer = summarizer.with_capabilities(capabilities);
                }
                let model_override = spec
                    .model_override
                    .filter(|model| !model.trim().is_empty())
                    .or(target_model);
                if let Some(model) = model_override {
                    summarizer = summarizer.with_model_override(model);
                }
                if let Some(redactor) = self.redactor.clone() {
                    summarizer = summarizer.with_redactor(redactor);
                }
                Some(ConfiguredCompactionSummarizer::Provider(Arc::new(
                    summarizer,
                )))
            }
            None => self.compaction_summarizer,
        };

        let session_scope = ExecutionContextScope::Session {
            session_id: self.config.session_id,
            branch_id: self.config.branch_id,
        };
        let initial_erasure_floor_ms = self
            .local_memory
            .as_ref()
            .map_or(0, |mem| {
                let ctx_ts = mem
                    .latest_scope_erasure_ms(&self.config.context_scope)
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                let sess_ts = mem
                    .latest_scope_erasure_ms(&session_scope)
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                ctx_ts.max(sess_ts)
            })
            .saturating_add(1);
        let post_erasure_timestamp_floor_ms = if initial_erasure_floor_ms > 1 {
            initial_erasure_floor_ms
        } else {
            0
        };

        SessionCoordinator {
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
            store: self.store,
            epochs: self.epochs,
            writer_lease_epoch: header.lease_epoch,
            observed_rev: header.revision,
            daemon_lease,

            memory: self.memory,
            local_memory: self.local_memory,
            contribution_loader: self.contribution_loader,
            planner: self.planner,
            provider: self.provider,
            provider_capabilities: self.provider_capabilities,
            model_request_options: self.model_request_options,
            middlewares: self.middlewares,
            post_approval_middlewares: self.post_approval_middlewares,
            observers: self.observers,
            approval_channel: self.approval_channel,
            authority_layers: self.authority_layers,
            approval_policy: self.config.approval_policy,
            redactor: self.redactor,
            event_tx,
            tools: self.tools,
            lazy_tool_catalog: self.lazy_tool_catalog,
            forced_fork_origin: None,
            host_caps,
            compaction_policy: self.compaction_policy,
            compaction_summarizer,
            summary_usage: TokenUsage::default(),
            handoff_compaction_hook: self.handoff_compaction_hook,
            retry_fallback_chain: self.retry_fallback_chain,
            turn_recovery_policy: self.turn_recovery_policy,
            idle_compaction_gate: self.idle_compaction_gate,
            session_approvals: SessionApprovalMemory::new(),
            context_reset_after_entry_id: 0,
            continuation: None,
            replay_attachments: Vec::new(),
            crash_hook: self.crash_hook,
            pre_tool_io_hook: self.pre_tool_io_hook,
            revoked_scopes: Vec::new(),
            post_erasure_timestamp_floor_ms,
            transcript: Vec::new(),
            active_compacted_transcript: None,
            session_start_memory_retrieved: false,
            retrieve_memory_every_run: true,
            historical_middleware_injection_ids: BTreeSet::new(),
            active_run: Arc::new(std::sync::Mutex::new(None)),
            user_message_state: UserMessageState::NotCommitted,
            needs_reconciliation: false,
            observer_losses: std::sync::Mutex::new(ObserverLosses::default()),
            retention: RetentionWorker::default(),
            late_evidence: LateEvidence::default(),
            next_run_id: RunId::new(id_counters.next_run_id),
            next_turn_id: TurnId::new(id_counters.next_turn_id),
            next_attempt_id: oms_contracts::AttemptId::new(id_counters.next_attempt_id),
            next_batch_id: BatchId::new(id_counters.next_batch_id),
            next_effect_id: EffectId::new(id_counters.next_effect_id),
            logical_call_id_alloc: KernelLogicalCallIdAllocator::new(
                id_counters.next_logical_call_id,
            ),
            contribution_id_alloc: ContributionIdAllocator::starting_at_one(),
            next_entry_id: 1,
            last_entry_id: None,
            next_journal_seq: 1,
            next_trajectory_event_id: AtomicU64::new(id_counters.next_trajectory_seq),
        }
    }
}
