//! Warm-prefix idle compaction gate ([`IdleCompactionGate`]) and async background
//! pre-computation handle ([`SpeculativeCompactionHandle`]).
//!
//! Security & correctness invariants (`R13`, `B3`, `CS-55`):
//! - `start_speculative_compaction` enforces `!needs_reconciliation`, SQLite `validate_fence`,
//!   `LiveEpochFence` validation, kernel provider admission (`NetworkConnect` / `SecretUse`),
//!   and `request.focus` secret redaction BEFORE spawning any outbound LLM summarization call.
//! - Computes the exact verified compaction cut via `oms-compaction-kernel` and
//!   `oms-kernel::plan_compaction`, and `PrecomputedSummarizer` verifies exact
//!   `(dropped_entry_ids, retained_entry_ids, mode, focus)` match so a stale or shifted cut can
//!   never cause silent context loss.
//! - [`SpeculativeCompactionHandle`] fences `(session_id, branch_id, base_revision,
//!   base_last_entry_id, lease_epoch, policy_epoch, capability_epoch, notes_digest)`.

use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_compaction_kernel::{
    ShakeStage, fits_hysteresis_budget, select_minimal_shake_stage, stage_cost,
};
use oms_contracts::{
    BranchId, CanonicalMessage, CapabilityEpoch, CompactionMode, ContentBlock, ContentDigest,
    LeaseEpoch, MessageRole, PolicyEpoch, ProviderEvent, ProviderRequestPlan, SessionId,
};
use oms_kernel::{
    EntryKind, FencedWriteGuard, LeaseState, MoveState as KernelMoveState,
    Revision as KernelRevision, SessionArena, WriterId as KernelWriterId,
};
use oms_sdk::{CancelSignal, Provider, SdkError};
use oms_security_runtime::StreamingLiteralRedactor;
use serde_json::json;
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

use super::{
    compaction::{
        CompactionRequest, CompactionResult, CompactionSummarizer, CompactionSummaryOutput,
        CompactionSummaryRequest, ConfiguredCompactionSummarizer, LocalHandoffSummarizer,
        ProviderCompactionStrategy, SummaryTokenBudget, build_summary_canonical_message,
        staging::{
            compute_protected_flags, estimate_message_tokens, exchange_group_ids,
            protect_provider_spans, stage_messages,
        },
    },
    provider_admission::default_provider_summarizer_capabilities,
    redaction::redact_json_value_recursive,
    request_plan::{seal_plan, unsealed_digest},
    session::{SessionCoordinator, now_unix_ms},
};
use crate::{
    error::RuntimeError,
    kernel_bridge::{content_digest_from_json, digest256_from_bytes, to_kernel_branch_id},
};

/// Default warm-prefix idle delay before automatic idle compaction may run (5 minutes).
pub const DEFAULT_WARM_PREFIX_IDLE_MS: u64 = 5 * 60 * 1_000;

/// Warm-prefix idle timer gate ensuring automatic idle compaction only triggers after the
/// prompt cache prefix has cooled past `warm_prefix_idle_ms` and history exceeds
/// `min_tokens_threshold`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdleCompactionGate {
    warm_prefix_idle_ms: u64,
    min_tokens_threshold: u64,
    last_turn_completed_at_ms: Option<u64>,
    last_compacted_revision: Option<u64>,
}

impl Default for IdleCompactionGate {
    fn default() -> Self {
        Self::new(DEFAULT_WARM_PREFIX_IDLE_MS, 0)
    }
}

impl IdleCompactionGate {
    /// Construct an [`IdleCompactionGate`] requiring at least `warm_prefix_idle_ms` of inactivity
    /// and at least `min_tokens_threshold` estimated tokens before compacting.
    pub const fn new(warm_prefix_idle_ms: u64, min_tokens_threshold: u64) -> Self {
        Self {
            warm_prefix_idle_ms,
            min_tokens_threshold,
            last_turn_completed_at_ms: None,
            last_compacted_revision: None,
        }
    }

    /// Configured warm-prefix idle protection duration in milliseconds.
    pub const fn warm_prefix_idle_ms(&self) -> u64 {
        self.warm_prefix_idle_ms
    }

    /// Configured minimum estimated history token floor before idle compaction triggers.
    pub const fn min_tokens_threshold(&self) -> u64 {
        self.min_tokens_threshold
    }

    /// Record turn completion activity at `now_unix_ms`, resetting the warm-prefix idle timer.
    pub const fn record_turn_activity(&mut self, now_unix_ms: u64) {
        self.last_turn_completed_at_ms = Some(now_unix_ms);
    }

    /// Record that compaction completed at `(revision, now_unix_ms)` so the same revision is not
    /// compacted repeatedly.
    pub const fn mark_compacted(&mut self, revision: u64, now_unix_ms: u64) {
        self.last_compacted_revision = Some(revision);
        self.last_turn_completed_at_ms = Some(now_unix_ms);
    }

    /// Remaining milliseconds before the warm-prefix idle timer expires at `now_unix_ms`.
    pub const fn remaining_idle_ms(&self, now_unix_ms: u64) -> u64 {
        let Some(last_activity) = self.last_turn_completed_at_ms else {
            return self.warm_prefix_idle_ms;
        };
        let elapsed = now_unix_ms.saturating_sub(last_activity);
        self.warm_prefix_idle_ms.saturating_sub(elapsed)
    }

    /// Returns `true` when the warm-prefix timer has elapsed, `current_revision` has advanced
    /// since the last idle compaction, and `estimated_tokens >= min_tokens_threshold`.
    pub const fn is_ready(
        &self,
        now_unix_ms: u64,
        current_revision: u64,
        estimated_tokens: u64,
    ) -> bool {
        if estimated_tokens == 0 || estimated_tokens < self.min_tokens_threshold {
            return false;
        }
        if let Some(last_rev) = self.last_compacted_revision {
            if current_revision <= last_rev {
                return false;
            }
        }
        let Some(last_activity) = self.last_turn_completed_at_ms else {
            return false;
        };
        now_unix_ms.saturating_sub(last_activity) >= self.warm_prefix_idle_ms
    }
}

/// Complete session, branch, revision, epoch, and notes snapshot fencing a speculative
/// compaction pre-computation (`R13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeculativeFence {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub base_revision: u64,
    pub base_last_entry_id: Option<u64>,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
    pub notes_digest: ContentDigest,
}

enum SpeculativeBackend {
    Local(Arc<dyn CompactionSummarizer>),
    Provider {
        strategy: Arc<dyn ProviderCompactionStrategy>,
        provider: Arc<dyn Provider>,
        plan: Box<ProviderRequestPlan>,
    },
}

/// Handle to an asynchronous background compaction summary pre-computation strictly fenced to
/// its [`SpeculativeFence`] and verified `(dropped_entry_ids, retained_entry_ids)` cut.
pub struct SpeculativeCompactionHandle {
    fence: SpeculativeFence,
    request: CompactionRequest,
    expected_dropped_entry_ids: Vec<u64>,
    expected_retained_entry_ids: Vec<u64>,
    invalidated: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
    task: Option<JoinHandle<Result<CompactionSummaryOutput, RuntimeError>>>,
}

impl std::fmt::Debug for SpeculativeCompactionHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SpeculativeCompactionHandle")
            .field("fence", &self.fence)
            .field(
                "expected_dropped_count",
                &self.expected_dropped_entry_ids.len(),
            )
            .field(
                "expected_retained_count",
                &self.expected_retained_entry_ids.len(),
            )
            .field("invalidated", &self.invalidated.load(Ordering::Acquire))
            .field("is_finished", &self.is_finished())
            .finish_non_exhaustive()
    }
}

impl SpeculativeCompactionHandle {
    fn start(
        fence: SpeculativeFence,
        request: CompactionRequest,
        summary_request: CompactionSummaryRequest,
        backend: SpeculativeBackend,
        redactor: Option<StreamingLiteralRedactor>,
        summary_timeout: Duration,
    ) -> Self {
        let expected_dropped_entry_ids: Vec<u64> = summary_request
            .dropped_messages
            .iter()
            .map(|msg| msg.entry_id)
            .collect();
        let expected_retained_entry_ids: Vec<u64> = summary_request
            .retained_messages
            .iter()
            .map(|msg| msg.entry_id)
            .collect();
        let invalidated = Arc::new(AtomicBool::new(false));
        let invalidated_bg = Arc::clone(&invalidated);
        let (cancel_tx, cancel) = CancelSignal::channel();
        let task = tokio::spawn(async move {
            if invalidated_bg.load(Ordering::Acquire) || cancel.is_cancelled() {
                return Err(RuntimeError::Cancelled);
            }
            let mut cancel_wait = cancel.clone();
            let mut output = match backend {
                SpeculativeBackend::Local(summarizer) => {
                    tokio::select! {
                        biased;
                        () = cancel_wait.cancelled() => return Err(RuntimeError::Cancelled),
                        () = tokio::time::sleep(summary_timeout) => {
                            return Err(RuntimeError::Sdk(SdkError::TimedOut(format!(
                                "speculative compaction summarization timed out after {}ms",
                                summary_timeout.as_millis()
                            ))));
                        }
                        res = summarizer.summarize(summary_request, cancel.clone()) => res?,
                    }
                }
                SpeculativeBackend::Provider {
                    strategy,
                    provider,
                    plan,
                } => {
                    let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
                    let drain_task =
                        tokio::spawn(async move { while prov_rx.recv().await.is_some() {} });
                    let streamed = tokio::select! {
                        biased;
                        () = cancel_wait.cancelled() => Err(SdkError::Cancelled(
                            "speculative compaction summarization cancelled".to_owned(),
                        )),
                        () = tokio::time::sleep(summary_timeout) => Err(SdkError::TimedOut(
                            format!(
                                "speculative compaction summarization timed out after {}ms",
                                summary_timeout.as_millis()
                            ),
                        )),
                        res = provider.stream_turn(*plan, prov_tx) => res,
                    };
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "drain task only discards provider events"
                    )]
                    let _ = drain_task.await;
                    let turn_result = match streamed {
                        Ok(res) => res,
                        Err(SdkError::Cancelled(_)) => return Err(RuntimeError::Cancelled),
                        Err(err) => return Err(RuntimeError::from(err)),
                    };
                    strategy.build_provider_summary_output(&summary_request, &turn_result)?
                }
            };
            if let Some(active_redactor) = redactor {
                let bytes = active_redactor.redact_bytes(output.summary_text.as_bytes());
                output.summary_text = String::from_utf8_lossy(&bytes).into_owned();
                if let Some(artifact) = output.structured_artifact.take() {
                    output.structured_artifact =
                        Some(redact_json_value_recursive(artifact, &active_redactor));
                }
            }
            Ok(output)
        });
        Self {
            fence,
            request,
            expected_dropped_entry_ids,
            expected_retained_entry_ids,
            invalidated,
            cancel_tx,
            task: Some(task),
        }
    }

    /// Borrow the complete [`SpeculativeFence`] captured when pre-computation started.
    pub const fn fence(&self) -> &SpeculativeFence {
        &self.fence
    }

    /// Revision of the session snapshot against which pre-computation started.
    pub const fn base_revision(&self) -> u64 {
        self.fence.base_revision
    }

    /// Tip transcript `entry_id` against which pre-computation started.
    pub const fn base_last_entry_id(&self) -> Option<u64> {
        self.fence.base_last_entry_id
    }

    /// Borrow the compaction request bound to this speculative handle.
    pub const fn request(&self) -> &CompactionRequest {
        &self.request
    }

    /// Returns `true` iff this handle has not been invalidated AND matches `current_fence`
    /// (session, branch, revision, tip entry, lease/policy/capability epochs, and notes digest).
    pub fn is_valid_for(&self, current_fence: &SpeculativeFence) -> bool {
        !self.invalidated.load(Ordering::Acquire) && self.fence == *current_fence
    }

    /// Returns `true` if the background pre-computation task has completed.
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Explicitly invalidate and abort the background pre-computation.
    pub fn invalidate(&mut self) {
        self.invalidated.store(true, Ordering::Release);
        let _sent = self.cancel_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }

    /// Await the pre-computed summary ONLY if the live session state still matches `self.fence`.
    ///
    /// Restricted to this module so callers MUST adopt speculative compaction through
    /// [`SessionCoordinator::apply_speculative_compaction`], enforcing epoch validation, full
    /// redaction, and [`super::compaction::HandoffCompactionHook`].
    async fn await_if_valid(
        mut self,
        current_fence: &SpeculativeFence,
    ) -> Result<Option<(CompactionSummaryOutput, Vec<u64>, Vec<u64>)>, RuntimeError> {
        if !self.is_valid_for(current_fence) {
            self.invalidate();
            return Ok(None);
        }
        let Some(handle) = self.task.take() else {
            return Ok(None);
        };
        let output = handle.await.map_err(|error| {
            RuntimeError::Internal(format!("speculative compaction task failed: {error}"))
        })??;
        if !self.is_valid_for(current_fence) {
            return Ok(None);
        }
        let dropped = std::mem::take(&mut self.expected_dropped_entry_ids);
        let retained = std::mem::take(&mut self.expected_retained_entry_ids);
        Ok(Some((output, dropped, retained)))
    }
}

impl Drop for SpeculativeCompactionHandle {
    fn drop(&mut self) {
        self.invalidate();
    }
}

struct PrecomputedSummarizer {
    output: CompactionSummaryOutput,
    expected_dropped_entry_ids: Vec<u64>,
    expected_retained_entry_ids: Vec<u64>,
    expected_mode: CompactionMode,
    expected_focus: Option<String>,
    cut_mismatched: AtomicBool,
}

#[async_trait]
impl CompactionSummarizer for PrecomputedSummarizer {
    async fn summarize(
        &self,
        req: CompactionSummaryRequest,
        cancel: CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        let actual_dropped: Vec<u64> = req
            .dropped_messages
            .iter()
            .map(|msg| msg.entry_id)
            .collect();
        let actual_retained: Vec<u64> = req
            .retained_messages
            .iter()
            .map(|msg| msg.entry_id)
            .collect();
        if actual_dropped != self.expected_dropped_entry_ids
            || actual_retained != self.expected_retained_entry_ids
            || req.mode != self.expected_mode
            || req.focus != self.expected_focus
        {
            self.cut_mismatched.store(true, Ordering::Release);
            return Err(RuntimeError::InvalidArgument(
                "speculative compaction cut diverged from verified compaction plan".to_owned(),
            ));
        }
        Ok(self.output.clone())
    }
}

struct VerifiedSummaryCut {
    dropped: Vec<CanonicalMessage>,
    retained: Vec<CanonicalMessage>,
    target_token_budget: SummaryTokenBudget,
}

impl SessionCoordinator {
    /// Borrow the configured [`IdleCompactionGate`], if any.
    pub const fn idle_compaction_gate(&self) -> Option<&IdleCompactionGate> {
        self.idle_compaction_gate.as_ref()
    }

    /// Attach or clear an [`IdleCompactionGate`] on this coordinator.
    pub fn set_idle_compaction_gate(&mut self, gate: Option<IdleCompactionGate>) {
        self.idle_compaction_gate = gate;
    }

    /// Compute the current [`SpeculativeFence`] for this coordinator, covering session, branch,
    /// revision, tip entry, live `(lease, policy, capability)` epochs, and persisted notes digest.
    pub fn current_speculative_fence(&self) -> Result<SpeculativeFence, RuntimeError> {
        self.tools.refresh_epochs(&self.epochs)?;
        let live = self.epochs.current();
        let notes = self.session_notes_store().list_notes(self.session_id)?;
        let notes_digest = content_digest_from_json(&json!(notes));
        Ok(SpeculativeFence {
            session_id: self.session_id,
            branch_id: self.branch_id,
            base_revision: self.observed_rev,
            base_last_entry_id: self.last_entry_id,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
            notes_digest,
        })
    }

    /// Run idle compaction if [`IdleCompactionGate::is_ready`] passes at `now_unix_ms`.
    ///
    /// Returns `Ok(None)` without touching the transcript when the warm-prefix idle timer has not
    /// elapsed or no gate is configured.
    pub async fn maybe_idle_compact(
        &mut self,
        now_unix_ms: u64,
        context_limit_tokens: u64,
    ) -> Result<Option<CompactionResult>, RuntimeError> {
        let estimated = self.estimated_history_tokens();
        let ready = self
            .idle_compaction_gate
            .as_ref()
            .is_some_and(|gate| gate.is_ready(now_unix_ms, self.observed_rev, estimated));
        if !ready {
            return Ok(None);
        }

        let result = self.compact_session(context_limit_tokens).await?;
        if let Some(gate) = self.idle_compaction_gate.as_mut() {
            gate.mark_compacted(self.observed_rev, now_unix_ms);
        }
        Ok(Some(result))
    }

    /// Launch asynchronous background speculative compaction pre-computation for the current
    /// verified compaction cut after enforcing lease/move fencing, `LiveEpochs`, kernel provider
    /// admission (`NetworkConnect` / `SecretUse`), and `request.focus` redaction (`R13`/`B3`/`CS-55`).
    ///
    /// Returns `Ok(None)` when the active transcript does not require summarization under the
    /// verified compaction cut.
    pub async fn start_speculative_compaction(
        &mut self,
        mut request: CompactionRequest,
    ) -> Result<Option<SpeculativeCompactionHandle>, RuntimeError> {
        if request.mode.is_remote() {
            return Err(RuntimeError::InvalidArgument(
                "CompactionMode::Remote requires provider-native remote compaction, which is not yet supported by oms-runtime"
                    .to_owned(),
            ));
        }
        if request.context_limit_tokens == 0 {
            return Err(RuntimeError::InvalidArgument(
                "context_limit_tokens must be > 0".to_owned(),
            ));
        }
        if self.needs_reconciliation {
            return Err(RuntimeError::FenceConflict(
                "cannot start speculative compaction while session requires reconciliation"
                    .to_owned(),
            ));
        }

        // Enforce SQLite write-lease + MoveState::Active fencing and LiveEpochs BEFORE any I/O.
        self.store.validate_fence(&self.storage_fence())?;
        self.tools.refresh_epochs(&self.epochs)?;
        let live = self.epochs.current();
        self.epochs.validate(
            self.writer_lease_epoch,
            live.policy_epoch,
            live.capability_epoch,
        )?;

        // Redact focus directive before sending it to any summarizer or outbound LLM (`CS-55`).
        request.focus = request.focus.map(|focus| self.redact_str(&focus));

        let Some(cut) = self.plan_verified_summary_cut(&request).await? else {
            return Ok(None);
        };

        let summary_req = CompactionSummaryRequest {
            session_id: self.session_id,
            branch_id: self.branch_id,
            model: self.model.clone(),
            mode: request.mode,
            dropped_messages: cut.dropped,
            retained_messages: cut.retained,
            focus: request.focus.clone(),
            target_token_budget: cut.target_token_budget,
            context_limit_tokens: request.context_limit_tokens,
        };

        let backend = match (request.mode, self.compaction_summarizer.clone()) {
            (CompactionMode::LocalHandoff, _) | (_, None) => {
                SpeculativeBackend::Local(Arc::new(LocalHandoffSummarizer))
            }
            (_, Some(ConfiguredCompactionSummarizer::Local(local))) => {
                SpeculativeBackend::Local(local)
            }
            (_, Some(ConfiguredCompactionSummarizer::Provider(strategy))) => {
                let dispatch = strategy.provider_summary_dispatch(&summary_req)?;
                let prov_id = dispatch.provider.provider_id();
                let run_id = self.allocate_run_id()?;
                let turn_id = self.allocate_turn_id()?;
                let attempt_id = self.allocate_attempt_id()?;
                let effect_id = self.allocate_effect_id()?;
                let now = now_unix_ms();
                let system_text = self.redact_str(&dispatch.system_instruction);
                let user_prompt = self.redact_str(&dispatch.user_prompt);
                let mut plan = ProviderRequestPlan {
                    session_id: self.session_id,
                    branch_id: self.branch_id,
                    run_id,
                    turn_id,
                    attempt_id,
                    model: dispatch.model,
                    messages: vec![
                        CanonicalMessage {
                            entry_id: 1,
                            parent_entry_id: None,
                            turn_id,
                            role: MessageRole::System,
                            content: vec![ContentBlock::Text { text: system_text }],
                            created_at_unix_ms: now,
                            injection_receipts: Vec::new(),
                        },
                        CanonicalMessage {
                            entry_id: 2,
                            parent_entry_id: Some(1),
                            turn_id,
                            role: MessageRole::User,
                            content: vec![ContentBlock::Text { text: user_prompt }],
                            created_at_unix_ms: now,
                            injection_receipts: Vec::new(),
                        },
                    ],
                    tools: Vec::new(),
                    rendered_contributions: Vec::new(),
                    replay_attachments: Vec::new(),
                    continuation: None,
                    projection_constraints: None,
                    cache_routing_key: None,
                    prefix_fingerprint: None,
                    authorization_domain: self.authorization_domain.clone(),
                    plan_digest: unsealed_digest(),
                };
                let _plan_json = seal_plan(&mut plan)?;

                let fallback_caps = if dispatch.capabilities.is_empty()
                    && (prov_id != self.provider.provider_id()
                        || self.provider_capabilities.is_empty())
                {
                    Some(default_provider_summarizer_capabilities(prov_id)?)
                } else {
                    None
                };
                let effective_caps = if !dispatch.capabilities.is_empty() {
                    dispatch.capabilities.as_slice()
                } else if let Some(ref baseline) = fallback_caps {
                    baseline.as_slice()
                } else {
                    self.provider_capabilities.as_slice()
                };

                // Enforce kernel provider admission (NetworkConnect / SecretUse) BEFORE launching
                // outbound LLM summarization (`R13`, `B3`).
                let approval = self.authorize_provider_request_for(
                    prov_id,
                    effective_caps,
                    effect_id,
                    &plan.plan_digest,
                )?;
                self.revalidate_provider_request(&approval)?;
                SpeculativeBackend::Provider {
                    strategy,
                    provider: dispatch.provider,
                    plan: Box::new(plan),
                }
            }
        };

        let fence = self.current_speculative_fence()?;
        Ok(Some(SpeculativeCompactionHandle::start(
            fence,
            request,
            summary_req,
            backend,
            self.redactor.clone(),
            self.compaction_policy.summary_timeout,
        )))
    }

    /// Adopt a previously launched [`SpeculativeCompactionHandle`] ONLY if the live session still
    /// matches its full [`SpeculativeFence`], requires no reconciliation, passes `validate_fence`,
    /// and produces the exact verified compaction cut. Returns `Ok(None)` if invalidated or stale.
    pub async fn apply_speculative_compaction(
        &mut self,
        mut handle: SpeculativeCompactionHandle,
    ) -> Result<Option<CompactionResult>, RuntimeError> {
        if self.needs_reconciliation {
            handle.invalidate();
            return Ok(None);
        }
        self.store.validate_fence(&self.storage_fence())?;
        let fence_before = self.current_speculative_fence()?;
        self.epochs.validate(
            self.writer_lease_epoch,
            fence_before.policy_epoch,
            fence_before.capability_epoch,
        )?;
        if !handle.is_valid_for(&fence_before) {
            handle.invalidate();
            return Ok(None);
        }

        let request = handle.request().clone();
        let Some((precomputed, expected_dropped_entry_ids, expected_retained_entry_ids)) =
            handle.await_if_valid(&fence_before).await?
        else {
            return Ok(None);
        };

        // Re-verify fence and live epochs after awaiting the background task in case
        // lease/policy/capability epochs, notes, or session state shifted.
        if self.needs_reconciliation {
            return Ok(None);
        }
        self.store.validate_fence(&self.storage_fence())?;
        let fence_after = self.current_speculative_fence()?;
        self.epochs.validate(
            self.writer_lease_epoch,
            fence_after.policy_epoch,
            fence_after.capability_epoch,
        )?;
        if fence_after != fence_before {
            return Ok(None);
        }

        let summarizer = PrecomputedSummarizer {
            output: precomputed,
            expected_dropped_entry_ids,
            expected_retained_entry_ids,
            expected_mode: request.mode,
            expected_focus: request.focus.clone(),
            cut_mismatched: AtomicBool::new(false),
        };
        let result = match self
            .compact_session_with_summarizer(request, &summarizer)
            .await
        {
            Ok(res) => res,
            Err(_) if summarizer.cut_mismatched.load(Ordering::Acquire) => {
                // Verified compaction cut shifted since speculative planning: discard instead of
                // silently adopting a mismatched summary.
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if let Some(gate) = self.idle_compaction_gate.as_mut() {
            gate.mark_compacted(self.observed_rev, now_unix_ms());
        }
        Ok(Some(result))
    }

    async fn plan_verified_summary_cut(
        &self,
        request: &CompactionRequest,
    ) -> Result<Option<VerifiedSummaryCut>, RuntimeError> {
        let source_messages = self.active_history_messages();
        if source_messages.is_empty() {
            return Ok(None);
        }

        let mut constraints_plan = self.compaction_constraints_plan(source_messages);
        let constraints = self
            .provider
            .projection_constraints(&constraints_plan)
            .await?;
        constraints_plan.messages.pop();
        let source_messages = constraints_plan.messages;
        let group_ids = exchange_group_ids(&source_messages, &constraints);
        let mut protected_flags =
            compute_protected_flags(&source_messages, &group_ids, request.context_limit_tokens);
        protect_provider_spans(
            &source_messages,
            &group_ids,
            &constraints.protected_spans,
            &mut protected_flags,
        );
        let staged = stage_messages(&source_messages, &group_ids, &protected_flags, &constraints)?;
        let before_tokens = stage_cost(&staged.items, ShakeStage::Stage0None).map_err(|error| {
            RuntimeError::Internal(format!("compaction stage0 cost error: {error:?}"))
        })?;

        let force_summarize = request.force_below_hysteresis
            && self.compaction_policy.allow_manual_below_hysteresis
            && matches!(
                request.mode,
                CompactionMode::Soft | CompactionMode::Handoff | CompactionMode::LocalHandoff
            );

        if !force_summarize && fits_hysteresis_budget(before_tokens, request.context_limit_tokens) {
            return Ok(None);
        }

        if force_summarize {
            let mut retained = Vec::new();
            let mut dropped = Vec::new();
            for (msg, item) in source_messages.iter().zip(&staged.items) {
                if item.protected {
                    retained.push(msg.clone());
                } else {
                    dropped.push(msg.clone());
                }
            }
            if !dropped.is_empty() {
                let retained_tokens: u64 = retained.iter().map(estimate_message_tokens).sum();
                let ceiling = request.context_limit_tokens.saturating_mul(4) / 5;
                let target_token_budget =
                    SummaryTokenBudget::MaxTokens(ceiling.saturating_sub(retained_tokens));
                return Ok(Some(VerifiedSummaryCut {
                    dropped,
                    retained,
                    target_token_budget,
                }));
            }
            if fits_hysteresis_budget(before_tokens, request.context_limit_tokens) {
                return Ok(None);
            }
        }

        let Ok((stage, _)) =
            select_minimal_shake_stage(&staged.items, request.context_limit_tokens)
        else {
            return Ok(None);
        };
        match stage {
            ShakeStage::Stage0None
            | ShakeStage::Stage1PruneOldToolOutputs
            | ShakeStage::Stage2FoldThinkingTraces => Ok(None),
            ShakeStage::Stage3SummarizeMiddleSpan => {
                let Some(first_msg) = staged.stage2.first() else {
                    return Ok(None);
                };
                let k_branch = to_kernel_branch_id(self.branch_id);
                let writer = KernelWriterId::new(1);
                let lease = LeaseState {
                    holder: writer,
                    epoch: oms_kernel::LeaseEpoch::new(1),
                    is_valid: true,
                };
                let mut arena = SessionArena::new(KernelRevision::new(0));
                let mut prev_idx: Option<usize> = None;
                for (msg, item) in staged.stage2.iter().zip(&staged.items) {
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
                let tip = staged.stage2.len().saturating_sub(1);
                let probe_msg = build_summary_canonical_message(
                    "Handoff summary probe",
                    first_msg.entry_id,
                    first_msg.turn_id,
                );
                let summary_cost = estimate_message_tokens(&probe_msg).saturating_add(4);
                let Ok(plan) = oms_kernel::plan_compaction(
                    &arena,
                    tip,
                    arena.revision(),
                    request.context_limit_tokens,
                    summary_cost,
                ) else {
                    return Ok(None);
                };
                let retained_set: BTreeSet<usize> = plan.retained_indices.iter().copied().collect();
                let dropped: Vec<CanonicalMessage> = staged
                    .stage2
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| !retained_set.contains(idx))
                    .map(|(_, msg)| msg.clone())
                    .collect();
                if dropped.is_empty() {
                    return Ok(None);
                }
                let retained: Vec<CanonicalMessage> = plan
                    .retained_indices
                    .iter()
                    .filter_map(|&idx| staged.stage2.get(idx).cloned())
                    .collect();
                let retained_tokens: u64 = retained.iter().map(estimate_message_tokens).sum();
                let ceiling = request.context_limit_tokens.saturating_mul(4) / 5;
                let target_token_budget =
                    SummaryTokenBudget::MaxTokens(ceiling.saturating_sub(retained_tokens));
                Ok(Some(VerifiedSummaryCut {
                    dropped,
                    retained,
                    target_token_budget,
                }))
            }
            ShakeStage::Stage4AggressiveTailOnly => {
                let mut retained = Vec::new();
                let mut dropped = Vec::new();
                for (msg, item) in staged.stage2.iter().zip(&staged.items) {
                    if item.protected {
                        retained.push(msg.clone());
                    } else {
                        dropped.push(msg.clone());
                    }
                }
                if dropped.is_empty() {
                    return Ok(None);
                }
                let retained_tokens: u64 = retained.iter().map(estimate_message_tokens).sum();
                let ceiling = request.context_limit_tokens.saturating_mul(4) / 5;
                let target_token_budget =
                    SummaryTokenBudget::MaxTokens(ceiling.saturating_sub(retained_tokens));
                Ok(Some(VerifiedSummaryCut {
                    dropped,
                    retained,
                    target_token_budget,
                }))
            }
        }
    }
}
