//! Compaction of the active transcript (`/compact`, `/handoff`, automatic pre/mid/post-turn
//! triggers, and context-overflow recovery).
//!
//! All stage selection, hysteresis bounds (`5 * after <= 4 * limit`), and exchange-atomic
//! middle-span cuts flow strictly through the Verus-verified `oms-compaction-kernel` and
//! `oms-kernel::plan_compaction` invariants.

use std::collections::BTreeSet;

use oms_compaction_kernel::{
    CompactionKernelError, ShakeSpanItem, ShakeStage, find_valid_middle_cut,
    fits_hysteresis_budget, select_minimal_shake_stage, stage_cost,
};
use oms_contracts::{
    CanonicalMessage, CompactionMode, ContentBlock, ContentDigest, EffectLifecycleState,
    EngineEvent, JournalEntry, MessageRole, ProviderRequestPlan, TokenUsage,
};
use oms_kernel::{
    EntryKind, FencedWriteGuard, KernelError, LeaseState, MoveState as KernelMoveState,
    Revision as KernelRevision, SessionArena, WriterId as KernelWriterId,
};
use oms_sdk::CancelSignal;
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::{Value, json};

use super::{
    events::publish_event,
    session::{SessionCoordinator, now_unix_ms},
};
use crate::{
    error::RuntimeError,
    kernel_bridge::{digest256_from_bytes, to_kernel_branch_id},
};

mod auto_policy;
mod dispatch;
mod epoch;
pub(super) mod staging;
mod summarizer;
mod summary_fit;

pub(in crate::coordinator) use dispatch::COMPACTION_SUMMARY_KIND;
use epoch::{
    EPOCH_ENTRY_ID_FIELD, EPOCH_KIND, PROJECTION_FIELD, describe_projection, rebuild_projection,
};
use staging::{
    StagedMessages, compute_protected_flags, estimate_message_tokens, exchange_group_ids,
    protect_provider_spans, stage_messages,
};
pub(in crate::coordinator) use summarizer::ConfiguredCompactionSummarizer;
use summarizer::SummarizerBackend;
pub use summarizer::{
    CompactionPolicyConfig, CompactionRequest, CompactionSummarizer, CompactionSummaryOutput,
    CompactionSummaryRequest, DEFAULT_AUTO_COMPACTION_THRESHOLD_RATIO,
    DEFAULT_COMPACTION_RESERVE_TOKENS, DEFAULT_COMPACTION_SUMMARY_TIMEOUT,
    HandoffCompactionContext, HandoffCompactionDecision, HandoffCompactionHook,
    LocalHandoffSummarizer, ProviderCompactionStrategy, ProviderCompactionSummarizer,
    ProviderSummaryDispatch, SummaryTokenBudget, is_context_overflow_error,
};
pub(super) use summary_fit::build_summary_canonical_message;
use summary_fit::{dropped_notice_fits, insert_summary_in_order};

/// Verified compaction summary returned by [`SessionCoordinator::compact_session`] and
/// [`SessionCoordinator::compact_session_with_options`].
#[derive(Debug, Clone, PartialEq)]
pub struct CompactionResult {
    pub before_tokens: u64,
    pub after_tokens: u64,
    pub messages_before: usize,
    pub messages_after: usize,
    pub stage_applied: u8,
    pub continuation_invalidated: bool,
    /// Compaction strategy applied (`Soft`, `Handoff`, `LocalHandoff`, or `Shake`).
    pub mode: CompactionMode,
    /// Generated continuation summary or handoff brief when summarization ran.
    pub summary_text: Option<String>,
    /// Optional structured JSON continuation artifact produced for handoff compactions.
    pub structured_artifact: Option<Value>,
    /// Optional token usage consumed by an LLM compaction summarizer call.
    pub usage: Option<TokenUsage>,
}

/// A projection that fits the budget.
struct Compacted {
    messages: Vec<CanonicalMessage>,
    stage: ShakeStage,
    tokens: u64,
    mode: CompactionMode,
    focus: Option<String>,
    summary_text: Option<String>,
    structured_artifact: Option<Value>,
    usage: Option<TokenUsage>,
}

impl SessionCoordinator {
    /// Perform coordinator-owned, Verus-verified compaction over the active transcript
    /// projection using `oms-compaction-kernel` (80% hysteresis + minimal 4-stage selection +
    /// exchange-atomic cuts) and `oms-kernel::plan_compaction`.
    ///
    /// Preserves 100% backwards-compatible semantics while using the configured
    /// [`CompactionSummarizer`] (defaulting to [`LocalHandoffSummarizer`] when no LLM summarizer
    /// was explicitly configured) instead of a static placeholder.
    pub async fn compact_session(
        &mut self,
        context_limit_tokens: u64,
    ) -> Result<CompactionResult, RuntimeError> {
        self.compact_session_cancellable(context_limit_tokens, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::compact_session`].
    pub async fn compact_session_cancellable(
        &mut self,
        context_limit_tokens: u64,
        cancel: CancelSignal,
    ) -> Result<CompactionResult, RuntimeError> {
        self.compact_session_with_options_cancellable(
            CompactionRequest {
                context_limit_tokens,
                mode: self.compaction_policy.default_mode,
                focus: None,
                force_below_hysteresis: false,
            },
            cancel,
        )
        .await
    }

    /// Execute manual or policy-driven compaction with explicit [`CompactionMode`] (`Soft`,
    /// `Handoff`, `LocalHandoff`, or `Shake`), optional `focus` directive, and
    /// `allow_manual_below_hysteresis` handling.
    pub async fn compact_session_with_options(
        &mut self,
        request: CompactionRequest,
    ) -> Result<CompactionResult, RuntimeError> {
        self.compact_session_with_options_cancellable(request, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::compact_session_with_options`].
    pub async fn compact_session_with_options_cancellable(
        &mut self,
        request: CompactionRequest,
        cancel: CancelSignal,
    ) -> Result<CompactionResult, RuntimeError> {
        self.compact_session_with_options_cancellable_override(request, cancel, false)
            .await
    }

    pub(super) async fn compact_session_with_options_cancellable_override(
        &mut self,
        request: CompactionRequest,
        cancel: CancelSignal,
        allow_below_hysteresis_override: bool,
    ) -> Result<CompactionResult, RuntimeError> {
        let local = LocalHandoffSummarizer;
        let configured = self.compaction_summarizer.clone();
        match (request.mode, configured) {
            (CompactionMode::LocalHandoff, _) | (_, None) => {
                self.compact_session_with_backend_cancellable_override(
                    request,
                    SummarizerBackend::Local(&local),
                    cancel,
                    allow_below_hysteresis_override,
                )
                .await
            }
            (_, Some(ConfiguredCompactionSummarizer::Local(summarizer))) => {
                self.compact_session_with_backend_cancellable_override(
                    request,
                    SummarizerBackend::Local(summarizer.as_ref()),
                    cancel,
                    allow_below_hysteresis_override,
                )
                .await
            }
            (_, Some(ConfiguredCompactionSummarizer::Provider(strategy))) => {
                self.compact_session_with_backend_cancellable_override(
                    request,
                    SummarizerBackend::Provider(strategy.as_ref()),
                    cancel,
                    allow_below_hysteresis_override,
                )
                .await
            }
        }
    }

    /// Execute compaction using an explicit caller-supplied local [`CompactionSummarizer`].
    pub async fn compact_session_with_summarizer(
        &mut self,
        request: CompactionRequest,
        summarizer: &dyn CompactionSummarizer,
    ) -> Result<CompactionResult, RuntimeError> {
        self.compact_session_with_summarizer_cancellable(request, summarizer, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::compact_session_with_summarizer`].
    pub async fn compact_session_with_summarizer_cancellable(
        &mut self,
        request: CompactionRequest,
        summarizer: &dyn CompactionSummarizer,
        cancel: CancelSignal,
    ) -> Result<CompactionResult, RuntimeError> {
        self.compact_session_with_backend_cancellable_override(
            request,
            SummarizerBackend::Local(summarizer),
            cancel,
            false,
        )
        .await
    }

    /// Execute compaction using an explicit caller-supplied [`ProviderCompactionStrategy`].
    pub async fn compact_session_with_provider_strategy_cancellable(
        &mut self,
        request: CompactionRequest,
        strategy: &dyn ProviderCompactionStrategy,
        cancel: CancelSignal,
    ) -> Result<CompactionResult, RuntimeError> {
        self.compact_session_with_backend_cancellable_override(
            request,
            SummarizerBackend::Provider(strategy),
            cancel,
            false,
        )
        .await
    }

    async fn compact_session_with_backend_cancellable_override(
        &mut self,
        mut request: CompactionRequest,
        summarizer: SummarizerBackend<'_>,
        cancel: CancelSignal,
        allow_below_hysteresis_override: bool,
    ) -> Result<CompactionResult, RuntimeError> {
        if request.mode.is_remote() {
            return Err(RuntimeError::InvalidArgument(
                "CompactionMode::Remote requires provider-native remote compaction, which is not yet supported by oms-runtime"
                    .to_owned(),
            ));
        }
        let context_limit_tokens = request.context_limit_tokens;
        if context_limit_tokens == 0 {
            return Err(RuntimeError::InvalidArgument(
                "context_limit_tokens must be > 0".to_owned(),
            ));
        }
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        self.reconcile_interrupted_run().await?;
        request.focus = request.focus.map(|focus| self.redact_str(&focus));

        let source_messages: Vec<CanonicalMessage> = self.active_history_messages();
        let messages_before = source_messages.len();

        if source_messages.is_empty() {
            return Ok(CompactionResult {
                before_tokens: 0,
                after_tokens: 0,
                messages_before: 0,
                messages_after: 0,
                stage_applied: ShakeStage::Stage0None.rank(),
                continuation_invalidated: false,
                mode: request.mode,
                summary_text: None,
                structured_artifact: None,
                usage: None,
            });
        }

        // Identify atomic `ToolCall <-> ToolResult` exchange groups, the protected tail and what
        // the provider asks to keep.
        let mut constraints_plan = self.compaction_constraints_plan(source_messages);
        let constraints = self
            .provider
            .projection_constraints(&constraints_plan)
            .await?;
        // The stand-in for the next prompt.
        constraints_plan.messages.pop();
        let source_messages = constraints_plan.messages;
        let group_ids = exchange_group_ids(&source_messages, &constraints);
        let mut protected_flags =
            compute_protected_flags(&source_messages, &group_ids, context_limit_tokens);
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
            && (self.compaction_policy.allow_manual_below_hysteresis
                || allow_below_hysteresis_override)
            && matches!(
                request.mode,
                CompactionMode::Soft | CompactionMode::Handoff | CompactionMode::LocalHandoff
            );

        // Already within the 80% ceiling and not forced to summarize/handoff -> clean no-op.
        if !force_summarize && fits_hysteresis_budget(before_tokens, context_limit_tokens) {
            return Ok(CompactionResult {
                before_tokens,
                after_tokens: before_tokens,
                messages_before,
                messages_after: messages_before,
                stage_applied: ShakeStage::Stage0None.rank(),
                continuation_invalidated: false,
                mode: request.mode,
                summary_text: None,
                structured_artifact: None,
                usage: None,
            });
        }

        let compacted = if force_summarize {
            self.build_forced_handoff_or_summary(
                &source_messages,
                &staged,
                &request,
                before_tokens,
                summarizer,
                &cancel,
            )
            .await?
        } else {
            self.compact_to_budget(
                &source_messages,
                &staged,
                &request,
                before_tokens,
                summarizer,
                &cancel,
            )
            .await?
        };

        self.commit_compaction_epoch(
            &source_messages,
            before_tokens,
            compacted,
            context_limit_tokens,
        )
        .await
    }

    async fn compact_to_budget(
        &mut self,
        source_messages: &[CanonicalMessage],
        staged: &StagedMessages,
        request: &CompactionRequest,
        before_tokens: u64,
        summarizer: SummarizerBackend<'_>,
        cancel: &CancelSignal,
    ) -> Result<Compacted, RuntimeError> {
        let context_limit_tokens = request.context_limit_tokens;
        let (mut stage, _) = select_minimal_shake_stage(&staged.items, context_limit_tokens)
            .map_err(|error| match error {
                CompactionKernelError::BudgetInfeasible => {
                    RuntimeError::Kernel(KernelError::CompactionBudgetInfeasible)
                }
                other => {
                    RuntimeError::Internal(format!("compaction stage selection failed: {other:?}"))
                }
            })?;
        loop {
            let (messages, summary_output) = match stage {
                ShakeStage::Stage0None => (source_messages.to_vec(), None),
                ShakeStage::Stage1PruneOldToolOutputs => (staged.stage1.clone(), None),
                ShakeStage::Stage2FoldThinkingTraces => (staged.stage2.clone(), None),
                ShakeStage::Stage3SummarizeMiddleSpan => {
                    self.build_stage3_middle_span_projection(
                        &staged.stage2,
                        &staged.items,
                        request,
                        before_tokens,
                        summarizer,
                        cancel,
                    )
                    .await?
                }
                ShakeStage::Stage4AggressiveTailOnly => {
                    self.build_stage4_tail_only_projection(
                        &staged.stage2,
                        &staged.items,
                        request,
                        before_tokens,
                        summarizer,
                        cancel,
                    )
                    .await?
                }
            };
            let tokens = messages.iter().map(estimate_message_tokens).sum();
            if fits_hysteresis_budget(tokens, context_limit_tokens) {
                return Ok(Compacted {
                    messages,
                    stage,
                    tokens,
                    mode: request.mode,
                    focus: request.focus.clone(),
                    summary_text: summary_output.as_ref().map(|out| out.summary_text.clone()),
                    structured_artifact: summary_output
                        .as_ref()
                        .and_then(|out| out.structured_artifact.clone()),
                    usage: summary_output.and_then(|out| out.usage),
                });
            }
            stage = match stage {
                ShakeStage::Stage0None => ShakeStage::Stage1PruneOldToolOutputs,
                ShakeStage::Stage1PruneOldToolOutputs => ShakeStage::Stage2FoldThinkingTraces,
                ShakeStage::Stage2FoldThinkingTraces => ShakeStage::Stage3SummarizeMiddleSpan,
                ShakeStage::Stage3SummarizeMiddleSpan => ShakeStage::Stage4AggressiveTailOnly,
                ShakeStage::Stage4AggressiveTailOnly => {
                    return Err(RuntimeError::Kernel(
                        KernelError::CompactionBudgetInfeasible,
                    ));
                }
            };
        }
    }

    /// Manual below-hysteresis summarization/handoff over unprotected older messages while
    /// preserving all protected spans and atomic exchange groups.
    async fn build_forced_handoff_or_summary(
        &mut self,
        source_messages: &[CanonicalMessage],
        staged: &StagedMessages,
        request: &CompactionRequest,
        before_tokens: u64,
        summarizer: SummarizerBackend<'_>,
        cancel: &CancelSignal,
    ) -> Result<Compacted, RuntimeError> {
        let mut retained = Vec::new();
        let mut dropped = Vec::new();
        for (msg, item) in source_messages.iter().zip(&staged.items) {
            if item.protected {
                retained.push(msg.clone());
            } else {
                dropped.push(msg.clone());
            }
        }

        let Some(first_dropped) = dropped.first() else {
            // Every message is protected: fall back to normal budget compaction if over budget,
            // otherwise return unchanged projection cleanly.
            if !fits_hysteresis_budget(before_tokens, request.context_limit_tokens) {
                return self
                    .compact_to_budget(
                        source_messages,
                        staged,
                        request,
                        before_tokens,
                        summarizer,
                        cancel,
                    )
                    .await;
            }
            return Ok(Compacted {
                messages: source_messages.to_vec(),
                stage: ShakeStage::Stage0None,
                tokens: before_tokens,
                mode: request.mode,
                focus: request.focus.clone(),
                summary_text: None,
                structured_artifact: None,
                usage: None,
            });
        };

        let retained_tokens: u64 = retained.iter().map(estimate_message_tokens).sum();
        if !dropped_notice_fits(&dropped, retained_tokens, request.context_limit_tokens) {
            // No summary can fit next to the protected messages, so do not pay for one.
            return self
                .compact_to_budget(
                    source_messages,
                    staged,
                    request,
                    before_tokens,
                    summarizer,
                    cancel,
                )
                .await;
        }
        let hysteresis_ceiling = request.context_limit_tokens.saturating_mul(4) / 5;
        let summary_budget =
            SummaryTokenBudget::MaxTokens(hysteresis_ceiling.saturating_sub(retained_tokens));

        let mut summary_output = self
            .invoke_summarizer_and_hook(
                &dropped,
                &retained,
                request,
                before_tokens,
                summary_budget,
                summarizer,
                cancel,
            )
            .await?;

        let summary_msg = self.fit_summary_to_hysteresis_budget(
            &dropped,
            &retained,
            request,
            retained_tokens,
            first_dropped,
            &mut summary_output,
        )?;
        let projection = insert_summary_in_order(summary_msg, retained);
        let tokens = projection.iter().map(estimate_message_tokens).sum();
        Ok(Compacted {
            messages: projection,
            stage: ShakeStage::Stage3SummarizeMiddleSpan,
            tokens,
            mode: request.mode,
            focus: request.focus.clone(),
            summary_text: Some(summary_output.summary_text),
            structured_artifact: summary_output.structured_artifact,
            usage: summary_output.usage,
        })
    }

    async fn build_stage3_middle_span_projection(
        &mut self,
        messages: &[CanonicalMessage],
        shake_items: &[ShakeSpanItem],
        request: &CompactionRequest,
        before_tokens: u64,
        summarizer: SummarizerBackend<'_>,
        cancel: &CancelSignal,
    ) -> Result<(Vec<CanonicalMessage>, Option<CompactionSummaryOutput>), RuntimeError> {
        let Some(first_msg) = messages.first() else {
            return Ok((Vec::new(), None));
        };
        let context_limit_tokens = request.context_limit_tokens;

        // Build a verified `oms_kernel::SessionArena` to validate atomic exchange-group cuts
        // through `oms_kernel::plan_compaction`!
        let k_branch = to_kernel_branch_id(self.branch_id);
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

        let tip = messages.len().saturating_sub(1);
        let probe_msg = build_summary_canonical_message(
            "Handoff summary probe",
            first_msg.entry_id,
            first_msg.turn_id,
        );
        let summary_cost = estimate_message_tokens(&probe_msg).saturating_add(4);

        if let Ok(plan) = oms_kernel::plan_compaction(
            &arena,
            tip,
            arena.revision(),
            context_limit_tokens,
            summary_cost,
        ) {
            let retained_set: BTreeSet<usize> = plan.retained_indices.iter().copied().collect();
            let dropped: Vec<CanonicalMessage> = messages
                .iter()
                .enumerate()
                .filter(|(idx, _)| !retained_set.contains(idx))
                .map(|(_, msg)| msg.clone())
                .collect();
            let retained: Vec<CanonicalMessage> = plan
                .retained_indices
                .iter()
                .map(|&idx| {
                    messages.get(idx).cloned().ok_or_else(|| {
                        RuntimeError::Internal("compaction plan index out of range".to_owned())
                    })
                })
                .collect::<Result<_, _>>()?;

            return self
                .assemble_projection_with_summary(
                    &dropped,
                    retained,
                    request,
                    before_tokens,
                    summarizer,
                    cancel,
                )
                .await;
        }

        // Fallback to verified `oms_compaction_kernel::find_valid_middle_cut` if summary cost
        // prevented `plan_compaction` from admitting a summary stub.
        let desired = messages.len() / 2;
        let cut = find_valid_middle_cut(shake_items, 0, desired, messages.len())
            .unwrap_or(messages.len());
        let mut retained = Vec::new();
        let mut dropped = Vec::new();
        for (idx, (msg, item)) in messages.iter().zip(shake_items).enumerate() {
            if idx >= cut || item.protected {
                retained.push(msg.clone());
            } else {
                dropped.push(msg.clone());
            }
        }
        self.assemble_projection_with_summary(
            &dropped,
            retained,
            request,
            before_tokens,
            summarizer,
            cancel,
        )
        .await
    }

    async fn build_stage4_tail_only_projection(
        &mut self,
        messages: &[CanonicalMessage],
        shake_items: &[ShakeSpanItem],
        request: &CompactionRequest,
        before_tokens: u64,
        summarizer: SummarizerBackend<'_>,
        cancel: &CancelSignal,
    ) -> Result<(Vec<CanonicalMessage>, Option<CompactionSummaryOutput>), RuntimeError> {
        let mut retained = Vec::new();
        let mut dropped = Vec::new();
        for (msg, item) in messages.iter().zip(shake_items) {
            if item.protected {
                retained.push(msg.clone());
            } else {
                dropped.push(msg.clone());
            }
        }

        self.assemble_projection_with_summary(
            &dropped,
            retained,
            request,
            before_tokens,
            summarizer,
            cancel,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper passing dropped/retained spans, policy request, token counters, summarizer, and cancel signal"
    )]
    async fn invoke_summarizer_and_hook(
        &mut self,
        dropped: &[CanonicalMessage],
        retained: &[CanonicalMessage],
        request: &CompactionRequest,
        before_tokens: u64,
        target_token_budget: SummaryTokenBudget,
        summarizer: SummarizerBackend<'_>,
        cancel: &CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        // Enforce write-lease fencing before any summarizer or outbound LLM call (`R13`).
        self.store.validate_fence(&self.storage_fence())?;
        self.tools.refresh_epochs(&self.epochs)?;

        let summary_req = CompactionSummaryRequest {
            session_id: self.session_id,
            branch_id: self.branch_id,
            model: self.model.clone(),
            mode: request.mode,
            dropped_messages: dropped.to_vec(),
            retained_messages: retained.to_vec(),
            focus: request.focus.clone(),
            target_token_budget,
            context_limit_tokens: request.context_limit_tokens,
        };

        let mut output = match summarizer {
            SummarizerBackend::Provider(strategy) => {
                let dispatch = strategy.provider_summary_dispatch(&summary_req)?;
                self.execute_provider_compaction_summary(&summary_req, dispatch, strategy, cancel)
                    .await?
            }
            SummarizerBackend::Local(local) => {
                let live = self.epochs.current();
                self.epochs.validate(
                    self.writer_lease_epoch,
                    live.policy_epoch,
                    live.capability_epoch,
                )?;
                let timeout = self.compaction_policy.summary_timeout;
                let mut cancel_wait = cancel.clone();
                tokio::select! {
                    biased;
                    () = cancel_wait.cancelled() => return Err(RuntimeError::Cancelled),
                    () = tokio::time::sleep(timeout) => {
                        return Err(RuntimeError::Sdk(oms_sdk::SdkError::TimedOut(format!(
                            "compaction summarization timed out after {}ms",
                            timeout.as_millis()
                        ))));
                    }
                    res = local.summarize(summary_req, cancel.clone()) => res?,
                }
            }
        };
        output.summary_text = self.redact_str(&output.summary_text);
        if let Some(artifact) = output.structured_artifact.take() {
            output.structured_artifact = Some(self.redact_json_value(artifact));
        }

        if let Some(hook) = &self.handoff_compaction_hook {
            let ctx = HandoffCompactionContext {
                session_id: self.session_id,
                branch_id: self.branch_id,
                mode: request.mode,
                focus: request.focus.clone(),
                summary: output.clone(),
                before_tokens,
                context_limit_tokens: request.context_limit_tokens,
                dropped_entry_ids: dropped.iter().map(|msg| msg.entry_id).collect(),
                retained_entry_ids: retained.iter().map(|msg| msg.entry_id).collect(),
            };
            let mut cancel_wait = cancel.clone();
            let decision = tokio::select! {
                biased;
                () = cancel_wait.cancelled() => return Err(RuntimeError::Cancelled),
                decision = hook.before_commit_compaction(&ctx) => decision?,
            };
            match decision {
                HandoffCompactionDecision::Accept => {}
                HandoffCompactionDecision::ReplaceSummary {
                    summary_text,
                    structured_artifact,
                } => {
                    let redacted = self.redact_str(&summary_text);
                    if redacted.trim().is_empty() {
                        return Err(RuntimeError::InvalidArgument(
                            "HandoffCompactionHook replacement summary must not be empty"
                                .to_owned(),
                        ));
                    }
                    output.summary_text = redacted;
                    if let Some(artifact) = structured_artifact {
                        output.structured_artifact = Some(self.redact_json_value(artifact));
                    }
                }
                HandoffCompactionDecision::Abort { reason } => {
                    return Err(RuntimeError::CapabilityDenied(format!(
                        "compaction aborted by HandoffCompactionHook: {}",
                        self.redact_str(&reason)
                    )));
                }
            }
        }

        Ok(output)
    }

    /// Persist the epoch, invalidate the persisted continuation, and use the projection from now
    /// on.
    async fn commit_compaction_epoch(
        &mut self,
        source_messages: &[CanonicalMessage],
        before_tokens: u64,
        compacted: Compacted,
        context_limit_tokens: u64,
    ) -> Result<CompactionResult, RuntimeError> {
        let source_rev = self.observed_rev;
        let messages_before = source_messages.len();
        let messages_after = compacted.messages.len();
        let persisted_cont = self.store.load_continuation(self.session_id)?;
        let continuation_invalidated = self.continuation.is_some() || persisted_cont.is_some();

        let marker_turn_id = source_messages
            .last()
            .map_or(self.next_turn_id, |msg| msg.turn_id);
        let source_span = (
            source_messages.first().map(|msg| msg.entry_id),
            source_messages.last().map(|msg| msg.entry_id),
        );
        let epoch_entry_id = self.allocate_entry_id()?;
        let epoch_message = CanonicalMessage {
            entry_id: epoch_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: marker_turn_id,
            role: MessageRole::Developer,
            content: vec![ContentBlock::Text {
                text: format!(
                    "[compaction epoch] entries {}..={} of revision {source_rev} compacted at stage {} (mode {}), {messages_after} of {messages_before} messages kept",
                    source_span.0.unwrap_or_default(),
                    source_span.1.unwrap_or_default(),
                    compacted.stage.rank(),
                    compacted.mode.as_str(),
                ),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let compaction_journal = self.make_journal_entry(
            marker_turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": EPOCH_KIND,
                "mode": compacted.mode.as_str(),
                "focus": compacted.focus,
                "source_revision": source_rev,
                "source_span": { "start_entry": source_span.0, "end_entry": source_span.1 },
                (EPOCH_ENTRY_ID_FIELD): epoch_entry_id,
                (PROJECTION_FIELD): describe_projection(&compacted.messages, &self.transcript),
                "context_limit_tokens": context_limit_tokens,
                "before_tokens": before_tokens,
                "after_tokens": compacted.tokens,
                "messages_before": messages_before,
                "messages_after": messages_after,
                "stage_applied": compacted.stage.rank(),
                "continuation_invalidated": continuation_invalidated,
                "structured_artifact": compacted.structured_artifact,
            }),
        )?;

        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![compaction_journal],
            canonical_messages: vec![epoch_message.clone()],
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            continuation_update: Some(None),
            id_counters: Some(self.current_id_counters()),
            replay_attachments: Vec::new(),
        };
        // If the caller drops this future now, the next run catches up with the commit.
        self.needs_reconciliation = true;
        let new_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.needs_reconciliation = false;
        self.observed_rev = new_rev;
        self.last_entry_id = Some(epoch_entry_id);
        self.transcript.push(epoch_message);
        self.continuation = None;
        self.active_compacted_transcript = Some(compacted.messages);
        self.bump_planner_cache_epoch()?;

        Ok(CompactionResult {
            before_tokens,
            after_tokens: compacted.tokens,
            messages_before,
            messages_after,
            stage_applied: compacted.stage.rank(),
            continuation_invalidated,
            mode: compacted.mode,
            summary_text: compacted.summary_text,
            structured_artifact: compacted.structured_artifact,
            usage: compacted.usage,
        })
    }

    /// Use the projection of the latest compaction epoch again, if its entry in the transcript
    /// comes after `known_entry_id`. `journal` is the journal as it was stored, and the transcript
    /// must already have every recovered message.
    pub(super) fn restore_compaction_epoch(
        &mut self,
        journal: &[JournalEntry],
        known_entry_id: u64,
    ) {
        let latest = journal
            .iter()
            .filter(|entry| {
                let payload = &entry.payload_json;
                let epoch_entry_id = payload.get(EPOCH_ENTRY_ID_FIELD).and_then(Value::as_u64);
                // Older builds stored neither the entry nor the projection.
                entry.branch_id == self.branch_id
                    && payload.get("kind").and_then(Value::as_str) == Some(EPOCH_KIND)
                    && payload.get(PROJECTION_FIELD).is_some()
                    && epoch_entry_id.is_some_and(|entry_id| entry_id > known_entry_id)
            })
            .max_by_key(|entry| entry.journal_seq);
        let Some(entry) = latest else {
            return;
        };
        match rebuild_projection(&entry.payload_json, &self.transcript) {
            Some(projection) => {
                // Re-redact every restored projection message (including inline summary messages
                // deserialized from `execution_journal`) so imported or pre-rotation secrets never
                // bypass `StreamingLiteralRedactor` on recovery or reconciliation.
                let redacted = projection
                    .into_iter()
                    .map(|mut message| {
                        message.content = self.redact_content_blocks(message.content);
                        message
                    })
                    .collect();
                self.active_compacted_transcript = Some(redacted);
            }
            None => publish_event(
                &self.event_tx,
                EngineEvent::Warning {
                    code: "COMPACTION_EPOCH_UNREADABLE".to_owned(),
                    message: "the last compaction of this session does not fit its transcript, so the full history is used".to_owned(),
                },
            ),
        }
    }

    pub(super) fn compaction_constraints_plan(
        &self,
        mut messages: Vec<CanonicalMessage>,
    ) -> ProviderRequestPlan {
        messages.push(CanonicalMessage {
            entry_id: self.next_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: self.next_turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: "next prompt".to_owned(),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        });
        ProviderRequestPlan {
            session_id: self.session_id,
            branch_id: self.branch_id,
            run_id: self.next_run_id,
            turn_id: self.next_turn_id,
            attempt_id: self.next_attempt_id,
            model: self.model.clone(),
            messages,
            tools: self.tools.descriptors(),
            rendered_contributions: Vec::new(),
            replay_attachments: self.replay_attachments.clone(),
            continuation: None,
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: self.authorization_domain.clone(),
            plan_digest: ContentDigest::sha256_of(b"pending"),
        }
    }
}
