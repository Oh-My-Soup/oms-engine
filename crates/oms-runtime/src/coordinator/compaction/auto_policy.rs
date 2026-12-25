//! Automatic, mid-turn, post-turn, and context-overflow compaction policy helpers on
//! [`SessionCoordinator`].

use oms_compaction_kernel::fits_hysteresis_budget;
use oms_contracts::CanonicalMessage;
use oms_kernel::KernelError;
use oms_sdk::CancelSignal;

use super::{
    CompactionPolicyConfig, CompactionRequest, CompactionResult, staging::estimate_message_tokens,
};
use crate::{coordinator::session::SessionCoordinator, error::RuntimeError};

impl SessionCoordinator {
    /// Returns `true` if automatic compaction should trigger for `context_window_tokens` under
    /// [`Self::compaction_policy`].
    pub fn should_auto_compact(&self, context_window_tokens: u64) -> bool {
        self.compaction_policy
            .should_trigger(self.estimated_history_tokens(), context_window_tokens)
    }

    /// Run automatic compaction when [`Self::should_auto_compact`] triggers for
    /// `context_window_tokens`, returning `Ok(None)` when below threshold or disabled.
    pub async fn maybe_auto_compact(
        &mut self,
        context_window_tokens: u64,
    ) -> Result<Option<CompactionResult>, RuntimeError> {
        self.maybe_auto_compact_cancellable(context_window_tokens, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::maybe_auto_compact`].
    pub async fn maybe_auto_compact_cancellable(
        &mut self,
        context_window_tokens: u64,
        cancel: CancelSignal,
    ) -> Result<Option<CompactionResult>, RuntimeError> {
        self.maybe_auto_compact_with_observed_tokens_cancellable(
            context_window_tokens,
            self.estimated_history_tokens(),
            cancel,
        )
        .await
    }

    /// Run automatic compaction against `context_window_tokens` using `observed_tokens`
    /// (typically `provider_context_tokens.max(estimated_history_tokens)` after a turn),
    /// deriving a hysteresis-consistent target budget so neither low `threshold_ratio` values nor
    /// local-estimator underestimation silently no-op at Stage 0.
    pub async fn maybe_auto_compact_with_observed_tokens(
        &mut self,
        context_window_tokens: u64,
        observed_tokens: u64,
    ) -> Result<Option<CompactionResult>, RuntimeError> {
        self.maybe_auto_compact_with_observed_tokens_cancellable(
            context_window_tokens,
            observed_tokens,
            CancelSignal::never(),
        )
        .await
    }

    /// Cooperative-cancellable variant of [`Self::maybe_auto_compact_with_observed_tokens`].
    pub async fn maybe_auto_compact_with_observed_tokens_cancellable(
        &mut self,
        context_window_tokens: u64,
        observed_tokens: u64,
        cancel: CancelSignal,
    ) -> Result<Option<CompactionResult>, RuntimeError> {
        let estimated = self.estimated_history_tokens();
        let effective_observed = observed_tokens.max(estimated);
        if !self
            .compaction_policy
            .should_trigger(effective_observed, context_window_tokens)
            || estimated == 0
        {
            return Ok(None);
        }

        let (primary_limit, fallback_limit) = self.compaction_policy.auto_compaction_target_limits(
            context_window_tokens,
            estimated,
            effective_observed,
        );

        let primary_req = CompactionRequest {
            context_limit_tokens: primary_limit,
            mode: self.compaction_policy.default_mode,
            focus: None,
            force_below_hysteresis: false,
        };
        match self
            .compact_session_with_options_cancellable(primary_req, cancel.clone())
            .await
        {
            Ok(result) => Ok(Some(result)),
            Err(RuntimeError::Kernel(KernelError::CompactionBudgetInfeasible)) => {
                if let Some(break_even) = fallback_limit {
                    let retry_req = CompactionRequest {
                        context_limit_tokens: break_even,
                        mode: self.compaction_policy.default_mode,
                        focus: None,
                        force_below_hysteresis: false,
                    };
                    return self
                        .compact_session_with_options_cancellable(retry_req, cancel)
                        .await
                        .map(Some);
                }
                Err(RuntimeError::Kernel(
                    KernelError::CompactionBudgetInfeasible,
                ))
            }
            Err(err) => Err(err),
        }
    }

    /// Context-overflow recovery helper invoked when a provider reports context-length exceeded.
    ///
    /// Computes an effective target budget strictly tighter than the current estimated history
    /// size when local heuristics underestimate provider tokenization, ensuring history shrinks
    /// while preserving verified `oms-compaction-kernel` invariants.
    pub async fn compact_on_overflow(
        &mut self,
        context_limit_tokens: u64,
        focus: Option<&str>,
    ) -> Result<CompactionResult, RuntimeError> {
        self.compact_on_overflow_cancellable(context_limit_tokens, focus, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::compact_on_overflow`].
    pub async fn compact_on_overflow_cancellable(
        &mut self,
        context_limit_tokens: u64,
        focus: Option<&str>,
        cancel: CancelSignal,
    ) -> Result<CompactionResult, RuntimeError> {
        if context_limit_tokens == 0 {
            return Err(RuntimeError::InvalidArgument(
                "context_limit_tokens must be > 0".to_owned(),
            ));
        }
        let current_tokens = self.estimated_history_tokens();
        let tightened_limit =
            if current_tokens > 0 && fits_hysteresis_budget(current_tokens, context_limit_tokens) {
                // Local estimator underestimated provider tokenization; tighten budget to 75% of
                // current estimated tokens so compaction drops unprotected history cleanly.
                current_tokens.saturating_mul(3).div_ceil(4).max(1)
            } else {
                context_limit_tokens
            };

        let mut req = CompactionRequest {
            context_limit_tokens: tightened_limit,
            mode: self.compaction_policy.default_mode,
            focus: focus.map(str::to_owned),
            force_below_hysteresis: true,
        };
        // Even if manual below-hysteresis is disabled, overflow recovery must be able to shrink.
        let prev_allow = self.compaction_policy.allow_manual_below_hysteresis;
        self.compaction_policy.allow_manual_below_hysteresis = true;
        let outcome = self
            .compact_session_with_options_cancellable(req.clone(), cancel.clone())
            .await;
        if let Err(err) = &outcome {
            if !matches!(err, RuntimeError::Cancelled) && tightened_limit < context_limit_tokens {
                // Retry against full `context_limit_tokens` if tightened target was infeasible for protected spans.
                req.context_limit_tokens = context_limit_tokens;
                let retry_outcome = self
                    .compact_session_with_options_cancellable(req, cancel)
                    .await;
                self.compaction_policy.allow_manual_below_hysteresis = prev_allow;
                return retry_outcome;
            }
        }
        self.compaction_policy.allow_manual_below_hysteresis = prev_allow;
        outcome
    }

    /// Borrow the active [`CompactionPolicyConfig`].
    pub const fn compaction_policy(&self) -> &CompactionPolicyConfig {
        &self.compaction_policy
    }

    /// Update the active [`CompactionPolicyConfig`] after validating its bounds.
    pub fn set_compaction_policy(
        &mut self,
        policy: CompactionPolicyConfig,
    ) -> Result<(), RuntimeError> {
        policy.validate()?;
        self.compaction_policy = policy;
        Ok(())
    }

    /// Estimated size of the history that the next request sends, as compaction measures it. The
    /// system instructions and the tool descriptions are not part of it.
    pub fn estimated_history_tokens(&self) -> u64 {
        self.active_history_messages()
            .iter()
            .map(estimate_message_tokens)
            .fold(0, u64::saturating_add)
    }

    /// Active canonical or compacted messages strictly after any in-place reset boundary.
    pub(in crate::coordinator) fn active_history_messages(&self) -> Vec<CanonicalMessage> {
        let base = self
            .active_compacted_transcript
            .as_deref()
            .unwrap_or(&self.transcript);
        if self.context_reset_after_entry_id == 0 {
            base.to_vec()
        } else {
            base.iter()
                .filter(|msg| msg.entry_id > self.context_reset_after_entry_id)
                .cloned()
                .collect()
        }
    }
}
