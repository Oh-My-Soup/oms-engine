//! Verus-verified [`oms_kernel::RetryController`] + ordered [`RetryFallbackChain`] governing
//! bounded, strictly pre-delta provider retries and model/provider fallbacks (`R9`, `R13`).

use std::{
    collections::hash_map::RandomState,
    hash::BuildHasher,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use oms_contracts::CapabilitySpec;
use oms_kernel::{CandidateId, RetryController};
use oms_provider_support::{RetryPolicy, compute_backoff_delay, is_retryable_sdk_error};
use oms_sdk::{Provider, SdkError};

use super::compaction::is_context_overflow_error;
use crate::error::RuntimeError;

/// Hard upper bound on ordered fallback targets in one [`RetryFallbackChain`] (`CS-37`).
pub const MAX_FALLBACK_TARGETS: usize = 8;

/// One ordered fallback model/provider target attempted after the primary exhausts its pre-delta
/// retry budget (or times out).
#[derive(Clone)]
pub struct FallbackTarget {
    pub model: String,
    pub provider: Arc<dyn Provider>,
    pub capabilities: Vec<CapabilitySpec>,
}

impl std::fmt::Debug for FallbackTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackTarget")
            .field("model", &self.model)
            .field("provider_id", &self.provider.provider_id())
            .field("capabilities_count", &self.capabilities.len())
            .finish()
    }
}

impl FallbackTarget {
    /// Construct a fallback target bound to `model` and `provider`.
    ///
    /// It declares no capabilities. A session with provider capabilities refuses to call it until
    /// [`Self::with_capabilities`] declares what it needs.
    pub fn new(model: impl Into<String>, provider: Arc<dyn Provider>) -> Self {
        Self {
            model: model.into(),
            provider,
            capabilities: Vec::new(),
        }
    }

    /// Declare trusted provider capabilities enforced by admission checks before dispatch.
    pub fn with_capabilities(mut self, capabilities: Vec<CapabilitySpec>) -> Self {
        self.capabilities = capabilities;
        self
    }
}

/// Bounded pre-delta retry policy paired with an ordered chain of [`FallbackTarget`]s, driven
/// strictly through the Verus-verified [`oms_kernel::RetryController`].
#[derive(Debug, Clone)]
pub struct RetryFallbackChain {
    policy: RetryPolicy,
    fallbacks: Vec<FallbackTarget>,
}

impl Default for RetryFallbackChain {
    /// Single attempt on the primary provider with zero retries or fallbacks (preserves legacy
    /// default behavior until explicitly opted in).
    fn default() -> Self {
        Self {
            policy: RetryPolicy::no_retry(),
            fallbacks: Vec::new(),
        }
    }
}

impl RetryFallbackChain {
    /// Create a retry/fallback chain with `policy` and zero fallback targets.
    pub const fn new(policy: RetryPolicy) -> Self {
        Self {
            policy,
            fallbacks: Vec::new(),
        }
    }

    /// Append an ordered [`FallbackTarget`], failing closed if [`MAX_FALLBACK_TARGETS`] would
    /// be exceeded or `model` is empty (`CS-37`).
    pub fn with_fallback(mut self, target: FallbackTarget) -> Result<Self, RuntimeError> {
        if target.model.trim().is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "fallback target model must not be empty".to_owned(),
            ));
        }
        if self.fallbacks.len() >= MAX_FALLBACK_TARGETS {
            return Err(RuntimeError::InvalidArgument(format!(
                "retry fallback chain exceeds maximum of {MAX_FALLBACK_TARGETS} targets"
            )));
        }
        self.fallbacks.push(target);
        Ok(self)
    }

    /// Borrow the clamped [`RetryPolicy`].
    pub const fn policy(&self) -> &RetryPolicy {
        &self.policy
    }

    /// Borrow ordered fallback targets (excluding the coordinator's primary target).
    pub fn fallbacks(&self) -> &[FallbackTarget] {
        &self.fallbacks
    }

    /// Maximum retries allowed per candidate (`max_attempts - 1`).
    pub const fn retries_per_candidate(&self) -> u32 {
        self.policy.max_attempts().saturating_sub(1)
    }

    /// Instantiate the Verus-verified [`RetryController`] covering `[primary, fallback_1, ...]`
    /// with a finite lexicographically-bounded total retry budget.
    ///
    /// Candidate `1` maps to the primary provider; candidates `2..=N` map to `fallbacks[idx - 2]`.
    pub fn build_controller(&self) -> Result<RetryController, RuntimeError> {
        let total_candidates = 1usize.saturating_add(self.fallbacks.len());
        let mut candidate_ids = Vec::with_capacity(total_candidates);
        for index in 1..=total_candidates {
            candidate_ids.push(CandidateId::new(index as u64));
        }
        let per_candidate_retries = u64::from(self.retries_per_candidate());
        let total_budget = per_candidate_retries.saturating_mul(total_candidates as u64);
        Ok(RetryController::new(candidate_ids, total_budget)?)
    }

    /// Resolve a verified [`CandidateId`] back to either the primary coordinator target (`None`)
    /// or a fallback target (`Some(&FallbackTarget)`).
    pub fn fallback_for_candidate(&self, candidate_id: CandidateId) -> Option<&FallbackTarget> {
        let raw = candidate_id.as_u64();
        if raw <= 1 {
            return None;
        }
        let index = usize::try_from(raw.saturating_sub(2)).ok()?;
        self.fallbacks.get(index)
    }

    /// Compute the jittered delay before retry `retry_index` (0-based) for `error`, honoring any
    /// structured server `Retry-After` duration.
    ///
    /// Returns `None` when the required delay exceeds `self.policy.max_delay()` or would push
    /// `cumulative_wait` past `self.policy.max_total_wait()`, signalling the caller to fail fast
    /// or move immediately to the next fallback candidate instead of clamping or sleeping past
    /// the budget.
    pub fn retry_delay_for_error(
        &self,
        retry_index: u32,
        error: &SdkError,
        cumulative_wait: Duration,
    ) -> Option<Duration> {
        let retry_after = match error {
            SdkError::ProviderRejected { retry_after, .. } => *retry_after,
            _ => None,
        };
        let jitter_unit = sample_jitter_unit(retry_index);
        let delay = compute_backoff_delay(retry_index, retry_after, &self.policy, jitter_unit);
        if delay > self.policy.max_delay() {
            return None;
        }
        if cumulative_wait.saturating_add(delay) > self.policy.max_total_wait() {
            return None;
        }
        Some(delay)
    }
}

/// Sample a pseudo-random unit jitter value in `[0.0, 1.0]` using OS-seeded `RandomState`
/// combined with the current wall clock so concurrent retry loops desynchronize without requiring
/// extra RNG dependencies.
fn sample_jitter_unit(retry_index: u32) -> f64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |elapsed| elapsed.as_nanos());
    let sample = RandomState::new().hash_one((nanos, retry_index));
    // Map the top 32 bits onto `[0.0, 1.0]`.
    f64::from((sample >> 32) as u32) / f64::from(u32::MAX)
}

/// Classify whether a pre-delta [`SdkError`] is eligible for bounded same-provider retry under
/// [`RetryFallbackChain`].
///
/// Delegates to [`oms_provider_support::is_retryable_sdk_error`] (`CS-85`) while excluding
/// context-overflow errors (which route to overflow compaction). In particular,
/// [`SdkError::TimedOut`] is NOT repeated on the same provider so timed-out requests are never
/// double-billed at the original provider.
pub fn is_retryable_provider_error(error: &SdkError) -> bool {
    !is_context_overflow_error(error) && is_retryable_sdk_error(error)
}

/// Classify whether a pre-delta [`SdkError`] may fail over to the next configured fallback target
/// in [`RetryFallbackChain`].
///
/// Includes [`SdkError::TimedOut`] in addition to [`is_retryable_provider_error`] because moving
/// to a distinct fallback target does not repeat the timed-out request at the primary provider.
pub fn is_fallback_eligible_provider_error(error: &SdkError) -> bool {
    is_retryable_provider_error(error) || matches!(error, SdkError::TimedOut(_))
}
