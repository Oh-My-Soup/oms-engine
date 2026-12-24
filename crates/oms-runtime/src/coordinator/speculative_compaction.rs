//! Warm-prefix idle compaction gate ([`IdleCompactionGate`]) and async background
//! pre-computation handle ([`SpeculativeCompactionHandle`], `[P1-03]`).

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use async_trait::async_trait;
use oms_contracts::CompactionMode;
use tokio::task::JoinHandle;

use super::{
    compaction::{
        CompactionRequest, CompactionResult, CompactionSummarizer, CompactionSummaryOutput,
        CompactionSummaryRequest, LocalHandoffSummarizer,
    },
    session::{SessionCoordinator, now_unix_ms},
};
use crate::error::RuntimeError;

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

/// Handle to an asynchronous background compaction summary pre-computation that is strictly
/// invalidated if the session transcript advances past `(base_revision, base_last_entry_id)`.
pub struct SpeculativeCompactionHandle {
    base_revision: u64,
    base_last_entry_id: Option<u64>,
    request: CompactionRequest,
    invalidated: Arc<AtomicBool>,
    task: Option<JoinHandle<Result<CompactionSummaryOutput, RuntimeError>>>,
}

impl std::fmt::Debug for SpeculativeCompactionHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SpeculativeCompactionHandle")
            .field("base_revision", &self.base_revision)
            .field("base_last_entry_id", &self.base_last_entry_id)
            .field("invalidated", &self.invalidated.load(Ordering::Acquire))
            .field("is_finished", &self.is_finished())
            .finish_non_exhaustive()
    }
}

impl SpeculativeCompactionHandle {
    /// Spawn a background pre-computation task bound strictly to `(base_revision, base_last_entry_id)`.
    pub fn start(
        base_revision: u64,
        base_last_entry_id: Option<u64>,
        request: CompactionRequest,
        summary_request: CompactionSummaryRequest,
        summarizer: Arc<dyn CompactionSummarizer>,
    ) -> Self {
        let invalidated = Arc::new(AtomicBool::new(false));
        let invalidated_bg = Arc::clone(&invalidated);
        let task = tokio::spawn(async move {
            if invalidated_bg.load(Ordering::Acquire) {
                return Err(RuntimeError::Cancelled);
            }
            summarizer.summarize(summary_request).await
        });
        Self {
            base_revision,
            base_last_entry_id,
            request,
            invalidated,
            task: Some(task),
        }
    }

    /// Revision of the session snapshot against which pre-computation started.
    pub const fn base_revision(&self) -> u64 {
        self.base_revision
    }

    /// Tip transcript `entry_id` against which pre-computation started.
    pub const fn base_last_entry_id(&self) -> Option<u64> {
        self.base_last_entry_id
    }

    /// Borrow the compaction request bound to this speculative handle.
    pub const fn request(&self) -> &CompactionRequest {
        &self.request
    }

    /// Returns `true` iff this handle has not been invalidated AND matches the live session state.
    pub fn is_valid_for(&self, current_revision: u64, current_last_entry_id: Option<u64>) -> bool {
        !self.invalidated.load(Ordering::Acquire)
            && self.base_revision == current_revision
            && self.base_last_entry_id == current_last_entry_id
    }

    /// Returns `true` if the background pre-computation task has completed.
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Explicitly invalidate and abort the background pre-computation.
    pub fn invalidate(&mut self) {
        self.invalidated.store(true, Ordering::Release);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }

    /// Await the pre-computed summary ONLY if the transcript has NOT advanced past
    /// `(base_revision, base_last_entry_id)`.
    ///
    /// Returns `Ok(None)` and aborts the background work if invalidated or stale.
    pub async fn await_if_valid(
        mut self,
        current_revision: u64,
        current_last_entry_id: Option<u64>,
    ) -> Result<Option<CompactionSummaryOutput>, RuntimeError> {
        if !self.is_valid_for(current_revision, current_last_entry_id) {
            self.invalidate();
            return Ok(None);
        }
        let Some(handle) = self.task.take() else {
            return Ok(None);
        };
        let output = handle.await.map_err(|error| {
            RuntimeError::Internal(format!("speculative compaction task failed: {error}"))
        })??;
        if !self.is_valid_for(current_revision, current_last_entry_id) {
            return Ok(None);
        }
        Ok(Some(output))
    }
}

impl Drop for SpeculativeCompactionHandle {
    fn drop(&mut self) {
        self.invalidate();
    }
}

struct PrecomputedSummarizer {
    output: CompactionSummaryOutput,
}

#[async_trait]
impl CompactionSummarizer for PrecomputedSummarizer {
    async fn summarize(
        &self,
        _request: CompactionSummaryRequest,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        Ok(self.output.clone())
    }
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
    /// transcript snapshot `(observed_rev, last_entry_id)`.
    ///
    /// Returns `Ok(None)` when the active transcript is empty.
    pub fn start_speculative_compaction(
        &self,
        request: CompactionRequest,
    ) -> Result<Option<SpeculativeCompactionHandle>, RuntimeError> {
        if request.context_limit_tokens == 0 {
            return Err(RuntimeError::InvalidArgument(
                "context_limit_tokens must be > 0".to_owned(),
            ));
        }
        let history = self.active_history_messages();
        if history.is_empty() {
            return Ok(None);
        }
        let split_at = history.len() / 2;
        let (dropped, retained) = history.split_at(split_at.max(1).min(history.len()));
        let summary_req = CompactionSummaryRequest {
            session_id: self.session_id,
            branch_id: self.branch_id,
            model: self.model.clone(),
            mode: request.mode,
            dropped_messages: dropped.to_vec(),
            retained_messages: retained.to_vec(),
            focus: request.focus.clone(),
            target_token_budget: request.context_limit_tokens.saturating_mul(2) / 5,
            context_limit_tokens: request.context_limit_tokens,
        };
        let summarizer: Arc<dyn CompactionSummarizer> =
            match (request.mode, &self.compaction_summarizer) {
                (CompactionMode::LocalHandoff, _) | (_, None) => Arc::new(LocalHandoffSummarizer),
                (_, Some(configured)) => Arc::clone(configured),
            };
        Ok(Some(SpeculativeCompactionHandle::start(
            self.observed_rev,
            self.last_entry_id,
            request,
            summary_req,
            summarizer,
        )))
    }

    /// Adopt a previously launched [`SpeculativeCompactionHandle`] ONLY if the transcript has not
    /// advanced since pre-computation started; returns `Ok(None)` if invalidated by new turns.
    pub async fn apply_speculative_compaction(
        &mut self,
        handle: SpeculativeCompactionHandle,
    ) -> Result<Option<CompactionResult>, RuntimeError> {
        let request = handle.request().clone();
        let Some(precomputed) = handle
            .await_if_valid(self.observed_rev, self.last_entry_id)
            .await?
        else {
            return Ok(None);
        };
        let summarizer = PrecomputedSummarizer {
            output: precomputed,
        };
        let result = self
            .compact_session_with_summarizer(request, &summarizer)
            .await?;
        if let Some(gate) = self.idle_compaction_gate.as_mut() {
            gate.mark_compacted(self.observed_rev, now_unix_ms());
        }
        Ok(Some(result))
    }
}
