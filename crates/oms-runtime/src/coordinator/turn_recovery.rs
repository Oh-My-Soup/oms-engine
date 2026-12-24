//! Turn recovery policy (`TurnRecoveryPolicy`), explicit `retry_last_turn`, bounded
//! empty-stop / stream-stall / thinking-loop recovery nudges, and integration with
//! `oms_provider_support::{ThinkingLoopDetector, StreamMarkupHealer}` (`[P1-03]`, `CS-37`).

use std::time::Duration;

use oms_contracts::{
    CanonicalMessage, ContentBlock, EffectId, EngineEvent, MessageRole, ProviderFinishReason,
    ProviderTurnResult, TurnId,
};
use oms_provider_support::{
    stream_heal::{StreamHealConfig, StreamMarkupHealer},
    thinking_loop::{ThinkingLoopConfig, ThinkingLoopDetection, ThinkingLoopDetector},
};
use oms_sdk::CancelSignal;

use super::{
    events::publish_event, run_contributions::RunContributions, session::SessionCoordinator,
    turn::TurnSummary,
};
use crate::error::RuntimeError;

/// Hard upper bound on automatic recovery nudges per failure class within a single turn (`CS-37`).
pub const MAX_TURN_RECOVERY_RETRIES: u8 = 4;

/// Default nudge appended when a model stops cleanly with empty text and zero tool calls.
pub const DEFAULT_EMPTY_STOP_NUDGE: &str = "Your previous response stopped with no visible output or tool calls. Please continue and complete the request.";

/// Default nudge appended after a provider stream stalls mid-generation.
pub const DEFAULT_STREAM_STALL_NUDGE: &str = "The previous stream stalled before completing. Please continue cleanly from where you left off.";

/// Default nudge appended after [`oms_provider_support::thinking_loop::ThinkingLoopDetector`]
/// interrupts a degenerate reasoning loop.
pub const DEFAULT_THINKING_LOOP_NUDGE: &str = "Your reasoning entered a repetitive loop and was interrupted. Stop repeating yourself and provide a concise, direct next step or final answer.";

/// Bounded recovery policy governing stream healing, thinking-loop interruption, stream-stall
/// timeouts, and automatic recovery nudges (`[P1-03]`, `CS-37`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnRecoveryPolicy {
    /// Maximum automatic recovery retries when the assistant stops with empty output (`0..=4`).
    pub max_empty_stop_retries: u8,
    /// Maximum automatic recovery retries when the provider stream stalls (`0..=4`).
    pub max_stream_stall_retries: u8,
    /// Maximum automatic recovery retries when a degenerate thinking loop is interrupted (`0..=4`).
    pub max_thinking_loop_retries: u8,
    /// Optional per-chunk stream stall timeout. `None` disables stall timeout detection.
    pub stream_stall_timeout: Option<Duration>,
    /// Optional streaming [`ThinkingLoopConfig`]. `None` disables thinking-loop interruption.
    pub thinking_loop_config: Option<ThinkingLoopConfig>,
    /// Optional [`StreamHealConfig`] healing leaked `<think>`, Harmony, and `DSML` markup.
    pub stream_heal_config: Option<StreamHealConfig>,
    /// Recovery nudge injected after an empty assistant stop.
    pub empty_stop_nudge: String,
    /// Recovery nudge injected after a stream stall.
    pub stream_stall_nudge: String,
    /// Recovery nudge injected after a thinking-loop interruption.
    pub thinking_loop_nudge: String,
}

impl Default for TurnRecoveryPolicy {
    /// Conservative opt-in default preserving legacy 1-shot provider behavior until enabled via
    /// [`Self::standard`] or explicit builder setters.
    fn default() -> Self {
        Self::disabled()
    }
}

impl TurnRecoveryPolicy {
    /// Disabled automatic turn recovery (zero automatic nudges, no stall timer, no stream
    /// rewriting). Explicit [`SessionCoordinator::retry_last_turn`] remains available.
    pub fn disabled() -> Self {
        Self {
            max_empty_stop_retries: 0,
            max_stream_stall_retries: 0,
            max_thinking_loop_retries: 0,
            stream_stall_timeout: None,
            thinking_loop_config: None,
            stream_heal_config: None,
            empty_stop_nudge: DEFAULT_EMPTY_STOP_NUDGE.to_owned(),
            stream_stall_nudge: DEFAULT_STREAM_STALL_NUDGE.to_owned(),
            thinking_loop_nudge: DEFAULT_THINKING_LOOP_NUDGE.to_owned(),
        }
    }

    /// Production Wave 2.0 recovery defaults enabling bounded empty-stop / stream-stall /
    /// thinking-loop recovery along with `ThinkingLoopDetector` and `StreamMarkupHealer`.
    pub fn standard() -> Self {
        Self {
            max_empty_stop_retries: 2,
            max_stream_stall_retries: 2,
            max_thinking_loop_retries: 1,
            stream_stall_timeout: Some(Duration::from_secs(60)),
            thinking_loop_config: Some(ThinkingLoopConfig::default()),
            stream_heal_config: Some(StreamHealConfig::default()),
            empty_stop_nudge: DEFAULT_EMPTY_STOP_NUDGE.to_owned(),
            stream_stall_nudge: DEFAULT_STREAM_STALL_NUDGE.to_owned(),
            thinking_loop_nudge: DEFAULT_THINKING_LOOP_NUDGE.to_owned(),
        }
    }

    /// Configure maximum automatic empty-stop retries (clamped to [`MAX_TURN_RECOVERY_RETRIES`]).
    pub const fn with_empty_stop_retries(mut self, retries: u8) -> Self {
        self.max_empty_stop_retries = if retries > MAX_TURN_RECOVERY_RETRIES {
            MAX_TURN_RECOVERY_RETRIES
        } else {
            retries
        };
        self
    }

    /// Configure maximum automatic stream-stall retries (clamped to [`MAX_TURN_RECOVERY_RETRIES`]).
    pub const fn with_stream_stall_retries(mut self, retries: u8) -> Self {
        self.max_stream_stall_retries = if retries > MAX_TURN_RECOVERY_RETRIES {
            MAX_TURN_RECOVERY_RETRIES
        } else {
            retries
        };
        self
    }

    /// Configure maximum automatic thinking-loop retries (clamped to [`MAX_TURN_RECOVERY_RETRIES`]).
    pub const fn with_thinking_loop_retries(mut self, retries: u8) -> Self {
        self.max_thinking_loop_retries = if retries > MAX_TURN_RECOVERY_RETRIES {
            MAX_TURN_RECOVERY_RETRIES
        } else {
            retries
        };
        self
    }

    /// Configure the optional per-event stream stall timeout.
    pub const fn with_stream_stall_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.stream_stall_timeout = timeout;
        self
    }

    /// Enable or disable [`oms_provider_support::thinking_loop::ThinkingLoopDetector`].
    pub const fn with_thinking_loop_config(mut self, config: Option<ThinkingLoopConfig>) -> Self {
        self.thinking_loop_config = config;
        self
    }

    /// Enable or disable [`StreamMarkupHealer`].
    pub const fn with_stream_heal_config(mut self, config: Option<StreamHealConfig>) -> Self {
        self.stream_heal_config = config;
        self
    }
}

/// Classification of an automatic turn recovery nudge event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnRecoveryTrigger {
    EmptyStop,
    StreamStall,
    ThinkingLoop(ThinkingLoopDetection),
}

/// Per-run bounded retry counter enforcing [`TurnRecoveryPolicy`] caps (`CS-37`).
#[derive(Debug, Clone, Default)]
pub(super) struct TurnRecoveryBudget {
    empty_stop: u8,
    stream_stall: u8,
    thinking_loop: u8,
}

impl TurnRecoveryBudget {
    /// Check whether at least one retry remains for `trigger` without consuming it.
    pub(super) fn has_budget(
        &self,
        policy: &TurnRecoveryPolicy,
        trigger: TurnRecoveryTrigger,
    ) -> bool {
        match trigger {
            TurnRecoveryTrigger::EmptyStop => {
                self.empty_stop < policy.max_empty_stop_retries.min(MAX_TURN_RECOVERY_RETRIES)
            }
            TurnRecoveryTrigger::StreamStall => {
                self.stream_stall
                    < policy
                        .max_stream_stall_retries
                        .min(MAX_TURN_RECOVERY_RETRIES)
            }
            TurnRecoveryTrigger::ThinkingLoop(_) => {
                self.thinking_loop
                    < policy
                        .max_thinking_loop_retries
                        .min(MAX_TURN_RECOVERY_RETRIES)
            }
        }
    }

    /// Attempt to consume one recovery retry for `trigger`, returning the nudge message if budget
    /// remains or `None` if the bounded budget is exhausted.
    pub(super) fn try_consume<'a>(
        &mut self,
        policy: &'a TurnRecoveryPolicy,
        trigger: TurnRecoveryTrigger,
    ) -> Option<&'a str> {
        match trigger {
            TurnRecoveryTrigger::EmptyStop => {
                let cap = policy.max_empty_stop_retries.min(MAX_TURN_RECOVERY_RETRIES);
                if self.empty_stop < cap {
                    self.empty_stop = self.empty_stop.saturating_add(1);
                    Some(policy.empty_stop_nudge.as_str())
                } else {
                    None
                }
            }
            TurnRecoveryTrigger::StreamStall => {
                let cap = policy
                    .max_stream_stall_retries
                    .min(MAX_TURN_RECOVERY_RETRIES);
                if self.stream_stall < cap {
                    self.stream_stall = self.stream_stall.saturating_add(1);
                    Some(policy.stream_stall_nudge.as_str())
                } else {
                    None
                }
            }
            TurnRecoveryTrigger::ThinkingLoop(_) => {
                let cap = policy
                    .max_thinking_loop_retries
                    .min(MAX_TURN_RECOVERY_RETRIES);
                if self.thinking_loop < cap {
                    self.thinking_loop = self.thinking_loop.saturating_add(1);
                    Some(policy.thinking_loop_nudge.as_str())
                } else {
                    None
                }
            }
        }
    }
}

/// Returns `true` if `result` terminated cleanly (`ProviderFinishReason::Stop`) without emitting
/// any non-whitespace visible text or tool calls.
pub(super) fn is_empty_assistant_stop(result: &ProviderTurnResult) -> bool {
    if result.finish_reason != ProviderFinishReason::Stop || !result.tool_calls.is_empty() {
        return false;
    }
    !result.assistant_content.iter().any(|block| match block {
        ContentBlock::Text { text } => !text.trim().is_empty(),
        _ => false,
    })
}

/// Heal leaked reasoning tags, Harmony control tokens, and `DeepSeek` `DSML` markup out of
/// finalized assistant [`ContentBlock`]s using [`StreamMarkupHealer`].
pub(super) fn heal_content_blocks(
    blocks: Vec<ContentBlock>,
    config: StreamHealConfig,
) -> (Vec<ContentBlock>, usize) {
    let mut healed_blocks = Vec::with_capacity(blocks.len());
    let mut stripped_total = 0usize;

    for block in blocks {
        match block {
            ContentBlock::Text { text } => {
                let mut healer = StreamMarkupHealer::with_config(config);
                let first = healer.push(&text);
                let tail = healer.flush();
                let mut thinking = first.thinking_delta;
                thinking.push_str(&tail.thinking_delta);
                let mut visible = first.text_delta;
                visible.push_str(&tail.text_delta);
                stripped_total = stripped_total
                    .saturating_add(first.stripped_tokens)
                    .saturating_add(tail.stripped_tokens);

                if !thinking.trim().is_empty() {
                    healed_blocks.push(ContentBlock::Reasoning {
                        text: thinking,
                        signature: None,
                    });
                }
                if !visible.is_empty() {
                    healed_blocks.push(ContentBlock::Text { text: visible });
                }
            }
            other => healed_blocks.push(other),
        }
    }

    (healed_blocks, stripped_total)
}

/// Inspect finalized [`ContentBlock::Reasoning`] blocks with [`ThinkingLoopDetector`] when a
/// provider returned reasoning without emitting streaming `ReasoningDelta` events.
pub(super) fn detect_thinking_loop_in_blocks(
    blocks: &[ContentBlock],
    config: ThinkingLoopConfig,
) -> Option<ThinkingLoopDetection> {
    let mut detector = ThinkingLoopDetector::new(config);
    for block in blocks {
        if let ContentBlock::Reasoning { text, .. } = block {
            if let Some(hit) = detector.push(text) {
                return Some(hit);
            }
        }
    }
    detector.flush()
}

/// Construct an ephemeral recovery nudge message appended only to the retry
/// [`oms_contracts::ProviderRequestPlan`] without polluting canonical SQLite history.
pub(super) fn build_ephemeral_nudge_message(
    parent_entry_id: Option<u64>,
    turn_id: TurnId,
    nudge_text: String,
    created_at_unix_ms: u64,
) -> CanonicalMessage {
    CanonicalMessage {
        entry_id: 0,
        parent_entry_id,
        turn_id,
        role: MessageRole::User,
        content: vec![ContentBlock::Text { text: nudge_text }],
        created_at_unix_ms,
        injection_receipts: Vec::new(),
    }
}

/// Recovery retry state returned when a turn-recovery nudge schedules another provider attempt.
pub(super) struct ScheduledRecovery {
    pub(super) nudge: String,
    pub(super) controller: oms_kernel::RetryController,
    pub(super) candidate: oms_kernel::CandidateId,
    pub(super) effect_id: EffectId,
}

impl SessionCoordinator {
    /// Prepare a fresh provider retry attempt for a bounded turn-recovery trigger, emitting a
    /// structured warning, rebuilding the pre-delta retry controller, allocating a new
    /// [`EffectId`], and re-staging undelivered prompt contributions.
    pub(super) fn try_prepare_recovery_retry(
        &mut self,
        recovery_budget: &mut TurnRecoveryBudget,
        contributions: &mut RunContributions,
        trigger: TurnRecoveryTrigger,
        warning_code: &str,
        warning_message: String,
    ) -> Result<Option<ScheduledRecovery>, RuntimeError> {
        let Some(nudge) = recovery_budget.try_consume(&self.turn_recovery_policy, trigger) else {
            return Ok(None);
        };
        let nudge_owned = nudge.to_owned();
        publish_event(
            &self.event_tx,
            EngineEvent::Warning {
                code: warning_code.to_owned(),
                message: warning_message,
            },
        );
        let mut next_controller = self.retry_fallback_chain.build_controller()?;
        let next_candidate = next_controller.try_next_candidate()?;
        let next_effect_id = self.allocate_effect_id()?;
        self.restage_undelivered_for_retry(contributions, next_effect_id)?;
        Ok(Some(ScheduledRecovery {
            nudge: nudge_owned,
            controller: next_controller,
            candidate: next_candidate,
            effect_id: next_effect_id,
        }))
    }

    /// Borrow the active [`TurnRecoveryPolicy`].
    pub const fn turn_recovery_policy(&self) -> &TurnRecoveryPolicy {
        &self.turn_recovery_policy
    }

    /// Replace the active [`TurnRecoveryPolicy`] for subsequent turns.
    pub fn set_turn_recovery_policy(&mut self, policy: TurnRecoveryPolicy) {
        self.turn_recovery_policy = policy;
    }

    /// Explicitly retry the last user turn in the active transcript projection.
    ///
    /// Reconciles any interrupted prior run first, extracts the last user prompt from active
    /// history (failing closed if none exists), and executes a fresh turn for that prompt.
    pub async fn retry_last_turn(&mut self) -> Result<TurnSummary, RuntimeError> {
        self.retry_last_turn_cancellable(CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::retry_last_turn`].
    pub async fn retry_last_turn_cancellable(
        &mut self,
        cancel: CancelSignal,
    ) -> Result<TurnSummary, RuntimeError> {
        self.reconcile_interrupted_run().await?;

        let last_user_prompt = self
            .active_history_messages()
            .into_iter()
            .rev()
            .find(|msg| msg.role == MessageRole::User)
            .and_then(|msg| {
                let mut parts = Vec::new();
                for block in &msg.content {
                    if let ContentBlock::Text { text } = block {
                        if !text.trim().is_empty() {
                            parts.push(text.as_str());
                        }
                    }
                }
                if parts.is_empty() {
                    None
                } else {
                    Some(parts.join("\n"))
                }
            })
            .ok_or_else(|| {
                RuntimeError::InvalidArgument(
                    "cannot retry_last_turn: no prior user prompt exists in active transcript"
                        .to_owned(),
                )
            })?;

        self.run_turn_cancellable(&last_user_prompt, cancel).await
    }
}
