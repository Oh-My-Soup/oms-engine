//! Turn recovery policy (`TurnRecoveryPolicy`), explicit `retry_last_turn`, bounded
//! empty-stop / stream-stall / thinking-loop recovery nudges, and integration with
//! `oms_provider_support::{ThinkingLoopDetector, StreamMarkupHealer}` (`CS-37`).

use std::{collections::BTreeMap, time::Duration};

use oms_contracts::{
    ApprovalSeverity, CanonicalMessage, CapabilitySpec, ContentBlock, EffectId,
    EffectLifecycleState, EngineEvent, ExecutionOwner, MessageRole, ProviderFinishReason,
    ProviderTurnResult, SchedulingClass, SpeculationClass, TokenUsage, TurnId,
};
use oms_provider_support::{
    stream_heal::{StreamHealConfig, StreamMarkupHealer},
    thinking_loop::{ThinkingLoopConfig, ThinkingLoopDetection, ThinkingLoopDetector},
};
use oms_sdk::{CancelSignal, SdkError, SessionStore};
use serde_json::Value;

use super::{
    events::publish_event, run_contributions::RunContributions, session::SessionCoordinator,
    turn::TurnSummary,
};
use crate::{
    error::RuntimeError,
    tool_host::{ToolBackend, ToolRegistry},
};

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
/// timeouts, and automatic recovery nudges (`CS-37`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnRecoveryPolicy {
    /// Maximum automatic recovery retries when the assistant stops with empty output (`0..=4`).
    pub max_empty_stop_retries: u8,
    /// Maximum automatic recovery retries when the provider stream stalls (`0..=4`).
    pub max_stream_stall_retries: u8,
    /// Maximum automatic recovery retries when a degenerate thinking loop is interrupted (`0..=4`).
    pub max_thinking_loop_retries: u8,
    /// Optional timeout waiting for the first stream event from the provider (covers slow
    /// reasoning models whose providers buffer events prior to the first visible delta).
    /// `None` disables the pre-first-event timeout.
    pub first_event_timeout: Option<Duration>,
    /// Optional inter-event stream stall timeout enforced *after* the first stream event arrives.
    /// `None` disables inter-event stall timeout detection.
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
            first_event_timeout: None,
            stream_stall_timeout: None,
            thinking_loop_config: None,
            stream_heal_config: None,
            empty_stop_nudge: DEFAULT_EMPTY_STOP_NUDGE.to_owned(),
            stream_stall_nudge: DEFAULT_STREAM_STALL_NUDGE.to_owned(),
            thinking_loop_nudge: DEFAULT_THINKING_LOOP_NUDGE.to_owned(),
        }
    }

    /// Production recovery defaults enabling bounded empty-stop, stream-stall, and
    /// thinking-loop recovery along with `ThinkingLoopDetector` and `StreamMarkupHealer`.
    pub fn standard() -> Self {
        Self {
            max_empty_stop_retries: 2,
            max_stream_stall_retries: 2,
            max_thinking_loop_retries: 1,
            first_event_timeout: Some(Duration::from_secs(300)),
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

    /// Configure the optional pre-first-event timeout (before the first stream event arrives).
    pub const fn with_first_event_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.first_event_timeout = timeout;
        self
    }

    /// Configure the optional inter-event stream stall timeout (started once the first stream
    /// event arrives).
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

/// Returns `true` if `result` terminated cleanly (`ProviderFinishReason::Stop`) without any
/// visible assistant content (non-whitespace text, image, artifact, or tool call), delegating
/// to the canonical [`oms_provider_support::has_visible_assistant_content`] helper (`CS-34`,
/// `CS-85`).
pub(super) fn is_empty_assistant_stop(result: &ProviderTurnResult) -> bool {
    result.finish_reason == ProviderFinishReason::Stop
        && !oms_provider_support::has_visible_assistant_content(result)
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
    ///
    /// - Reconciles any interrupted prior run first.
    /// - Fails closed (`R13`) if the prior turn left any [`EffectLifecycleState::OutcomeUnknown`]
    ///   entry or dispatched any non-idempotent (`SchedulingClass != Read`) host tool batch.
    /// - Reuses an already-committed trailing `User` message when the prior turn failed before
    ///   committing an `Assistant` reply (never duplicating back-to-back `User` messages).
    pub async fn retry_last_turn_cancellable(
        &mut self,
        cancel: CancelSignal,
    ) -> Result<TurnSummary, RuntimeError> {
        self.reconcile_interrupted_run().await?;

        let history = self.active_history_messages();
        let Some((last_user_idx, last_user_msg)) = history
            .iter()
            .enumerate()
            .rev()
            .find(|(_, msg)| msg.role == MessageRole::User)
        else {
            return Err(RuntimeError::InvalidArgument(
                "cannot retry_last_turn: no prior user prompt exists in active transcript"
                    .to_owned(),
            ));
        };

        let last_user_turn_id = last_user_msg.turn_id;
        let mut parts = Vec::new();
        for block in &last_user_msg.content {
            if let ContentBlock::Text { text } = block {
                if !text.trim().is_empty() {
                    parts.push(text.as_str());
                }
            }
        }
        if parts.is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "cannot retry_last_turn: last user message has no text content".to_owned(),
            ));
        }
        let last_user_prompt = parts.join("\n");

        // Enforce R13 fail-closed safety: never blindly replay after a tool OutcomeUnknown,
        // crash-recovered OutcomeUnknown, an unresolved post-delta / cancelled / stalled /
        // disconnected / acknowledged provider OutcomeUnknown, or any tool batch that is not
        // strictly proven read-only and non-effectful.
        let journal = self.store.load_journal(self.session_id).await?;
        let mut resolved_provider_seq: BTreeMap<TurnId, u64> = BTreeMap::new();
        for entry in &journal {
            if entry.branch_id != self.branch_id || entry.turn_id < last_user_turn_id {
                continue;
            }
            let kind = entry.payload_json.get("kind").and_then(Value::as_str);
            let is_clean_completion = (kind == Some("provider_response_received")
                && entry.state == EffectLifecycleState::Completed)
                || (kind == Some("assistant_turn_recorded")
                    && entry.state == EffectLifecycleState::Recorded);
            if is_clean_completion {
                resolved_provider_seq
                    .entry(entry.turn_id)
                    .and_modify(|max_seq| *max_seq = (*max_seq).max(entry.journal_seq))
                    .or_insert(entry.journal_seq);
            }
        }

        for entry in &journal {
            if entry.branch_id != self.branch_id || entry.turn_id < last_user_turn_id {
                continue;
            }
            if entry.state == EffectLifecycleState::OutcomeUnknown {
                let kind = entry.payload_json.get("kind").and_then(Value::as_str);
                if kind == Some("side_question_error") {
                    continue;
                }
                let is_tool_effect = entry.logical_call_id.is_some();
                let is_crash_recovered = kind == Some("crash_recovery_outcome_unknown");
                if is_tool_effect || is_crash_recovered {
                    return Err(RuntimeError::InvalidArgument(format!(
                        "cannot retry_last_turn: prior turn {} contains an OutcomeUnknown effect (journal_seq {})",
                        entry.turn_id.as_u64(),
                        entry.journal_seq
                    )));
                }
                if kind == Some("provider_turn_error") {
                    // An earlier pre-delta recovery attempt (such as an acknowledged EmptyStop)
                    // that was cleanly superseded by a later completed response on the same turn
                    // must not block retrying the completed turn.
                    let superseded_by_clean_response = resolved_provider_seq
                        .get(&entry.turn_id)
                        .is_some_and(|&completed_seq| completed_seq > entry.journal_seq);
                    if superseded_by_clean_response {
                        continue;
                    }
                    let safe_unacknowledged_rejection =
                        entry.payload_json.get("acknowledged_at_unix_ms").is_none()
                            && entry
                                .payload_json
                                .get("emitted_any_delta")
                                .and_then(Value::as_bool)
                                == Some(false)
                            && entry.payload_json.get("cancelled").and_then(Value::as_bool)
                                == Some(false)
                            && entry
                                .payload_json
                                .get("stream_stalled")
                                .and_then(Value::as_bool)
                                == Some(false)
                            && entry
                                .payload_json
                                .get("disconnected")
                                .and_then(Value::as_bool)
                                == Some(false);
                    if !safe_unacknowledged_rejection {
                        return Err(RuntimeError::InvalidArgument(format!(
                            "cannot retry_last_turn: prior turn {} ended with an unresolved OutcomeUnknown provider error (journal_seq {})",
                            entry.turn_id.as_u64(),
                            entry.journal_seq
                        )));
                    }
                } else {
                    return Err(RuntimeError::InvalidArgument(format!(
                        "cannot retry_last_turn: prior turn {} contains an OutcomeUnknown effect (journal_seq {})",
                        entry.turn_id.as_u64(),
                        entry.journal_seq
                    )));
                }
            }
            if entry.logical_call_id.is_some()
                && matches!(
                    entry.state,
                    EffectLifecycleState::DispatchCommitted
                        | EffectLifecycleState::Dispatched
                        | EffectLifecycleState::Completed
                        | EffectLifecycleState::Failed
                )
            {
                let tool_name = entry.payload_json.get("tool_name").and_then(Value::as_str);
                let args = entry.payload_json.get("arguments_json");
                if !is_replay_safe_read_tool(&self.tools, tool_name, args) {
                    return Err(RuntimeError::InvalidArgument(format!(
                        "cannot retry_last_turn: prior turn {} dispatched non-idempotent or effectful tool `{}`",
                        entry.turn_id.as_u64(),
                        tool_name.unwrap_or("unknown")
                    )));
                }
            }
        }

        // Only commit a fresh User message when the prior turn already produced a completed final
        // Assistant reply (without pending host tool calls). If the prior turn failed before a
        // final reply — including after a Read tool batch or after leaving a Developer notice —
        // reuse the existing User prompt instead of duplicating it.
        let tail = history
            .get(last_user_idx.saturating_add(1)..)
            .unwrap_or_default();
        let has_final_assistant_reply = tail
            .iter()
            .rev()
            .find(|msg| matches!(msg.role, MessageRole::Assistant | MessageRole::Tool))
            .is_some_and(|msg| {
                msg.role == MessageRole::Assistant
                    && !msg.content.iter().any(|block| {
                        matches!(
                            block,
                            ContentBlock::ToolCall(spec)
                                if spec.execution_owner == ExecutionOwner::Host
                        )
                    })
            });
        self.run_turn_cancellable_with_user_mode(
            &last_user_prompt,
            has_final_assistant_reply,
            cancel,
        )
        .await
    }
}

fn is_replay_safe_read_tool(
    tools: &ToolRegistry,
    tool_name: Option<&str>,
    arguments: Option<&Value>,
) -> bool {
    let Some(reg) = tool_name.and_then(|name| tools.get(name)) else {
        return false;
    };
    if reg.descriptor.scheduling_class != SchedulingClass::Read {
        return false;
    }
    if !matches!(
        reg.descriptor.speculation_class,
        SpeculationClass::Pure | SpeculationClass::SnapshotRead | SpeculationClass::None
    ) {
        return false;
    }
    if reg.descriptor.approval_severity > ApprovalSeverity::Low {
        return false;
    }
    if let ToolBackend::ConfinedRpc(handle) = &reg.backend {
        if handle.sandbox_severity() > ApprovalSeverity::Low {
            return false;
        }
    }
    if !reg
        .descriptor
        .required_capabilities
        .iter()
        .all(is_read_only_capability)
    {
        return false;
    }
    if let Some(args) = arguments {
        let Ok(dynamic_caps) = reg.call_capabilities(args) else {
            return false;
        };
        if !dynamic_caps.iter().all(is_read_only_capability) {
            return false;
        }
    }
    true
}

const fn is_read_only_capability(capability: &CapabilitySpec) -> bool {
    matches!(
        capability,
        CapabilitySpec::FsRead { .. }
            | CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::ArtifactRead { .. }
    )
}

pub(super) fn extract_text_from_blocks(blocks: &[ContentBlock]) -> String {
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

pub(super) fn accumulate_usage(total: &mut TokenUsage, delta: TokenUsage) {
    total.input_tokens = total.input_tokens.saturating_add(delta.input_tokens);
    total.output_tokens = total.output_tokens.saturating_add(delta.output_tokens);
    total.cached_input_tokens = total
        .cached_input_tokens
        .saturating_add(delta.cached_input_tokens);
    total.reasoning_tokens = total
        .reasoning_tokens
        .saturating_add(delta.reasoning_tokens);
}

pub(super) fn runtime_error_code(err: &RuntimeError) -> &'static str {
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
