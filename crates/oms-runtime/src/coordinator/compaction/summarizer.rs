//! Pluggable LLM and local-handoff compaction summarizers, `HandoffCompaction` hook,
//! auto-compaction policy configuration, and structured context-overflow detection.

use std::{collections::BTreeSet, fmt::Write, sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_contracts::{
    AttemptId, AuthorizationDomain, BranchId, CanonicalMessage, CapabilitySpec, CompactionMode,
    ContentBlock, LeaseEpoch, MessageRole, ProviderEvent, ProviderRequestPlan, ProviderTurnResult,
    RunId, SessionId, TokenUsage, ToolOutcome, TurnId,
};
use oms_sdk::{CancelSignal, Provider, SdkError};
use oms_security_runtime::{LiveEpochFence, StreamingLiteralRedactor};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::{
    coordinator::{
        request_plan::{seal_plan, unsealed_digest},
        session::now_unix_ms,
        turn::extract_text_from_blocks,
    },
    error::RuntimeError,
};

/// Default automatic compaction threshold ratio of model context window (`80%`).
pub const DEFAULT_AUTO_COMPACTION_THRESHOLD_RATIO: f64 = 0.80;

/// Default token reserve kept available for the upcoming prompt and assistant response.
pub const DEFAULT_COMPACTION_RESERVE_TOKENS: u64 = 8_192;

/// Default wall-clock deadline for one compaction summarization call (`CS-37`).
pub const DEFAULT_COMPACTION_SUMMARY_TIMEOUT: Duration = Duration::from_secs(60);

/// Hard cap on dropped messages rendered verbatim into a summarization prompt (`CS-37`).
const MAX_SUMMARIZER_INPUT_MESSAGES: usize = 256;

/// Hard cap on characters per individual message excerpt fed to a summarizer (`CS-37`).
const MAX_EXCERPT_CHARS_PER_MESSAGE: usize = 1_200;

/// Explicit token budget for a compaction summary so `0` (no room left under the hysteresis
/// ceiling) is never confused with an unbounded summary (`CS-34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryTokenBudget {
    /// No explicit token ceiling beyond provider limits.
    Unbounded,
    /// Hard upper bound on summary tokens (`MaxTokens(0)` means zero headroom remains).
    MaxTokens(u64),
}

impl SummaryTokenBudget {
    /// Return the bounded token ceiling if [`Self::MaxTokens`], or `None` if [`Self::Unbounded`].
    pub const fn max_tokens(self) -> Option<u64> {
        match self {
            Self::Unbounded => None,
            Self::MaxTokens(tokens) => Some(tokens),
        }
    }
}

/// Request passed to [`CompactionSummarizer`].
#[derive(Debug, Clone)]
pub struct CompactionSummaryRequest {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub model: String,
    pub mode: CompactionMode,
    pub dropped_messages: Vec<CanonicalMessage>,
    pub retained_messages: Vec<CanonicalMessage>,
    pub focus: Option<String>,
    pub target_token_budget: SummaryTokenBudget,
    pub context_limit_tokens: u64,
}

/// Prompt and provider target prepared by a provider-backed [`CompactionSummarizer`] so
/// [`crate::SessionCoordinator`] can build, seal, approve, journal (`DispatchCommitted` +
/// frozen plan), race against [`CancelSignal`] and `summary_timeout`, and record usage uniformly.
pub struct ProviderSummaryDispatch {
    pub provider: Arc<dyn Provider>,
    pub model: String,
    pub capabilities: Vec<CapabilitySpec>,
    pub system_instruction: String,
    pub user_prompt: String,
}

/// Output produced by [`CompactionSummarizer::summarize`].
#[derive(Debug, Clone, PartialEq)]
pub struct CompactionSummaryOutput {
    /// Continuation summary or handoff brief embedded as the synthetic compaction summary entry.
    pub summary_text: String,
    /// Compaction mode under which this summary was generated.
    pub mode: CompactionMode,
    /// Optional structured JSON continuation artifact (populated for handoff modes).
    pub structured_artifact: Option<Value>,
    /// Optional token usage reported by an LLM summarizer provider call.
    pub usage: Option<TokenUsage>,
}

/// Pluggable summarizer turning dropped canonical transcript spans into a continuation summary
/// or structured handoff artifact during Stage 3/4 compaction or manual `/compact` / `/handoff`.
#[async_trait]
pub trait CompactionSummarizer: Send + Sync {
    async fn summarize(
        &self,
        req: CompactionSummaryRequest,
        cancel: CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError>;

    /// Return a [`ProviderSummaryDispatch`] when this summarizer invokes an [`oms_sdk::Provider`]
    /// so [`crate::SessionCoordinator`] builds, seals, approves, journals, cancels, and times out
    /// the outbound provider effect itself (`TCB.md`, `R13`).
    fn provider_summary_dispatch(
        &self,
        _req: &CompactionSummaryRequest,
    ) -> Result<Option<ProviderSummaryDispatch>, RuntimeError> {
        Ok(None)
    }

    /// Parse a completed provider turn returned for [`Self::provider_summary_dispatch`] into a
    /// [`CompactionSummaryOutput`].
    fn build_provider_summary_output(
        &self,
        req: &CompactionSummaryRequest,
        turn_result: &ProviderTurnResult,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        build_default_provider_summary_output(req, turn_result, None)
    }
}

/// Context delivered to [`HandoffCompactionHook::before_commit_compaction`] before a compaction
/// epoch is durably committed.
#[derive(Debug, Clone)]
pub struct HandoffCompactionContext {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub mode: CompactionMode,
    pub focus: Option<String>,
    pub summary: CompactionSummaryOutput,
    pub before_tokens: u64,
    pub context_limit_tokens: u64,
    pub dropped_entry_ids: Vec<u64>,
    pub retained_entry_ids: Vec<u64>,
}

/// Decision returned by [`HandoffCompactionHook::before_commit_compaction`].
#[derive(Debug, Clone, PartialEq)]
pub enum HandoffCompactionDecision {
    /// Proceed with the generated summary unchanged.
    Accept,
    /// Replace the generated summary text (and optional artifact) before redaction & commit.
    ReplaceSummary {
        summary_text: String,
        structured_artifact: Option<Value>,
    },
    /// Abort compaction fail-closed without mutating storage or active projection.
    Abort { reason: String },
}

/// Hook invoked prior to committing a compaction or handoff epoch so extensions or frontends
/// can inspect, augment, or veto handoff summaries.
#[async_trait]
pub trait HandoffCompactionHook: Send + Sync {
    async fn before_commit_compaction(
        &self,
        ctx: &HandoffCompactionContext,
    ) -> Result<HandoffCompactionDecision, RuntimeError>;
}

/// Policy configuration governing automatic, manual, mid-turn tool-loop, and overflow-recovery
/// compaction.
#[derive(Debug, Clone, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent compaction lifecycle switches matching runtime configuration fields"
)]
pub struct CompactionPolicyConfig {
    /// Enable automatic pre-turn, mid-turn, and post-turn compaction checks.
    pub auto_enabled: bool,
    /// Fraction of `context_window_tokens` triggering automatic compaction (`(0.0, 1.0]`).
    pub threshold_ratio: f64,
    /// Minimum headroom tokens reserved below `context_window_tokens` (capped to at most one
    /// quarter of `context_window_tokens` so small local-model windows stay usable).
    pub reserve_tokens: u64,
    /// Allow explicit manual compaction (`/compact`, `/handoff`) even when current tokens are
    /// already below the 80% hysteresis budget.
    pub allow_manual_below_hysteresis: bool,
    /// Allow safe automatic compaction between tool-batch iterations inside a multi-step turn
    /// while respecting exchange-atomic boundaries via `oms-compaction-kernel`.
    pub mid_turn_tool_loop_enabled: bool,
    /// Attempt pre-delta compaction and single retry when a provider reports context overflow.
    pub overflow_recovery_enabled: bool,
    /// Optional model context window size used by automatic and overflow triggers.
    pub context_window_tokens: Option<u64>,
    /// Default [`CompactionMode`] applied to automatic compaction triggers.
    pub default_mode: CompactionMode,
    /// Wall-clock deadline enforced on each compaction summarization call (`CS-37`).
    pub summary_timeout: Duration,
}

impl Default for CompactionPolicyConfig {
    fn default() -> Self {
        Self {
            auto_enabled: false,
            threshold_ratio: DEFAULT_AUTO_COMPACTION_THRESHOLD_RATIO,
            reserve_tokens: DEFAULT_COMPACTION_RESERVE_TOKENS,
            allow_manual_below_hysteresis: true,
            mid_turn_tool_loop_enabled: true,
            overflow_recovery_enabled: true,
            context_window_tokens: None,
            default_mode: CompactionMode::Soft,
            summary_timeout: DEFAULT_COMPACTION_SUMMARY_TIMEOUT,
        }
    }
}

impl CompactionPolicyConfig {
    /// Validate policy bounds fail-closed (`CS-34`).
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if !self.threshold_ratio.is_finite()
            || self.threshold_ratio <= 0.0
            || self.threshold_ratio > 1.0
        {
            return Err(RuntimeError::InvalidArgument(format!(
                "compaction threshold_ratio must be finite in (0.0, 1.0], got {}",
                self.threshold_ratio
            )));
        }
        if self.context_window_tokens == Some(0) {
            return Err(RuntimeError::InvalidArgument(
                "compaction context_window_tokens must be > 0 when set".to_owned(),
            ));
        }
        if self.summary_timeout.is_zero() {
            return Err(RuntimeError::InvalidArgument(
                "compaction summary_timeout must be > 0".to_owned(),
            ));
        }
        Ok(())
    }

    /// Reserve tokens capped to at most one quarter of `context_window_tokens` so small windows
    /// (such as 4,096 or 8,192 tokens for local models) never collapse to a 1-token trigger.
    pub const fn effective_reserve_tokens(&self, context_window_tokens: u64) -> u64 {
        let max_quarter = context_window_tokens / 4;
        if self.reserve_tokens < max_quarter {
            self.reserve_tokens
        } else {
            max_quarter
        }
    }

    /// Compute the effective token threshold at which automatic compaction triggers for
    /// `context_window_tokens`.
    pub fn effective_trigger_tokens(&self, context_window_tokens: u64) -> u64 {
        if context_window_tokens == 0 {
            return 0;
        }
        let ratio = if self.threshold_ratio.is_finite() {
            self.threshold_ratio.clamp(0.05, 1.0)
        } else {
            DEFAULT_AUTO_COMPACTION_THRESHOLD_RATIO
        };
        #[expect(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "context_window_tokens * ratio is bounded to 0..=context_window_tokens"
        )]
        let ratio_threshold = ((context_window_tokens as f64) * ratio).floor() as u64;
        let effective_reserve = self.effective_reserve_tokens(context_window_tokens);
        let reserve_threshold = context_window_tokens.saturating_sub(effective_reserve);
        ratio_threshold.min(reserve_threshold).max(1)
    }

    /// Returns `true` when `current_tokens` meets or exceeds the automatic trigger threshold.
    pub fn should_trigger(&self, current_tokens: u64, context_window_tokens: u64) -> bool {
        if !self.auto_enabled || context_window_tokens == 0 {
            return false;
        }
        current_tokens >= self.effective_trigger_tokens(context_window_tokens)
    }

    /// Compute the effective compaction budget `(primary_limit, fallback_break_even_limit)` for
    /// an automatic trigger against `context_window_tokens` when active history estimates
    /// `estimated_tokens` and provider-observed context is `observed_tokens`.
    ///
    /// Guarantees that `fits_hysteresis_budget(estimated_tokens, primary_limit)` is strictly
    /// `false` so low `threshold_ratio` values (`< 0.80 * (1 - reserve / window)`) and post-turn
    /// triggers where `estimated < trigger <= observed_tokens` genuinely compact instead of
    /// returning a Stage 0 no-op.
    pub(super) fn auto_compaction_target_limits(
        &self,
        context_window_tokens: u64,
        estimated_tokens: u64,
        observed_tokens: u64,
    ) -> (u64, Option<u64>) {
        let trigger = self.effective_trigger_tokens(context_window_tokens);
        let effective_reserve = self.effective_reserve_tokens(context_window_tokens);
        let reserve_limit = context_window_tokens
            .saturating_sub(effective_reserve)
            .max(1);
        // `5 * trigger > 4 * trigger_limit` ensures `fits_hysteresis_budget(trigger, limit)` is false.
        let trigger_limit = (trigger.saturating_mul(5).saturating_sub(1) / 4).max(1);
        let base_limit = reserve_limit.min(trigger_limit);

        if oms_compaction_kernel::fits_hysteresis_budget(estimated_tokens, base_limit) {
            let effective_observed = observed_tokens.max(estimated_tokens).max(1);
            let scaled = u128::from(estimated_tokens)
                .saturating_mul(u128::from(base_limit))
                .checked_div(u128::from(effective_observed))
                .and_then(|val| u64::try_from(val).ok())
                .unwrap_or(estimated_tokens);
            let break_even_limit =
                (estimated_tokens.saturating_mul(5).saturating_sub(1) / 4).max(1);
            let primary = scaled.min(break_even_limit).max(1);
            let fallback = (primary < break_even_limit).then_some(break_even_limit);
            (primary, fallback)
        } else {
            (base_limit, None)
        }
    }
}

/// Request options for manual or policy-driven compaction via
/// [`crate::SessionCoordinator::compact_session_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionRequest {
    pub context_limit_tokens: u64,
    pub mode: CompactionMode,
    pub focus: Option<String>,
    pub force_below_hysteresis: bool,
}

impl CompactionRequest {
    /// Construct a soft continuation compaction request.
    pub const fn soft(context_limit_tokens: u64) -> Self {
        Self {
            context_limit_tokens,
            mode: CompactionMode::Soft,
            focus: None,
            force_below_hysteresis: false,
        }
    }

    /// Construct a model-assisted handoff compaction request (`/handoff`).
    pub const fn handoff(context_limit_tokens: u64) -> Self {
        Self {
            context_limit_tokens,
            mode: CompactionMode::Handoff,
            focus: None,
            force_below_hysteresis: true,
        }
    }

    /// Construct a deterministic offline local handoff compaction request (`/handoff --local`).
    pub const fn local_handoff(context_limit_tokens: u64) -> Self {
        Self {
            context_limit_tokens,
            mode: CompactionMode::LocalHandoff,
            focus: None,
            force_below_hysteresis: true,
        }
    }

    /// Construct a surgical transcript-shake compaction request.
    pub const fn shake(context_limit_tokens: u64) -> Self {
        Self {
            context_limit_tokens,
            mode: CompactionMode::Shake,
            focus: None,
            force_below_hysteresis: false,
        }
    }

    /// Attach optional focus instructions steering the continuation summary.
    pub fn with_focus(mut self, focus: impl Into<String>) -> Self {
        let trimmed = focus.into();
        self.focus = (!trimmed.trim().is_empty()).then_some(trimmed);
        self
    }

    /// Explicitly control whether compaction runs even when below the 80% hysteresis ceiling.
    pub const fn with_force_below_hysteresis(mut self, force: bool) -> Self {
        self.force_below_hysteresis = force;
        self
    }
}

/// Real LLM compaction summarizer invoking an [`oms_sdk::Provider`] with a structured
/// continuation-summary or handoff prompt (`CompactionMode::Soft` vs `CompactionMode::Handoff`).
pub struct ProviderCompactionSummarizer {
    provider: Arc<dyn Provider>,
    model_override: Option<String>,
    authorization_domain: AuthorizationDomain,
    capabilities: Vec<CapabilitySpec>,
    epoch_fence: Option<(LiveEpochFence, LeaseEpoch)>,
    redactor: Option<StreamingLiteralRedactor>,
}

impl std::fmt::Debug for ProviderCompactionSummarizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderCompactionSummarizer")
            .field("provider_id", &self.provider.provider_id())
            .field("model_override", &self.model_override)
            .field("authorization_domain", &self.authorization_domain)
            .field("has_epoch_fence", &self.epoch_fence.is_some())
            .finish_non_exhaustive()
    }
}

impl ProviderCompactionSummarizer {
    /// Build a summarizer backed by `provider`.
    pub fn new(provider: Arc<dyn Provider>, authorization_domain: AuthorizationDomain) -> Self {
        Self {
            provider,
            model_override: None,
            authorization_domain,
            capabilities: Vec::new(),
            epoch_fence: None,
            redactor: None,
        }
    }

    /// Override the model identifier used for summarization calls (e.g. a dedicated `@summary`
    /// or `@smol` model).
    pub fn with_model_override(mut self, model: impl Into<String>) -> Self {
        self.model_override = Some(model.into());
        self
    }

    /// Declare provider capabilities (`NetworkConnect` / `SecretUse`) evaluated by kernel
    /// admission before issuing outbound summarization requests (`R13`).
    pub fn with_capabilities(mut self, capabilities: Vec<CapabilitySpec>) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Attach a [`LiveEpochFence`] and expected writer [`LeaseEpoch`] validated immediately
    /// before invoking `provider.stream_turn` (`R13`, Scenario 10).
    pub fn with_epoch_fence(
        mut self,
        epochs: LiveEpochFence,
        expected_lease_epoch: LeaseEpoch,
    ) -> Self {
        self.epoch_fence = Some((epochs, expected_lease_epoch));
        self
    }

    /// Attach a [`StreamingLiteralRedactor`] so secrets are redacted before sending prompts
    /// and on returned summary text.
    pub fn with_redactor(mut self, redactor: StreamingLiteralRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    fn redact_text(&self, text: &str) -> String {
        match &self.redactor {
            Some(redactor) => {
                String::from_utf8_lossy(&redactor.redact_bytes(text.as_bytes())).into_owned()
            }
            None => text.to_owned(),
        }
    }
}

#[async_trait]
impl CompactionSummarizer for ProviderCompactionSummarizer {
    fn provider_summary_dispatch(
        &self,
        req: &CompactionSummaryRequest,
    ) -> Result<Option<ProviderSummaryDispatch>, RuntimeError> {
        if req.dropped_messages.is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "compaction summarizer requires at least one dropped message".to_owned(),
            ));
        }
        let user_prompt = self.redact_text(&build_provider_summary_prompt(req));
        let model = self
            .model_override
            .clone()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| req.model.clone());
        Ok(Some(ProviderSummaryDispatch {
            provider: Arc::clone(&self.provider),
            model,
            capabilities: self.capabilities.clone(),
            system_instruction: system_instruction_for_mode(req.mode).to_owned(),
            user_prompt,
        }))
    }

    fn build_provider_summary_output(
        &self,
        req: &CompactionSummaryRequest,
        turn_result: &ProviderTurnResult,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        build_default_provider_summary_output(req, turn_result, self.redactor.as_ref())
    }

    async fn summarize(
        &self,
        req: CompactionSummaryRequest,
        mut cancel: CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        let Some(dispatch) = self.provider_summary_dispatch(&req)? else {
            return Err(RuntimeError::Internal(
                "provider compaction summarizer produced no dispatch spec".to_owned(),
            ));
        };

        let granted_epochs = if let Some((epochs, expected_lease)) = &self.epoch_fence {
            let live = epochs.current();
            epochs.validate(*expected_lease, live.policy_epoch, live.capability_epoch)?;
            Some((*expected_lease, live.policy_epoch, live.capability_epoch))
        } else {
            None
        };

        let now = now_unix_ms();
        let messages = vec![
            CanonicalMessage {
                entry_id: 1,
                parent_entry_id: None,
                turn_id: TurnId::initial(),
                role: MessageRole::System,
                content: vec![ContentBlock::Text {
                    text: dispatch.system_instruction,
                }],
                created_at_unix_ms: now,
                injection_receipts: Vec::new(),
            },
            CanonicalMessage {
                entry_id: 2,
                parent_entry_id: Some(1),
                turn_id: TurnId::initial(),
                role: MessageRole::User,
                content: vec![ContentBlock::Text {
                    text: dispatch.user_prompt,
                }],
                created_at_unix_ms: now,
                injection_receipts: Vec::new(),
            },
        ];

        let mut plan = ProviderRequestPlan {
            session_id: req.session_id,
            branch_id: req.branch_id,
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            attempt_id: AttemptId::initial(),
            model: dispatch.model,
            messages,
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

        // Revalidate live epochs immediately before outbound provider network I/O (`R13`).
        if let (Some((epochs, _)), Some((lease, policy, capability))) =
            (&self.epoch_fence, granted_epochs)
        {
            epochs.validate(lease, policy, capability)?;
        }

        let (tx, mut rx) = mpsc::channel::<ProviderEvent>(64);
        let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let streamed = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(RuntimeError::Cancelled),
            () = tokio::time::sleep(DEFAULT_COMPACTION_SUMMARY_TIMEOUT) => Err(RuntimeError::Sdk(
                SdkError::TimedOut(format!(
                    "compaction summarization timed out after {}ms",
                    DEFAULT_COMPACTION_SUMMARY_TIMEOUT.as_millis()
                )),
            )),
            res = dispatch.provider.stream_turn(plan, tx) => res.map_err(RuntimeError::from),
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "drain task only discards streaming events while stream_turn returns the full result"
        )]
        let _ = drain.await;
        let turn_result = streamed?;

        self.build_provider_summary_output(&req, &turn_result)
    }
}

const fn system_instruction_for_mode(mode: CompactionMode) -> &'static str {
    match mode {
        CompactionMode::Handoff => {
            "You are an OMS session handoff summarizer. Produce a concise, high-signal continuation handoff brief in Markdown covering: Objective, Completed Work, Key Decisions, Active Files & Artifacts, Open Questions/Risks, and Immediate Next Steps. Preserve exact identifiers, paths, commands, and constraints."
        }
        CompactionMode::Soft | CompactionMode::LocalHandoff | CompactionMode::Shake => {
            "You are an OMS transcript compaction summarizer. Summarize the earlier conversation span into a concise, accurate continuation brief preserving goals, decisions, modified files, tool outcomes, exact identifiers, and pending tasks."
        }
    }
}

fn build_default_provider_summary_output(
    req: &CompactionSummaryRequest,
    turn_result: &ProviderTurnResult,
    redactor: Option<&StreamingLiteralRedactor>,
) -> Result<CompactionSummaryOutput, RuntimeError> {
    let redact = |text: &str| match redactor {
        Some(red) => String::from_utf8_lossy(&red.redact_bytes(text.as_bytes())).into_owned(),
        None => text.to_owned(),
    };
    let raw_summary = extract_text_from_blocks(&turn_result.assistant_content);
    let redacted_summary = redact(raw_summary.trim());
    if redacted_summary.trim().is_empty() {
        return Err(RuntimeError::Internal(
            "provider compaction summarizer returned empty summary text".to_owned(),
        ));
    }
    let dropped_entries: Vec<u64> = req
        .dropped_messages
        .iter()
        .map(|msg| msg.entry_id)
        .collect();
    let redacted_focus = req.focus.as_deref().map(redact);
    let structured_artifact = (req.mode == CompactionMode::Handoff).then(|| {
        json!({
            "kind": "provider_handoff_v1",
            "mode": req.mode.as_str(),
            "focus": redacted_focus,
            "dropped_entry_ids": dropped_entries,
            "summary_markdown": redacted_summary,
        })
    });

    Ok(CompactionSummaryOutput {
        summary_text: redacted_summary,
        mode: req.mode,
        structured_artifact,
        usage: Some(turn_result.usage),
    })
}

/// Deterministic offline structured continuation JSON/Markdown summarizer for `/handoff --local`
/// and offline compaction fallback (zero network calls).
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalHandoffSummarizer;

#[async_trait]
impl CompactionSummarizer for LocalHandoffSummarizer {
    async fn summarize(
        &self,
        req: CompactionSummaryRequest,
        cancel: CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        if req.dropped_messages.is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "local handoff summarizer requires at least one dropped message".to_owned(),
            ));
        }
        Ok(build_local_handoff_summary(&req))
    }
}

/// Detect provider context-length-exceeded / context-overflow errors from structured
/// [`SdkError::ProviderRejected`] metadata (`CS-85`).
///
/// Never scrapes arbitrary error strings (so rate-limit throttling phrases such as
/// "Too many tokens, please wait" or "Request too large ... on tokens per min" are not
/// misclassified as context overflows).
pub const fn is_context_overflow_error(error: &SdkError) -> bool {
    match error {
        SdkError::ProviderRejected {
            context_overflow, ..
        } => *context_overflow,
        SdkError::Cancelled(_)
        | SdkError::StaleEpoch(_)
        | SdkError::FenceConflict(_)
        | SdkError::CapabilityDenied(_)
        | SdkError::MemoryDeleted(_)
        | SdkError::NotFound(_)
        | SdkError::InvalidArgument(_)
        | SdkError::Internal(_)
        | SdkError::TimedOut(_)
        | SdkError::Wire(_)
        | SdkError::ConnectionLost(_)
        | SdkError::Contract(_) => false,
    }
}

fn build_provider_summary_prompt(req: &CompactionSummaryRequest) -> String {
    let first_id = req.dropped_messages.first().map_or(0, |msg| msg.entry_id);
    let last_id = req.dropped_messages.last().map_or(0, |msg| msg.entry_id);
    let mut out = String::new();
    push_line(
        &mut out,
        format_args!(
            "Summarize earlier transcript entries {first_id}..={last_id} ({} messages) in `{}` mode.",
            req.dropped_messages.len(),
            req.mode.as_str()
        ),
    );
    if let SummaryTokenBudget::MaxTokens(tokens) = req.target_token_budget {
        push_line(
            &mut out,
            format_args!(
                "Target summary length: stay strictly under {} tokens.",
                tokens.max(1)
            ),
        );
    }
    if let Some(focus) = &req.focus {
        push_line(&mut out, format_args!("User focus directive: {focus}"));
    }
    out.push_str("\n--- Earlier Transcript Span ---\n");
    for msg in req
        .dropped_messages
        .iter()
        .take(MAX_SUMMARIZER_INPUT_MESSAGES)
    {
        let excerpt = render_message_excerpt(msg, MAX_EXCERPT_CHARS_PER_MESSAGE);
        push_line(
            &mut out,
            format_args!("[entry {} | {:?}] {excerpt}", msg.entry_id, msg.role),
        );
    }
    if !req.retained_messages.is_empty() {
        out.push_str("\n--- Retained Tail Entry IDs ---\n");
        let ids: Vec<String> = req
            .retained_messages
            .iter()
            .take(16)
            .map(|msg| msg.entry_id.to_string())
            .collect();
        out.push_str(&ids.join(", "));
        out.push('\n');
    }
    out
}

pub(super) fn build_local_handoff_summary(
    req: &CompactionSummaryRequest,
) -> CompactionSummaryOutput {
    let first_id = req.dropped_messages.first().map_or(0, |msg| msg.entry_id);
    let last_id = req.dropped_messages.last().map_or(0, |msg| msg.entry_id);

    let mut user_goals: Vec<String> = Vec::new();
    let mut assistant_highlights: Vec<String> = Vec::new();
    let mut tool_names: BTreeSet<String> = BTreeSet::new();
    let mut completed_tools: usize = 0;
    let mut failed_tools: usize = 0;

    for msg in &req.dropped_messages {
        match msg.role {
            MessageRole::User => {
                let text = extract_text_from_blocks(&msg.content);
                let trimmed = text.trim();
                if !trimmed.is_empty() && user_goals.len() < 4 {
                    user_goals.push(truncate_chars(trimmed, 160));
                }
            }
            MessageRole::Assistant => {
                let text = extract_text_from_blocks(&msg.content);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    if assistant_highlights.len() >= 3 {
                        assistant_highlights.remove(0);
                    }
                    assistant_highlights.push(truncate_chars(trimmed, 160));
                }
                for block in &msg.content {
                    if let ContentBlock::ToolCall(spec) = block {
                        tool_names.insert(spec.tool_name.clone());
                    }
                }
            }
            MessageRole::Tool => {
                for block in &msg.content {
                    if let ContentBlock::ToolResult(result) = block {
                        tool_names.insert(result.tool_name.clone());
                        match result.outcome {
                            ToolOutcome::Completed { .. } => {
                                completed_tools = completed_tools.saturating_add(1);
                            }
                            ToolOutcome::Failed { .. }
                            | ToolOutcome::Denied { .. }
                            | ToolOutcome::Cancelled { .. }
                            | ToolOutcome::OutcomeUnknown { .. } => {
                                failed_tools = failed_tools.saturating_add(1);
                            }
                        }
                    }
                }
            }
            MessageRole::System | MessageRole::Developer => {}
        }
    }

    let tool_list: Vec<String> = tool_names.into_iter().take(16).collect();
    let dropped_ids: Vec<u64> = req
        .dropped_messages
        .iter()
        .map(|msg| msg.entry_id)
        .collect();
    let retained_ids: Vec<u64> = req
        .retained_messages
        .iter()
        .map(|msg| msg.entry_id)
        .collect();

    let artifact = json!({
        "kind": "local_handoff_v1",
        "mode": req.mode.as_str(),
        "entry_span": { "start": first_id, "end": last_id },
        "dropped_count": req.dropped_messages.len(),
        "dropped_entry_ids": dropped_ids,
        "retained_entry_ids": retained_ids,
        "focus": req.focus,
        "user_goals": user_goals,
        "assistant_highlights": assistant_highlights,
        "tools": {
            "names": tool_list,
            "completed": completed_tools,
            "non_completed": failed_tools,
        },
    });

    // Render Markdown handoff summary scaled cleanly to `req.target_token_budget` so tight
    // hysteresis budgets still receive a real structured continuation summary rather than a stub.
    let mut md = String::new();
    push_line(
        &mut md,
        format_args!(
            "## Continuation Handoff (entries {first_id}..={last_id}, {} messages)",
            req.dropped_messages.len()
        ),
    );
    if let Some(focus) = &req.focus {
        push_line(
            &mut md,
            format_args!("- Focus: {}", truncate_chars(focus.trim(), 160)),
        );
    }
    if !user_goals.is_empty() {
        md.push_str("- Goals:\n");
        for goal in &user_goals {
            push_line(&mut md, format_args!("  - {goal}"));
        }
    }
    if !assistant_highlights.is_empty() {
        md.push_str("- Key findings:\n");
        for highlight in &assistant_highlights {
            push_line(&mut md, format_args!("  - {highlight}"));
        }
    }
    if !tool_list.is_empty() {
        push_line(
            &mut md,
            format_args!(
                "- Tools used ({completed_tools} ok, {failed_tools} other): {}",
                tool_list.join(", ")
            ),
        );
    }

    // Enforce tight token budget if requested (approx 4 bytes/token minus JSON envelope overhead).
    if let SummaryTokenBudget::MaxTokens(max_tokens) = req.target_token_budget {
        let max_text_bytes = usize::try_from(max_tokens.saturating_mul(3)).unwrap_or(usize::MAX);
        if max_tokens == 0 || md.len() > max_text_bytes {
            let mut compact = format!(
                "[compacted entries {first_id}..={last_id} ({} msgs)]",
                req.dropped_messages.len()
            );
            if max_text_bytes > compact.len() + 24 {
                if let Some(focus) = &req.focus {
                    compact.push_str("; focus: ");
                    compact.push_str(&truncate_chars(focus.trim(), 48));
                } else if let Some(goal) = user_goals.first() {
                    compact.push_str("; goal: ");
                    compact.push_str(&truncate_chars(goal, 48));
                }
                if !tool_list.is_empty() {
                    compact.push_str("; tools: ");
                    compact.push_str(&tool_list.join(","));
                }
            }
            md = if max_text_bytes == 0 {
                compact
            } else {
                truncate_utf8_bytes(&compact, max_text_bytes.max(1))
            };
        }
    }

    CompactionSummaryOutput {
        summary_text: md.trim_end().to_owned(),
        mode: req.mode,
        structured_artifact: Some(artifact),
        usage: None,
    }
}

fn render_message_excerpt(msg: &CanonicalMessage, max_chars: usize) -> String {
    let mut parts = Vec::new();
    for block in &msg.content {
        match block {
            ContentBlock::Text { text } if !text.trim().is_empty() => {
                parts.push(truncate_chars(text.trim(), max_chars));
            }
            ContentBlock::ToolCall(spec) => {
                parts.push(format!("[tool_call:{}]", spec.tool_name));
            }
            ContentBlock::ToolResult(result) => {
                let status = match &result.outcome {
                    ToolOutcome::Completed { .. } => "completed",
                    ToolOutcome::Failed { .. } => "failed",
                    ToolOutcome::Denied { .. } => "denied",
                    ToolOutcome::Cancelled { .. } => "cancelled",
                    ToolOutcome::OutcomeUnknown { .. } => "outcome_unknown",
                };
                parts.push(format!("[tool_result:{}:{status}]", result.tool_name));
            }
            ContentBlock::ArtifactRef { label, .. } => {
                parts.push(format!(
                    "[artifact:{}]",
                    label.as_deref().unwrap_or("unnamed")
                ));
            }
            ContentBlock::ImageRef { media_type, .. } => {
                parts.push(format!("[image:{media_type}]"));
            }
            ContentBlock::Redacted { reason, .. } => {
                parts.push(format!("[redacted:{reason}]"));
            }
            ContentBlock::Text { .. } | ContentBlock::Reasoning { .. } => {}
        }
    }
    truncate_chars(&parts.join(" "), max_chars)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

fn push_line(buf: &mut String, args: std::fmt::Arguments<'_>) {
    if buf.write_fmt(args).is_ok() {
        buf.push('\n');
    }
}

pub(super) fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default().to_owned()
}
