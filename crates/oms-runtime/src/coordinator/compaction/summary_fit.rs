//! Budget-fitting summary assembly for transcript compaction.
//!
//! Ensures any non-empty dropped span is always represented by a hysteresis-bounded summary or
//! compact continuation notice — shortening, falling back to [`super::LocalHandoffSummarizer`],
//! or failing closed with [`KernelError::CompactionBudgetInfeasible`] rather than silently
//! omitting dropped history.

use oms_compaction_kernel::fits_hysteresis_budget;
use oms_contracts::{CanonicalMessage, ContentBlock, MessageRole, TurnId};
use oms_kernel::KernelError;
use oms_sdk::CancelSignal;

use super::{
    CompactionRequest, CompactionSummaryOutput, CompactionSummaryRequest, SummaryTokenBudget,
    staging::estimate_message_tokens,
    summarizer::{SummarizerBackend, build_local_handoff_summary, truncate_utf8_bytes},
};
use crate::{
    coordinator::session::{SessionCoordinator, now_unix_ms},
    error::RuntimeError,
};

impl SessionCoordinator {
    /// Ensure any non-empty `dropped` span is ALWAYS represented by a budget-fitted summary or
    /// compact continuation note — shortening, falling back to [`super::LocalHandoffSummarizer`],
    /// or returning [`KernelError::CompactionBudgetInfeasible`] rather than silently omitting
    /// dropped history without telling the model.
    pub(super) async fn assemble_projection_with_summary(
        &mut self,
        dropped: &[CanonicalMessage],
        retained: Vec<CanonicalMessage>,
        request: &CompactionRequest,
        before_tokens: u64,
        summarizer: SummarizerBackend<'_>,
        cancel: &CancelSignal,
    ) -> Result<(Vec<CanonicalMessage>, Option<CompactionSummaryOutput>), RuntimeError> {
        let Some(first_dropped) = dropped.first() else {
            return Ok((retained, None));
        };
        let retained_tokens: u64 = retained.iter().map(estimate_message_tokens).sum();
        let ceiling = request.context_limit_tokens.saturating_mul(4) / 5;
        let remaining_budget = ceiling.saturating_sub(retained_tokens);

        let mut generated = self
            .invoke_summarizer_and_hook(
                dropped,
                &retained,
                request,
                before_tokens,
                SummaryTokenBudget::MaxTokens(remaining_budget),
                summarizer,
                cancel,
            )
            .await?;

        let summary_msg = self.fit_summary_to_hysteresis_budget(
            dropped,
            &retained,
            request,
            retained_tokens,
            first_dropped,
            &mut generated,
        )?;

        let mut out = Vec::with_capacity(retained.len().saturating_add(1));
        out.push(summary_msg);
        out.extend(retained);
        Ok((out, Some(generated)))
    }

    pub(super) fn fit_summary_to_hysteresis_budget(
        &self,
        dropped: &[CanonicalMessage],
        retained: &[CanonicalMessage],
        request: &CompactionRequest,
        retained_tokens: u64,
        first_dropped: &CanonicalMessage,
        generated: &mut CompactionSummaryOutput,
    ) -> Result<CanonicalMessage, RuntimeError> {
        let context_limit = request.context_limit_tokens;
        let fits = |msg: &CanonicalMessage| {
            fits_hysteresis_budget(
                retained_tokens.saturating_add(estimate_message_tokens(msg)),
                context_limit,
            )
        };

        let initial_msg = build_summary_canonical_message(
            &generated.summary_text,
            first_dropped.entry_id,
            first_dropped.turn_id,
        );
        if fits(&initial_msg) {
            return Ok(initial_msg);
        }

        // 1. Shorten the generated summary deterministically until it fits the remaining budget.
        let ceiling = context_limit.saturating_mul(4) / 5;
        let available_tokens = ceiling.saturating_sub(retained_tokens);
        if available_tokens > 0 {
            let mut max_bytes = usize::try_from(available_tokens.saturating_mul(4))
                .unwrap_or(usize::MAX)
                .min(generated.summary_text.len());
            while max_bytes >= 16 {
                let shortened = truncate_utf8_bytes(&generated.summary_text, max_bytes);
                let trimmed = shortened.trim_end();
                if !trimmed.is_empty() {
                    let candidate_text = format!("{trimmed}...");
                    let candidate_msg = build_summary_canonical_message(
                        &candidate_text,
                        first_dropped.entry_id,
                        first_dropped.turn_id,
                    );
                    if fits(&candidate_msg) {
                        generated.summary_text = candidate_text;
                        return Ok(candidate_msg);
                    }
                }
                max_bytes = max_bytes.saturating_mul(3) / 4;
                if max_bytes == 0 {
                    break;
                }
            }
        }

        // 2. Fall back to deterministic `LocalHandoffSummarizer` tuned to `available_tokens`.
        let local_req = CompactionSummaryRequest {
            session_id: self.session_id,
            branch_id: self.branch_id,
            model: self.model.clone(),
            mode: request.mode,
            dropped_messages: dropped.to_vec(),
            retained_messages: retained.to_vec(),
            focus: request.focus.clone(),
            target_token_budget: SummaryTokenBudget::MaxTokens(available_tokens),
            context_limit_tokens: context_limit,
        };
        let local_summary = build_local_handoff_summary(&local_req);
        let local_text = self.redact_str(&local_summary.summary_text);
        let local_msg = build_summary_canonical_message(
            &local_text,
            first_dropped.entry_id,
            first_dropped.turn_id,
        );
        if fits(&local_msg) {
            generated.summary_text = local_text;
            return Ok(local_msg);
        }

        // 3. Last resort: concise one-line notice citing the dropped entry range.
        let last_dropped_id = dropped
            .last()
            .map_or(first_dropped.entry_id, |msg| msg.entry_id);
        let short_note = format!(
            "[compacted {} msgs: {}..={}]",
            dropped.len(),
            first_dropped.entry_id,
            last_dropped_id
        );
        let note_msg = build_summary_canonical_message(
            &short_note,
            first_dropped.entry_id,
            first_dropped.turn_id,
        );
        if fits(&note_msg) {
            generated.summary_text = short_note;
            return Ok(note_msg);
        }

        Err(RuntimeError::Kernel(
            KernelError::CompactionBudgetInfeasible,
        ))
    }
}

pub(in crate::coordinator) fn build_summary_canonical_message(
    summary_text: &str,
    entry_id: u64,
    turn_id: TurnId,
) -> CanonicalMessage {
    CanonicalMessage {
        entry_id: entry_id.max(1),
        parent_entry_id: None,
        turn_id,
        role: MessageRole::Developer,
        content: vec![ContentBlock::Text {
            text: summary_text.to_owned(),
        }],
        created_at_unix_ms: now_unix_ms(),
        injection_receipts: Vec::new(),
    }
}
