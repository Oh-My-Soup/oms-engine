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
        if !dropped_notice_fits(dropped, retained_tokens, request.context_limit_tokens) {
            // No summary can fit next to the retained messages, so do not pay for one.
            return Err(RuntimeError::Kernel(
                KernelError::CompactionBudgetInfeasible,
            ));
        }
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

        let out = insert_summary_in_order(summary_msg, retained);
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
        // A blank summary would hide the dropped messages from the model.
        if !generated.summary_text.trim().is_empty() && fits(&initial_msg) {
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
        let short_note = dropped_notice(dropped, first_dropped);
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

/// The shortest text that stands for `dropped`.
fn dropped_notice(dropped: &[CanonicalMessage], first_dropped: &CanonicalMessage) -> String {
    let last_dropped_id = dropped
        .last()
        .map_or(first_dropped.entry_id, |msg| msg.entry_id);
    format!(
        "[compacted {} msgs: {}..={}]",
        dropped.len(),
        first_dropped.entry_id,
        last_dropped_id
    )
}

/// Whether the budget has room for the retained messages and at least the notice for `dropped`.
pub(super) fn dropped_notice_fits(
    dropped: &[CanonicalMessage],
    retained_tokens: u64,
    context_limit_tokens: u64,
) -> bool {
    let notice_tokens = dropped.first().map_or(0, |first_dropped| {
        estimate_message_tokens(&build_summary_canonical_message(
            &dropped_notice(dropped, first_dropped),
            first_dropped.entry_id,
            first_dropped.turn_id,
        ))
    });
    fits_hysteresis_budget(
        retained_tokens.saturating_add(notice_tokens),
        context_limit_tokens,
    )
}

/// Put the summary where the first message that it replaces stood. System messages at the start stay
/// first, as providers expect, and the entry IDs stay in order.
pub(super) fn insert_summary_in_order(
    summary_msg: CanonicalMessage,
    mut retained: Vec<CanonicalMessage>,
) -> Vec<CanonicalMessage> {
    let position = retained
        .iter()
        .position(|msg| msg.entry_id > summary_msg.entry_id)
        .unwrap_or(retained.len());
    retained.insert(position, summary_msg);
    retained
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
