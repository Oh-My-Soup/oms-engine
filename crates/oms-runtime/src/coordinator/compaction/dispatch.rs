//! Coordinator-owned provider compaction summarization dispatch (RFC-0001 §2.1, §2.2 rule 1,
//! `R13`, `CS-37`, `CS-85`).
//!
//! Delegates to [`SessionCoordinator::execute_auxiliary_provider_call`] (shared with
//! [`super::super::side_question`]) so every outbound compaction summarization request allocates
//! fresh session IDs, seals and stores its frozen [`oms_contracts::ProviderRequestPlan`]
//! alongside `DispatchCommitted` before I/O, binds kernel approval to `plan_digest`, races
//! against both [`CancelSignal`] and `summary_timeout`, and always records its terminal outcome
//! and billed token usage — even when post-processing fails (such as an empty summary).

use oms_contracts::{CanonicalMessage, ContentBlock, MessageRole, TokenUsage};
use oms_sdk::CancelSignal;
use serde_json::{Map, Value, json};

use super::summarizer::{
    CompactionSummaryOutput, CompactionSummaryRequest, ProviderCompactionStrategy,
    ProviderSummaryDispatch,
};
use crate::{
    coordinator::{
        provider_call::{AuxiliaryProviderCallSpec, ProviderCallKind},
        session::{SessionCoordinator, now_unix_ms},
        turn::accumulate_usage,
    },
    error::RuntimeError,
    kernel_bridge::content_digest_from_json,
};

/// Journal kind of the dispatch entry of a provider-backed compaction summary call.
pub(in crate::coordinator) const COMPACTION_SUMMARY_KIND: &str = "compaction_summary";

impl SessionCoordinator {
    /// Execute a provider-backed compaction summarization request through the shared TCB
    /// auxiliary provider dispatch path (`execute_auxiliary_provider_call`).
    pub(super) async fn execute_provider_compaction_summary(
        &mut self,
        summary_req: &CompactionSummaryRequest,
        dispatch: ProviderSummaryDispatch,
        strategy: &dyn ProviderCompactionStrategy,
        cancel: &CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        let system_text = self.redact_str(&dispatch.system_instruction);
        let user_prompt = self.redact_str(&dispatch.user_prompt);

        let mut dispatch_extra = Map::new();
        dispatch_extra.insert("mode".to_owned(), Value::from(summary_req.mode.as_str()));

        let spec = AuxiliaryProviderCallSpec {
            kind: ProviderCallKind::CompactionSummary,
            dispatch_kind: COMPACTION_SUMMARY_KIND,
            cancelled_kind: "compaction_summary_cancelled",
            denied_kind: "compaction_summary_denied",
            completed_kind: "compaction_summary_completed",
            recorded_kind: "compaction_summary_recorded",
            cancel_before_io_reason: "compaction summarization cancelled before provider I/O",
            cancel_during_io_reason: "compaction summarization cancelled",
            timeout_label: "compaction summarization",
            provider: dispatch.provider,
            capabilities: dispatch.capabilities,
            model: dispatch.model,
            rendered_contributions: Vec::new(),
            dispatch_extra,
            timeout: self.compaction_policy.summary_timeout,
        };

        let mut billed = TokenUsage::default();
        let output = self
            .execute_auxiliary_provider_call(
                spec,
                cancel,
                |_coordinator, turn_id| {
                    let now = now_unix_ms();
                    Ok(vec![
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
                    ])
                },
                |coordinator, turn_result| {
                    let usage = turn_result.usage;
                    billed = usage;
                    let mut output =
                        strategy.build_provider_summary_output(summary_req, &turn_result)?;
                    output.summary_text = coordinator.redact_str(&output.summary_text);
                    if output.summary_text.trim().is_empty() {
                        return Err(RuntimeError::Internal(
                            "provider compaction summarizer returned empty summary text".to_owned(),
                        ));
                    }
                    output.usage = Some(usage);

                    let summary_digest = content_digest_from_json(&json!(&output.summary_text));
                    let mut extra = Map::new();
                    extra.insert(
                        "summary_digest".to_owned(),
                        Value::from(summary_digest.as_hex()),
                    );
                    Ok((output, summary_digest, extra))
                },
            )
            .await;
        // The provider bills a response that is no usable summary as well.
        accumulate_usage(&mut self.summary_usage, billed);
        output
    }
}
