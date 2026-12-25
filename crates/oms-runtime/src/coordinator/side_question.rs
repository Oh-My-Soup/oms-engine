//! Side questions that leave the conversation unchanged (`/btw`).

use std::{collections::BTreeSet, sync::Arc};

use oms_contracts::{CanonicalMessage, ContentBlock, MessageRole};
use oms_kernel::KernelError;
use oms_sdk::CancelSignal;
use serde_json::{Map, Value, json};

use super::{
    provider_call::{AuxiliaryProviderCallSpec, ProviderCallKind},
    session::{SessionCoordinator, now_unix_ms},
    turn::extract_text_from_blocks,
};
use crate::{error::RuntimeError, kernel_bridge::content_digest_from_json};

/// Journal kind of the dispatch entry of a side question.
pub(super) const SIDE_QUESTION_KIND: &str = "side_question";

impl SessionCoordinator {
    /// Ask the configured provider a question about the current conversation.
    ///
    /// The question and the answer are not added to the transcript, to memory or to the provider
    /// continuation. The request itself is an effect with its own IDs, so its frozen plan,
    /// approval, timeout, token usage, and outcome are journaled. The plan holds the question.
    /// The answer is only returned, redacted through `self.redactor`, and the journal keeps its
    /// digest and token usage.
    pub async fn run_side_question(&mut self, question: &str) -> Result<String, RuntimeError> {
        self.run_side_question_cancellable(question, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::run_side_question`], racing provider streaming
    /// against `cancel` and the coordinator's auxiliary request timeout.
    pub async fn run_side_question_cancellable(
        &mut self,
        question: &str,
        cancel: CancelSignal,
    ) -> Result<String, RuntimeError> {
        self.reconcile_interrupted_run().await?;

        let mut rendered_contributions = self.repeated_memory_receipts(&BTreeSet::new())?;
        rendered_contributions
            .retain(|receipt| !self.revoked_scopes.contains(&receipt.visibility_scope));

        let spec = AuxiliaryProviderCallSpec {
            kind: ProviderCallKind::SideQuestion,
            dispatch_kind: SIDE_QUESTION_KIND,
            cancelled_kind: "side_question_cancelled",
            denied_kind: "side_question_denied",
            completed_kind: "side_question_completed",
            recorded_kind: "side_question_recorded",
            cancel_before_io_reason: "side question cancelled before provider I/O",
            cancel_during_io_reason: "side question cancelled",
            timeout_label: "side question",
            provider: Arc::clone(&self.provider),
            capabilities: self.provider_capabilities.clone(),
            model: self.model.clone(),
            rendered_contributions,
            dispatch_extra: Map::new(),
            timeout: self.compaction_policy.summary_timeout,
        };

        let redacted_question = self.redact_str(question);
        self.execute_auxiliary_provider_call(
            spec,
            &cancel,
            |coordinator, turn_id| {
                let mut messages = coordinator.project_messages_for_provider();
                let parent_entry_id = messages.last().map(|msg| msg.entry_id);
                // The entry exists only in this request, so its ID is not allocated.
                let question_entry_id = parent_entry_id
                    .unwrap_or(0)
                    .max(coordinator.next_entry_id)
                    .checked_add(1)
                    .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
                messages.push(CanonicalMessage {
                    entry_id: question_entry_id,
                    parent_entry_id,
                    turn_id,
                    role: MessageRole::User,
                    content: vec![ContentBlock::Text {
                        text: redacted_question,
                    }],
                    created_at_unix_ms: now_unix_ms(),
                    injection_receipts: Vec::new(),
                });
                Ok(messages)
            },
            |coordinator, turn_result| {
                let content = coordinator.redact_content_blocks(turn_result.assistant_content);
                let answer = coordinator.redact_str(&extract_text_from_blocks(&content));
                let answer_digest = content_digest_from_json(&json!(answer));
                let mut extra = Map::new();
                extra.insert(
                    "answer_digest".to_owned(),
                    Value::from(answer_digest.as_hex()),
                );
                Ok((answer, answer_digest, extra))
            },
        )
        .await
    }
}
