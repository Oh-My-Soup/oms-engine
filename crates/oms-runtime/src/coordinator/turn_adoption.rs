//! Atomic user-message and final-answer canonical adoption helpers for [`SessionCoordinator`].

use oms_contracts::{
    CanonicalMessage, ContentBlock, DeliveryState, EffectLifecycleState, EngineEvent, MessageRole,
    ReplayAttachment, RunId, TurnId,
};
use oms_sdk::SdkError;
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::json;

use super::{
    events::publish_event,
    session::{SessionCoordinator, UserMessageState, now_unix_ms},
    turn::{ProviderResponse, RunState, TurnSummary, extract_text_from_blocks},
};
use crate::error::RuntimeError;

impl SessionCoordinator {
    /// Persist the canonical user message atomically under fenced CAS, without adopting any
    /// receipt.
    pub(super) async fn commit_user_message(
        &mut self,
        run_id: RunId,
        turn_id: TurnId,
        user_prompt: &str,
    ) -> Result<(), RuntimeError> {
        let user_entry_id = self.allocate_entry_id()?;
        let user_msg = CanonicalMessage {
            entry_id: user_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: user_prompt.to_owned(),
            }],
            created_at_unix_ms: self.current_timestamp_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let user_journal = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "user_message",
                "run_id": run_id.as_u64(),
                "entry_id": user_entry_id,
            }),
        )?;
        let user_commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![user_journal],
            canonical_messages: vec![user_msg.clone()],
            adopted_injection_ids: Vec::new(),
            retention_records: self.build_retention_records(
                user_entry_id,
                &user_msg,
                user_msg.created_at_unix_ms,
            )?,
            replay_attachments: Vec::new(),
            continuation_update: None,
            id_counters: Some(self.current_id_counters()),
        };

        // Stays `Unknown` if the caller drops this future before the storage has answered.
        self.user_message_state = UserMessageState::Unknown;
        self.needs_reconciliation = true;
        match self.commit_grouped_exchange_atomic_async(user_commit).await {
            Ok(new_rev) => self.observed_rev = new_rev,
            Err(error) => {
                // An internal error can come after the commit. All others reject it.
                if !matches!(
                    error,
                    RuntimeError::Internal(_) | RuntimeError::Sdk(SdkError::Internal(_))
                ) {
                    self.user_message_state = UserMessageState::NotCommitted;
                    self.needs_reconciliation = false;
                }
                return Err(error);
            }
        }
        self.user_message_state = UserMessageState::Committed;
        self.needs_reconciliation = false;
        self.last_entry_id = Some(user_entry_id);
        self.push_transcript_message(user_msg);

        self.emit_trajectory_event(
            Some(turn_id),
            "user_message",
            json!({
                "role": "user",
                "text": user_prompt,
                "entry_id": user_entry_id,
            }),
        )
        .await;
        Ok(())
    }

    /// Commit the final assistant text with this turn's exact receipts, its retention records,
    /// replay attachments, continuation and ID counters in one transaction.
    pub(super) async fn adopt_final_answer(
        &mut self,
        mut run: RunState,
        response: ProviderResponse,
        steps_executed: usize,
    ) -> Result<TurnSummary, RuntimeError> {
        let ProviderResponse {
            turn_id,
            effect_id,
            mut effect,
            result,
        } = response;
        let redacted_content = self.redact_content_blocks(result.assistant_content);
        // Joining the blocks can complete a secret that was split between two of them.
        let final_text = self.redact_str(&extract_text_from_blocks(&redacted_content));

        let undelivered = std::mem::take(&mut run.contributions.undelivered);
        let mut adopted_receipts = Vec::with_capacity(undelivered.len());
        let mut adopted_injection_ids = Vec::with_capacity(undelivered.len());
        for (mut receipt, mut record) in undelivered {
            record.adopt_canonically()?;
            receipt.delivery_state = DeliveryState::CanonicallyAdopted;
            adopted_injection_ids.push(receipt.injection_id.clone());
            adopted_receipts.push(receipt);
        }
        effect.adopt_recorded()?;

        let assistant_entry_id = self.allocate_entry_id()?;
        let assistant_msg = CanonicalMessage {
            entry_id: assistant_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id,
            role: MessageRole::Assistant,
            content: redacted_content,
            created_at_unix_ms: self.current_timestamp_unix_ms(),
            injection_receipts: adopted_receipts.clone(),
        };
        let retention_records = self.build_retention_records(
            assistant_entry_id,
            &assistant_msg,
            assistant_msg.created_at_unix_ms,
        )?;
        let recorded_entry = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "assistant_turn_recorded",
                "provider_effect_id": effect_id.as_u64(),
                "run_id": run.run_id.as_u64(),
                "entry_id": assistant_entry_id,
                "finish_reason": result.finish_reason,
                "middleware_injection_ids": run.contributions.middleware_ids,
            }),
        )?;

        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![recorded_entry],
            canonical_messages: vec![assistant_msg.clone()],
            adopted_injection_ids,
            retention_records,
            replay_attachments: self.storable_replay_attachments(&result.replay_attachments),
            continuation_update: Some(result.continuation.clone()),
            id_counters: Some(self.current_id_counters()),
        };
        self.observed_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.last_entry_id = Some(assistant_entry_id);
        self.continuation = result.continuation;
        self.note_adopted_exchange(result.replay_attachments);
        self.needs_reconciliation = false;
        run.frozen_receipts.extend(adopted_receipts);
        self.push_transcript_message(assistant_msg.clone());

        for block in &assistant_msg.content {
            if let ContentBlock::Reasoning { text, .. } = block {
                if !text.is_empty() {
                    self.emit_trajectory_event(
                        Some(turn_id),
                        "reasoning",
                        json!({
                            "role": "assistant",
                            "thinking": text,
                            "entry_id": assistant_entry_id,
                        }),
                    )
                    .await;
                }
            }
        }
        self.emit_trajectory_event(
            Some(turn_id),
            "assistant_message",
            json!({
                "role": "assistant",
                "text": final_text,
                "entry_id": assistant_entry_id,
                "finish_reason": result.finish_reason,
            }),
        )
        .await;
        if !self.observers.is_empty() {
            self.persist_id_counters_best_effort().await;
        }

        self.deliver_retention_in_background();
        if let Some(gate) = self.idle_compaction_gate.as_mut() {
            gate.record_turn_activity(now_unix_ms());
        }

        publish_event(
            &self.event_tx,
            EngineEvent::TurnCompleted {
                session_id: self.session_id,
                run_id: run.run_id,
                turn_id,
                finish_reason: result.finish_reason,
            },
        );

        Ok(TurnSummary {
            run_id: run.run_id,
            turn_id,
            steps_executed,
            final_text,
            finish_reason: result.finish_reason,
            tool_results: run.tool_results,
            frozen_receipts: run.frozen_receipts,
            replayed_receipt_ids: run.contributions.replayed_ids,
            approval_invalidations: run.approval_invalidations,
            broker_stale_epoch_rejections: run.broker_stale_epoch_rejections,
            usage: run.usage,
            context_tokens: run.context_tokens,
        })
    }

    /// Note that an exchange is part of the transcript, with everything that its request delivered.
    pub(super) fn note_adopted_exchange(&mut self, attachments: Vec<ReplayAttachment>) {
        self.replay_attachments.extend(attachments);
        self.session_start_memory_retrieved = true;
    }
}
