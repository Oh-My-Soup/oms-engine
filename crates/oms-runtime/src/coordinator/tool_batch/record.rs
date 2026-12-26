//! Fourth step: record the outcome of every call when it is known, then adopt the whole exchange
//! into the transcript in one transaction (RFC-0001 §2.2 rule 1).

use oms_contracts::{
    CanonicalMessage, ContentBlock, DeliveryState, EffectLifecycleState, EngineEvent,
    InjectionReceipt, JournalEntry, MessageRole, ProviderItemId, ProviderTurnResult, RunId,
    ToolOutcome, ToolResultBlock,
};
use oms_kernel::ContributionRecord;
use oms_sdk::SessionStore;
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::json;

use super::{ToolBatch, missing_batch_slot};
use crate::{
    coordinator::{
        events::publish_event, late_evidence::UnresolvedCall, session::SessionCoordinator,
        turn::extract_text_from_blocks,
    },
    error::RuntimeError,
    kernel_bridge::{from_kernel_logical_call_id, non_empty_error_payload},
};

/// Why a prepared call must not run.
pub(super) struct Refusal {
    code: &'static str,
    pub(super) reason: String,
    hard_denial: bool,
}

impl Refusal {
    pub(super) fn new(code: &'static str, reason: String, hard_denial: bool) -> Self {
        Self {
            code,
            reason,
            hard_denial,
        }
    }

    /// A refusal that asking again cannot change.
    pub(super) fn hard(code: &'static str, reason: String) -> Self {
        Self::new(code, reason, true)
    }

    pub(super) fn soft(code: &'static str, reason: String) -> Self {
        Self::new(code, reason, false)
    }
}

impl SessionCoordinator {
    /// `Prepared -> Denied`.
    pub(super) async fn refuse_prepared(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
        refusal: Refusal,
    ) -> Result<(), RuntimeError> {
        batch.kernel.deny_prepared_call(
            slot_idx,
            non_empty_error_payload(403, refusal.code, &refusal.reason),
        )?;
        let outcome = ToolOutcome::Denied {
            reason: refusal.reason,
            hard_denial: refusal.hard_denial,
        };
        self.end_call_that_never_ran(batch, slot_idx, outcome).await
    }

    /// Announce and journal the end of a call whose tool did not start.
    pub(super) async fn end_call_that_never_ran(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
        outcome: ToolOutcome,
    ) -> Result<(), RuntimeError> {
        // Nothing is lost if the journal write fails, so frontends hear of it in any case.
        self.announce_outcome(batch, slot_idx, &outcome)?;
        self.journal_outcome(batch, slot_idx, outcome).await
    }

    /// Journal the end of a call whose tool ran, then announce it. A crash while other tools are
    /// still running does not lose the outcome.
    pub(super) async fn end_call_that_ran(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
        outcome: ToolOutcome,
    ) -> Result<(), RuntimeError> {
        self.journal_outcome(batch, slot_idx, outcome).await?;
        let slot = batch.slot(slot_idx)?;
        let outcome = slot.outcome.as_ref().ok_or_else(missing_batch_slot)?;
        self.announce_outcome(batch, slot_idx, outcome)
    }

    fn announce_outcome(
        &self,
        batch: &ToolBatch,
        slot_idx: usize,
        outcome: &ToolOutcome,
    ) -> Result<(), RuntimeError> {
        let spec = &batch.slot(slot_idx)?.spec;
        self.emit_tool_status(
            batch.turn_id,
            spec.logical_call_id,
            &spec.tool_name,
            terminal_state(outcome),
        );
        Ok(())
    }

    /// Append the terminal journal entry of a call, with its full redacted outcome, and keep that
    /// outcome for the transcript.
    async fn journal_outcome(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
        outcome: ToolOutcome,
    ) -> Result<(), RuntimeError> {
        let outcome = self.redact_tool_outcome(outcome);
        let state = terminal_state(&outcome);
        let slot = batch.slot(slot_idx)?;
        let entry = self.make_journal_entry(
            batch.turn_id,
            Some(slot.effect_id),
            Some(slot.spec.logical_call_id),
            state,
            json!({
                "kind": "tool_terminal",
                "batch_id": batch.batch_id.as_u64(),
                "provider_effect_id": batch.provider_effect_id.as_u64(),
                "call_index": slot_idx,
                "tool_name": slot.spec.tool_name,
                "state": state,
                "outcome": &outcome,
            }),
        )?;
        batch.slot_mut(slot_idx)?.outcome = Some(outcome);
        self.append_to_journal(entry).await
    }

    pub(in crate::coordinator) async fn append_to_journal(
        &mut self,
        entry: JournalEntry,
    ) -> Result<(), RuntimeError> {
        let fence = self.storage_fence();
        self.observed_rev = self.store.append_journal_entry(&fence, entry).await?;
        Ok(())
    }

    /// Commit the assistant tool-call message, the ordered tool results, the adopted
    /// contributions, the retention records, the continuation and the ID counters in ONE SINGLE
    /// atomic transaction, then publish the results.
    pub(super) async fn record_exchange(
        &mut self,
        run_id: RunId,
        batch: &ToolBatch,
        turn_result: &ProviderTurnResult,
        active_frozen_contributions: &mut Vec<(InjectionReceipt, ContributionRecord)>,
        all_frozen_receipts: &mut Vec<InjectionReceipt>,
        current_turn_middleware_ids: &[String],
    ) -> Result<Vec<ToolResultBlock>, RuntimeError> {
        let turn_id = batch.turn_id;

        // Adopt only the contributions that this request carried. Those of an earlier request that
        // failed stay as they are.
        let mut adopted_receipts: Vec<InjectionReceipt> =
            Vec::with_capacity(active_frozen_contributions.len());
        for (receipt, record) in active_frozen_contributions.iter_mut() {
            record.adopt_canonically()?;
            let mut adopted = receipt.clone();
            adopted.delivery_state = DeliveryState::CanonicallyAdopted;
            adopted_receipts.push(adopted);
        }

        let assistant_entry_id = self.allocate_entry_id()?;
        let assistant_msg = CanonicalMessage {
            entry_id: assistant_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id,
            role: MessageRole::Assistant,
            content: self.redact_content_blocks(assistant_blocks(batch, turn_result)),
            created_at_unix_ms: self.current_timestamp_unix_ms(),
            injection_receipts: adopted_receipts.clone(),
        };
        let created_at = batch
            .restored_from_unix_ms
            .unwrap_or(assistant_msg.created_at_unix_ms);
        let mut retention_records =
            self.build_retention_records(assistant_entry_id, &assistant_msg, created_at)?;
        let assistant_journal = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "assistant_tool_call_turn_recorded",
                "provider_effect_id": batch.provider_effect_id.as_u64(),
                "run_id": run_id.as_u64(),
                "entry_id": assistant_entry_id,
                "batch_id": batch.batch_id.as_u64(),
                "middleware_injection_ids": current_turn_middleware_ids,
            }),
        )?;

        let ordered_results = ordered_results(batch)?;
        let tool_entry_id = self.allocate_entry_id()?;
        let tool_msg = CanonicalMessage {
            entry_id: tool_entry_id,
            parent_entry_id: Some(assistant_entry_id),
            turn_id,
            role: MessageRole::Tool,
            content: ordered_results
                .iter()
                .cloned()
                .map(ContentBlock::ToolResult)
                .collect(),
            created_at_unix_ms: self.current_timestamp_unix_ms(),
            injection_receipts: Vec::new(),
        };
        retention_records.extend(self.build_retention_records(
            tool_entry_id,
            &tool_msg,
            created_at,
        )?);
        let batch_journal = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "tool_batch_recorded",
                "provider_effect_id": batch.provider_effect_id.as_u64(),
                "run_id": run_id.as_u64(),
                "batch_id": batch.batch_id.as_u64(),
                "entry_id": tool_entry_id,
                "published_count": ordered_results.len(),
            }),
        )?;

        let grouped_commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![assistant_journal, batch_journal],
            canonical_messages: vec![assistant_msg.clone(), tool_msg.clone()],
            adopted_injection_ids: adopted_receipts
                .iter()
                .map(|receipt| receipt.injection_id.clone())
                .collect(),
            retention_records,
            continuation_update: Some(turn_result.continuation.clone()),
            id_counters: Some(self.current_id_counters()),
            replay_attachments: self.storable_replay_attachments(&turn_result.replay_attachments),
        };
        self.observed_rev = self
            .commit_grouped_exchange_atomic_async(grouped_commit)
            .await?;

        self.last_entry_id = Some(tool_entry_id);
        self.continuation.clone_from(&turn_result.continuation);
        all_frozen_receipts.extend(adopted_receipts);
        active_frozen_contributions.clear();
        self.push_transcript_message(assistant_msg.clone());
        self.push_transcript_message(tool_msg);
        // Before the first await, so that a run that is dropped at an observer loses nothing.
        self.note_adopted_exchange(turn_result.replay_attachments.clone());

        // Nobody may hear of a result that the storage did not accept, so the events come after
        // the commit.
        for result in &ordered_results {
            publish_event(
                &self.event_tx,
                EngineEvent::ToolCallFinished {
                    session_id: self.session_id,
                    turn_id,
                    result: result.clone(),
                },
            );
        }
        self.expect_late_replies(batch);
        self.observe_exchange(&assistant_msg, &ordered_results, tool_entry_id)
            .await;
        self.deliver_retention_in_background();
        Ok(ordered_results)
    }

    /// Remember the recorded calls that a module may still answer.
    fn expect_late_replies(&mut self, batch: &ToolBatch) {
        for (slot, kernel) in batch.slots.iter().zip(batch.kernel.calls()) {
            if matches!(slot.outcome, Some(ToolOutcome::OutcomeUnknown { .. })) {
                self.late_evidence.expect_reply(
                    slot.spec.logical_call_id,
                    UnresolvedCall {
                        kernel: *kernel,
                        effect_id: slot.effect_id,
                        turn_id: batch.turn_id,
                        tool_name: slot.spec.tool_name.clone(),
                    },
                );
            }
        }
    }

    /// Send the recorded exchange to the trajectory observers.
    async fn observe_exchange(
        &self,
        assistant_msg: &CanonicalMessage,
        ordered_results: &[ToolResultBlock],
        tool_entry_id: u64,
    ) {
        let turn_id = Some(assistant_msg.turn_id);
        for block in &assistant_msg.content {
            match block {
                ContentBlock::Reasoning { text, .. } if !text.is_empty() => {
                    self.emit_trajectory_event(
                        turn_id,
                        "reasoning",
                        json!({
                            "role": "assistant",
                            "thinking": text,
                            "entry_id": assistant_msg.entry_id,
                        }),
                    )
                    .await;
                }
                ContentBlock::ToolCall(spec) => {
                    self.emit_trajectory_event(
                        turn_id,
                        "tool_call",
                        json!({
                            "role": "assistant",
                            "entry_id": assistant_msg.entry_id,
                            "logical_call_id": spec.logical_call_id.as_u64(),
                            "tool_name": spec.tool_name,
                            "arguments": spec.arguments_json,
                            "providerItemId": spec.provider_item_id.as_ref().map(ProviderItemId::as_str),
                        }),
                    )
                    .await;
                }
                _ => {}
            }
        }
        for block in ordered_results {
            let summary_text = match &block.outcome {
                ToolOutcome::Completed { output } => {
                    extract_text_from_blocks(&output.content_blocks)
                }
                ToolOutcome::Failed { message, .. } => message.clone(),
                ToolOutcome::Denied { reason, .. }
                | ToolOutcome::Cancelled { reason, .. }
                | ToolOutcome::OutcomeUnknown { reason, .. } => reason.clone(),
            };
            self.emit_trajectory_event(
                turn_id,
                "tool_result",
                json!({
                    "role": "tool",
                    "entry_id": tool_entry_id,
                    "logical_call_id": block.logical_call_id.as_u64(),
                    "tool_name": block.tool_name,
                    "text": summary_text,
                    "outcome": block.outcome,
                    "providerItemId": block.provider_item_id.as_ref().map(ProviderItemId::as_str),
                }),
            )
            .await;
        }
    }
}

/// The content of the assistant message, with the calls as the kernel numbered them.
fn assistant_blocks(batch: &ToolBatch, turn_result: &ProviderTurnResult) -> Vec<ContentBlock> {
    let mut calls = batch.slots.iter().map(|slot| slot.spec.clone());
    let mut blocks = Vec::with_capacity(turn_result.assistant_content.len());
    let mut has_call_blocks = false;
    for block in &turn_result.assistant_content {
        if matches!(block, ContentBlock::ToolCall(_)) {
            has_call_blocks = true;
            blocks.extend(calls.next().map(ContentBlock::ToolCall));
        } else {
            blocks.push(block.clone());
        }
    }
    if !has_call_blocks {
        blocks.extend(calls.map(ContentBlock::ToolCall));
    }
    blocks
}

/// The results in the canonical order that the kernel published them in.
fn ordered_results(batch: &ToolBatch) -> Result<Vec<ToolResultBlock>, RuntimeError> {
    debug_assert!(
        batch.kernel.is_batch_complete(),
        "all host-owned calls must reach Recorded before canonical commit"
    );
    batch
        .kernel
        .published_outcomes()
        .iter()
        .map(|published| -> Result<ToolResultBlock, RuntimeError> {
            let slot = batch.slot(published.canonical_index)?;
            Ok(ToolResultBlock {
                logical_call_id: from_kernel_logical_call_id(published.logical_call_id),
                provider_call_id: slot.spec.provider_call_id.clone(),
                provider_item_id: slot.spec.provider_item_id.clone(),
                tool_name: slot.spec.tool_name.clone(),
                outcome: slot.outcome.clone().ok_or_else(missing_batch_slot)?,
            })
        })
        .collect()
}

const fn terminal_state(outcome: &ToolOutcome) -> EffectLifecycleState {
    match outcome {
        ToolOutcome::Completed { .. } => EffectLifecycleState::Completed,
        ToolOutcome::Failed { .. } => EffectLifecycleState::Failed,
        ToolOutcome::Denied { .. } => EffectLifecycleState::Denied,
        ToolOutcome::Cancelled { .. } => EffectLifecycleState::Cancelled,
        ToolOutcome::OutcomeUnknown { .. } => EffectLifecycleState::OutcomeUnknown,
    }
}
