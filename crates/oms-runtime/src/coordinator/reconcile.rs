//! Gives every effect that a crash or a storage error left open a terminal outcome, and adopts
//! provider responses that are journaled but not in the transcript (RFC-0001 §2.2, Scenario 4).
//!
//! Nothing is sent or executed here. Each step can be interrupted and repeated.

use std::collections::BTreeSet;

use oms_contracts::{
    CanonicalMessage, ContentBlock, DeliveryState, EffectId, EffectLifecycleState, EngineEvent,
    ExecutionContextScope, ExecutionOwner, InjectionReceipt, JournalEntry, LogicalCallId,
    MessageRole, ProviderTurnResult, RunId,
};
use oms_kernel::{ContributionRecord, EffectCall, KernelError};
use oms_memory_local::PromptPlanner;
use oms_sdk::SessionStore;
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::{Value, json};

use super::{
    compaction::COMPACTION_SUMMARY_KIND,
    events::publish_event,
    recovery::RecoveredEffect,
    session::{SessionCoordinator, now_unix_ms},
    side_question::SIDE_QUESTION_KIND,
    tool_batch::InterruptedExchange,
};
use crate::{
    error::RuntimeError,
    kernel_bridge::{
        canonical_tool_id, digest256_from_content_digest, non_empty_error_payload,
        to_kernel_effect_id, to_kernel_logical_call_id,
    },
};

const OUTCOME_UNKNOWN: &str = "crash_recovery_outcome_unknown";

/// What [`SessionCoordinator::reconcile_pending_work`] changed.
#[derive(Debug, Default)]
pub(super) struct Reconciliation {
    /// Effects that may have run and are now `OutcomeUnknown`.
    pub(super) unknown_effects: Vec<RecoveredEffect>,
    /// Number of journaled provider responses that are now part of the session.
    pub(super) provider_outcomes: usize,
    /// Contributions whose delivery is unknown.
    pub(super) unknown_receipts: Vec<String>,
}

impl SessionCoordinator {
    /// Before new work starts, finish what an earlier run of this coordinator left open. Does
    /// nothing if that run ended cleanly.
    pub(super) async fn reconcile_interrupted_run(&mut self) -> Result<(), RuntimeError> {
        if self.needs_reconciliation {
            self.reload_own_commits().await?;
            self.reconcile_pending_work().await?;
        }
        Ok(())
    }

    /// Take over commits whose answer was lost, for example because the caller dropped the run
    /// during a commit, with everything that the run would have noted after them. As long as the
    /// lease is unchanged, nobody else has written to the session.
    async fn reload_own_commits(&mut self) -> Result<(), RuntimeError> {
        let header = self
            .store
            .load_header(self.session_id)
            .await?
            .ok_or(RuntimeError::SessionNotFound(self.session_id))?;
        if header.lease_holder != self.engine_id || header.lease_epoch != self.writer_lease_epoch {
            return Err(RuntimeError::StaleEpoch(format!(
                "another engine took over session {}, or its memory was deleted; resume it to continue",
                self.session_id
            )));
        }
        self.observed_rev = header.revision;

        let branch_changed = self.branch_id != header.active_branch_id;
        if branch_changed {
            self.branch_id = header.active_branch_id;
            if let ExecutionContextScope::Session {
                session_id,
                branch_id: _,
            } = self.context_scope
            {
                self.context_scope = ExecutionContextScope::Session {
                    session_id,
                    branch_id: self.branch_id,
                };
            }
        }

        let journal = self.store.load_journal(self.session_id).await?;
        let last_seq = journal
            .iter()
            .map(|entry| entry.journal_seq)
            .max()
            .unwrap_or(0);
        self.next_journal_seq = self.next_journal_seq.max(last_seq.saturating_add(1));

        let known = self.last_entry_id.unwrap_or(0);
        let transcript = self
            .store
            .load_transcript(self.session_id, self.branch_id)
            .await?;
        let attachments = self
            .store
            .load_replay_attachments(self.session_id, self.branch_id)?;
        if branch_changed {
            self.transcript = transcript
                .into_iter()
                .map(|mut message| {
                    message.content = self.redact_content_blocks(message.content);
                    message
                })
                .collect();
            self.last_entry_id = self.transcript.last().map(|message| message.entry_id);
            self.next_entry_id = self
                .last_entry_id
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
            self.replay_attachments = attachments;
            self.active_compacted_transcript = None;
            self.continuation = None;
        } else {
            let mut has_new_exchange = false;
            for mut message in transcript {
                if message.entry_id > known {
                    has_new_exchange |= message.role == MessageRole::Assistant;
                    message.content = self.redact_content_blocks(message.content);
                    self.last_entry_id = Some(message.entry_id);
                    self.next_entry_id = self.next_entry_id.max(message.entry_id.saturating_add(1));
                    self.push_transcript_message(message);
                }
            }
            if has_new_exchange {
                let new_attachments = attachments
                    .into_iter()
                    .filter(|attachment| !self.replay_attachments.contains(attachment))
                    .collect();
                self.note_adopted_exchange(new_attachments);
            }
        }

        let latest_reset = self
            .store
            .latest_reset_boundary(&self.session_id, &self.branch_id)?
            .map_or(0, |boundary| boundary.after_entry_id);
        let reset_changed = latest_reset != self.context_reset_after_entry_id;
        if reset_changed {
            self.context_reset_after_entry_id = latest_reset;
            self.active_compacted_transcript = None;
            self.continuation = None;
        }
        if branch_changed || reset_changed {
            let mut cfg = self.planner.config().clone();
            cfg.cache_epoch = cfg
                .cache_epoch
                .checked_add(1)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
            self.planner = PromptPlanner::new(cfg);
            self.restore_compaction_epoch(&journal, self.context_reset_after_entry_id);
        } else {
            self.restore_compaction_epoch(&journal, known.max(self.context_reset_after_entry_id));
        }
        Ok(())
    }

    /// Resolve all pending effects of this branch, and publish a warning for each effect whose
    /// outcome is unknown.
    pub(super) async fn reconcile_pending_work(&mut self) -> Result<Reconciliation, RuntimeError> {
        let mut done = Reconciliation::default();

        let mut outcomes = self.store.load_pending_provider_outcomes(self.session_id)?;
        outcomes.retain(|entry| entry.branch_id == self.branch_id);
        if !outcomes.is_empty() {
            let journal = self.store.load_journal(self.session_id).await?;
            for entry in &outcomes {
                self.adopt_provider_outcome(entry, &journal, &mut done)
                    .await?;
                done.provider_outcomes += 1;
            }
        }

        // The calls of the exchanges above have their outcomes now, so they are not listed again.
        let mut pending = self.store.load_pending_dispatches(self.session_id)?;
        pending.retain(|entry| entry.branch_id == self.branch_id);
        for entry in &pending {
            self.end_unresolved_effect(entry, &mut done).await?;
        }

        self.continuation = None;
        self.needs_reconciliation = false;
        Ok(done)
    }

    /// Bring a journaled provider response into the transcript.
    async fn adopt_provider_outcome(
        &mut self,
        entry: &JournalEntry,
        journal: &[JournalEntry],
        done: &mut Reconciliation,
    ) -> Result<(), RuntimeError> {
        let turn_result: Option<ProviderTurnResult> = entry
            .payload_json
            .get("turn_result")
            .and_then(|value| serde_json::from_value(value.clone()).ok());
        let mut contributions = match entry.effect_id {
            Some(effect_id) => self.acknowledged_contributions(effect_id)?,
            None => Vec::new(),
        };

        let (Some(mut turn_result), Some(effect_id)) = (turn_result, entry.effect_id) else {
            return self
                .record_unusable_outcome(entry, &[], &contributions)
                .await;
        };
        // The provider state that a continuation names is not trusted after an interruption, and a
        // payload that is not stored was lost with the process.
        turn_result.continuation = None;
        turn_result.replay_attachments =
            self.storable_replay_attachments(&turn_result.replay_attachments);

        let has_host_calls = turn_result
            .tool_calls
            .iter()
            .any(|call| call.execution_owner == ExecutionOwner::Host);
        if !has_host_calls {
            return self
                .adopt_text_outcome(entry, turn_result, contributions)
                .await;
        }

        let middleware_ids = journal
            .iter()
            .filter(|other| other.effect_id == Some(effect_id))
            .flat_map(|other| string_list(&other.payload_json, "middleware_injection_ids"))
            .collect::<Vec<String>>();
        let run_id = entry.payload_json.get("run_id").and_then(Value::as_u64);
        let exchange = InterruptedExchange {
            run_id: RunId::new(run_id.unwrap_or(0)),
            turn_id: entry.turn_id,
            responded_at_unix_ms: entry.recorded_at_unix_ms,
            provider_effect_id: effect_id,
            turn_result: &turn_result,
            journal,
            middleware_ids: &middleware_ids,
        };
        match self.restore_exchange(&exchange, &mut contributions).await {
            Ok(effects) => {
                for effect in effects {
                    self.warn_outcome_unknown(format!(
                        "the engine stopped before it stored the result of {}; the call may have run and is not repeated",
                        effect.tool_name.as_deref().unwrap_or("a tool call")
                    ));
                    done.unknown_effects.push(effect);
                }
                Ok(())
            }
            // The provider sent calls that no result can be matched to, so none of them ran.
            Err(RuntimeError::MalformedNativeCorrelation(_)) => {
                let tool_names: Vec<&str> = turn_result
                    .tool_calls
                    .iter()
                    .map(|call| call.tool_name.as_str())
                    .collect();
                self.record_unusable_outcome(entry, &tool_names, &contributions)
                    .await
            }
            Err(error) => Err(error),
        }
    }

    /// Load the contributions that the provider acknowledged with the call `effect_id`.
    fn acknowledged_contributions(
        &mut self,
        effect_id: EffectId,
    ) -> Result<Vec<(InjectionReceipt, ContributionRecord)>, RuntimeError> {
        let mut contributions = Vec::new();
        for receipt in self
            .store
            .load_receipts_for_effect(self.session_id, effect_id)?
        {
            if receipt.delivery_state != DeliveryState::Acknowledged {
                continue;
            }
            let mut record = self.submitted_record(&receipt, effect_id)?;
            record.acknowledge(receipt.delivered_at_unix_ms.unwrap_or_else(now_unix_ms))?;
            contributions.push((receipt, record));
        }
        Ok(contributions)
    }

    fn submitted_record(
        &mut self,
        receipt: &InjectionReceipt,
        effect_id: EffectId,
    ) -> Result<ContributionRecord, RuntimeError> {
        let mut record = ContributionRecord::freeze(
            self.contribution_id_alloc.allocate()?,
            digest256_from_content_digest(&receipt.rendered_content_digest),
        );
        record.submit(to_kernel_effect_id(effect_id))?;
        Ok(record)
    }

    /// Adopt a response without host calls as the assistant's answer.
    async fn adopt_text_outcome(
        &mut self,
        entry: &JournalEntry,
        turn_result: ProviderTurnResult,
        contributions: Vec<(InjectionReceipt, ContributionRecord)>,
    ) -> Result<(), RuntimeError> {
        let mut adopted_receipts = Vec::with_capacity(contributions.len());
        for (mut receipt, mut record) in contributions {
            record.adopt_canonically()?;
            receipt.delivery_state = DeliveryState::CanonicallyAdopted;
            adopted_receipts.push(receipt);
        }
        let adopted_injection_ids = adopted_receipts
            .iter()
            .map(|receipt| receipt.injection_id.clone())
            .collect();

        let entry_id = self.allocate_entry_id()?;
        let message = CanonicalMessage {
            entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: entry.turn_id,
            role: MessageRole::Assistant,
            content: self.redact_content_blocks(turn_result.assistant_content),
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: adopted_receipts,
        };
        let recorded = self.make_journal_entry(
            entry.turn_id,
            entry.effect_id,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "provider_outcome_adopted",
                "provider_effect_id": entry.effect_id.map(EffectId::as_u64),
                "entry_id": entry_id,
                "finish_reason": turn_result.finish_reason,
            }),
        )?;
        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![recorded],
            retention_records: self.build_retention_records(
                entry_id,
                &message,
                entry.recorded_at_unix_ms,
            )?,
            canonical_messages: vec![message.clone()],
            adopted_injection_ids,
            replay_attachments: turn_result.replay_attachments.clone(),
            continuation_update: Some(None),
            id_counters: Some(self.current_id_counters()),
        };
        self.observed_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.last_entry_id = Some(entry_id);
        self.push_transcript_message(message);
        self.note_adopted_exchange(turn_result.replay_attachments);
        Ok(())
    }

    /// Close a journaled response that cannot become an assistant message, with a notice for the
    /// model.
    async fn record_unusable_outcome(
        &mut self,
        entry: &JournalEntry,
        tool_names: &[&str],
        contributions: &[(InjectionReceipt, ContributionRecord)],
    ) -> Result<(), RuntimeError> {
        let reason = format!(
            "crash recovery found unadopted provider outcome (effect {:?}, turn {}, tools {tool_names:?}); marked recovered without blind tool replay",
            entry.effect_id,
            entry.turn_id.as_u64(),
        );
        let recorded = self.make_journal_entry(
            entry.turn_id,
            entry.effect_id,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "provider_outcome_adopted",
                "provider_effect_id": entry.effect_id.map(EffectId::as_u64),
                "interrupted_tool_calls": tool_names,
                "reason": reason,
            }),
        )?;
        let adopted_injection_ids = contributions
            .iter()
            .map(|(receipt, _)| receipt.injection_id.clone())
            .collect();
        self.commit_notice(
            recorded,
            format!("[recovery:pending_provider_outcome] {reason}"),
            adopted_injection_ids,
        )
        .await?;
        publish_event(
            &self.event_tx,
            EngineEvent::Warning {
                code: "crash_recovery_pending_provider_outcome".to_owned(),
                message: reason,
            },
        );
        Ok(())
    }

    /// Move an effect without a known outcome to `OutcomeUnknown` through the verified kernel
    /// state machine, and its submitted contributions to `DeliveryUnknown`.
    async fn end_unresolved_effect(
        &mut self,
        entry: &JournalEntry,
        done: &mut Reconciliation,
    ) -> Result<(), RuntimeError> {
        let field = |name: &str| entry.payload_json.get(name).and_then(Value::as_str);
        let tool_name = field("tool_name").map(ToOwned::to_owned);
        let is_side_question = matches!(
            field("kind"),
            Some(SIDE_QUESTION_KIND | COMPACTION_SUMMARY_KIND)
        );
        let reason = format!(
            "crash recovery observed pending effect {:?} (call {:?}, tool {tool_name:?}) in {:?} without terminal outcome; conservatively marked OutcomeUnknown without automatic replay",
            entry.effect_id, entry.logical_call_id, entry.state
        );

        let effect_id = entry.effect_id.unwrap_or_else(EffectId::initial);
        let digest = digest256_from_content_digest(&entry.payload_digest);
        let mut effect = EffectCall::propose(
            to_kernel_logical_call_id(entry.logical_call_id.unwrap_or_else(LogicalCallId::initial)),
            to_kernel_effect_id(effect_id),
            canonical_tool_id(tool_name.as_deref().unwrap_or("provider_turn")),
            digest,
            oms_kernel::ExecutionOwner::Host,
            true,
        );
        effect.prepare(digest)?;
        effect.authorize()?;
        effect.commit_dispatch()?;
        if entry.state == EffectLifecycleState::Dispatched {
            effect.begin_dispatch()?;
        }
        effect.recover_uncertain(non_empty_error_payload(503, OUTCOME_UNKNOWN, &reason))?;
        effect.adopt_recorded()?;

        self.mark_deliveries_unknown(entry, effect_id, done)?;

        let terminal = self.make_journal_entry(
            entry.turn_id,
            entry.effect_id,
            entry.logical_call_id,
            EffectLifecycleState::OutcomeUnknown,
            json!({
                "kind": OUTCOME_UNKNOWN,
                "previous_state": entry.state,
                "tool_name": tool_name,
                "reason": reason,
            }),
        )?;
        if is_side_question {
            // The answer was never part of the conversation, so nobody needs a notice.
            self.observed_rev = self
                .store
                .append_journal_entry(&self.storage_fence(), terminal)
                .await?;
        } else {
            self.commit_notice(
                terminal,
                format!("[recovery:outcome_unknown] {reason}"),
                Vec::new(),
            )
            .await?;
            self.warn_outcome_unknown(reason);
        }
        done.unknown_effects.push(RecoveredEffect {
            effect_id: entry.effect_id,
            logical_call_id: entry.logical_call_id,
            tool_name,
            previous_state: entry.state,
            final_state: EffectLifecycleState::OutcomeUnknown,
        });
        Ok(())
    }

    /// `Submitted -> DeliveryUnknown` for all contributions of an unresolved provider call.
    fn mark_deliveries_unknown(
        &mut self,
        entry: &JournalEntry,
        effect_id: EffectId,
        done: &mut Reconciliation,
    ) -> Result<(), RuntimeError> {
        let mut injection_ids: BTreeSet<String> =
            string_list(&entry.payload_json, "submitted_injection_ids")
                .into_iter()
                .collect();
        if entry.effect_id.is_some() {
            injection_ids.extend(
                self.store
                    .load_receipts_for_effect(self.session_id, effect_id)?
                    .into_iter()
                    .filter(|receipt| receipt.delivery_state == DeliveryState::Submitted)
                    .map(|receipt| receipt.injection_id),
            );
        }
        for injection_id in injection_ids {
            let Some(receipt) = self.store.load_injection_receipt(&injection_id)? else {
                continue;
            };
            // Older versions stored the dispatch before they marked its contributions, so a named
            // contribution can still be `Frozen`.
            let steps: &[DeliveryState] = match receipt.delivery_state {
                DeliveryState::Submitted => &[DeliveryState::DeliveryUnknown],
                DeliveryState::Frozen => {
                    &[DeliveryState::Submitted, DeliveryState::DeliveryUnknown]
                }
                DeliveryState::Acknowledged
                | DeliveryState::CanonicallyAdopted
                | DeliveryState::NotDelivered
                | DeliveryState::DeliveryUnknown => continue,
            };
            self.submitted_record(&receipt, effect_id)?
                .mark_delivery_unknown()?;
            for state in steps {
                let (new_rev, _) = self.store.transition_injection_receipt_for_effect(
                    &self.storage_fence(),
                    &injection_id,
                    *state,
                    None,
                    entry.effect_id,
                )?;
                self.observed_rev = new_rev;
            }
            done.unknown_receipts.push(injection_id);
        }
        Ok(())
    }

    /// Commit a journal entry together with a notice that tells the model what was lost.
    async fn commit_notice(
        &mut self,
        journal_entry: JournalEntry,
        text: String,
        adopted_injection_ids: Vec<String>,
    ) -> Result<(), RuntimeError> {
        let entry_id = self.allocate_entry_id()?;
        let notice = CanonicalMessage {
            entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: journal_entry.turn_id,
            role: MessageRole::Developer,
            content: vec![ContentBlock::Text { text }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![journal_entry],
            canonical_messages: vec![notice.clone()],
            adopted_injection_ids,
            retention_records: Vec::new(),
            replay_attachments: Vec::new(),
            continuation_update: Some(None),
            id_counters: Some(self.current_id_counters()),
        };
        self.observed_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.last_entry_id = Some(entry_id);
        self.push_transcript_message(notice);
        Ok(())
    }

    fn warn_outcome_unknown(&self, message: String) {
        publish_event(
            &self.event_tx,
            EngineEvent::Warning {
                code: OUTCOME_UNKNOWN.to_owned(),
                message,
            },
        );
    }
}

fn string_list(payload: &Value, key: &str) -> Vec<String> {
    payload
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(ToOwned::to_owned))
        .collect()
}
