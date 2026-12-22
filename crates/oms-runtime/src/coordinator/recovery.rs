//! Reopens a stored session after a crash or on another engine.

use std::collections::BTreeSet;

use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, DeliveryState, EffectId, EffectLifecycleState,
    EngineEvent, ExecutionOwner, InjectionReceipt, LeaseEpoch, LogicalCallId, MessageRole,
    ProviderTurnResult, SessionId, TurnId,
};
use oms_kernel::{
    ContributionRecord, EffectCall, KernelError,
    LogicalCallIdAllocator as KernelLogicalCallIdAllocator,
};
use oms_memory_local::{PromptPlanner, ReplayResult};
use oms_sdk::SessionStore;
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::{Value, json};

use super::{
    builder::SessionCoordinatorBuilder,
    events::publish_event,
    session::{SessionCoordinator, now_unix_ms},
};
use crate::{
    error::RuntimeError,
    kernel_bridge::{
        canonical_tool_id, digest256_from_content_digest, non_empty_error_payload,
        to_kernel_effect_id, to_kernel_logical_call_id,
    },
};

/// Summary of one incomplete journaled effect conservatively reconciled during startup recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredEffect {
    pub effect_id: Option<EffectId>,
    pub logical_call_id: Option<LogicalCallId>,
    pub tool_name: Option<String>,
    pub previous_state: EffectLifecycleState,
    pub final_state: EffectLifecycleState,
}

/// Result returned by [`SessionCoordinator::recover_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub lease_epoch: LeaseEpoch,
    pub revision: u64,
    pub recovered_effects: Vec<RecoveredEffect>,
    pub recovered_provider_outcomes: usize,
    pub recovered_unknown_receipts: Vec<String>,
    pub replayed_contributions: ReplayResult,
    pub pending_retention_count: usize,
}

impl SessionCoordinatorBuilder {
    /// Reopen an existing session from SQLite WAL, conservatively reconciling any pending
    /// `MayHaveDispatched` (`DispatchCommitted` / `Dispatched`) journal entries to
    /// `OutcomeUnknown` via `oms_kernel::EffectCall::recover_uncertain` (with ZERO automatic
    /// re-execution) and replaying frozen adopted [`InjectionReceipt`]s via
    /// `PromptPlanner::replay_from_frozen_receipts` WITHOUT calling `MemorySystem::retrieve_contributions`
    /// (RFC-0001 Scenarios 4 & 11).
    ///
    /// If `take_over_lease` is `true` (or if `engine_id` differs from the stored lease holder),
    /// atomically replaces the session lease at a strictly greater `LeaseEpoch` and advances
    /// the shared [`LiveEpochFence`].
    ///
    /// [`LiveEpochFence`]: oms_security_runtime::LiveEpochFence
    pub async fn recover_session(
        self,
        take_over_lease: bool,
    ) -> Result<(SessionCoordinator, RecoveryReport), RuntimeError> {
        let mut header = self
            .store
            .load_header(self.config.session_id)
            .await?
            .ok_or(RuntimeError::SessionNotFound(self.config.session_id))?;

        if take_over_lease || header.lease_holder != self.config.engine_id {
            let live_epoch = self.epochs.current().lease_epoch;
            let next_epoch = header.lease_epoch.max(live_epoch).checked_next()?;
            header = SessionCoordinator::take_over_lease(
                &self.store,
                self.config.session_id,
                self.config.engine_id,
                next_epoch,
                &self.epochs,
            )?;
        } else {
            self.epochs.advance_lease(header.lease_epoch);
        }

        let transcript = self
            .store
            .load_transcript(self.config.session_id, self.config.branch_id)
            .await?;
        let journal = self.store.load_journal(self.config.session_id).await?;
        let id_counters = self
            .store
            .load_session_id_counters(self.config.session_id)?;

        // Reconstruct historical middleware `injection_id`s from journal entries (`M10`) so
        // switching live middleware (e.g. `ModeGateMiddleware` Plan -> Normal) never replays
        // obsolete middleware instructions on recovery.
        let mut historical_middleware_injection_ids: BTreeSet<String> = BTreeSet::new();
        for j in &journal {
            if let Some(arr) = j
                .payload_json
                .get("middleware_injection_ids")
                .and_then(Value::as_array)
            {
                for id_value in arr {
                    if let Some(id) = id_value.as_str() {
                        historical_middleware_injection_ids.insert(id.to_owned());
                    }
                }
            }
        }

        // Reconstruct checked monotonic allocators strictly above all persisted IDs.
        let max_entry_id = transcript.iter().map(|msg| msg.entry_id).max().unwrap_or(0);
        let last_entry_id = transcript.last().map(|msg| msg.entry_id);
        let max_journal_seq = journal.iter().map(|j| j.journal_seq).max().unwrap_or(0);
        let max_turn_id = journal
            .iter()
            .map(|j| j.turn_id.as_u64())
            .chain(transcript.iter().map(|msg| msg.turn_id.as_u64()))
            .max()
            .unwrap_or(0);
        let max_effect_id = journal
            .iter()
            .filter_map(|j| j.effect_id.map(EffectId::as_u64))
            .max()
            .unwrap_or(0);
        let max_logical_call_id = journal
            .iter()
            .filter_map(|j| j.logical_call_id.map(LogicalCallId::as_u64))
            .chain(transcript.iter().flat_map(|msg| {
                msg.content.iter().filter_map(|block| match block {
                    ContentBlock::ToolCall(spec) => Some(spec.logical_call_id.as_u64()),
                    ContentBlock::ToolResult(res) => Some(res.logical_call_id.as_u64()),
                    _ => None,
                })
            }))
            .max()
            .unwrap_or(0);

        let mut coordinator = self.into_coordinator(&header, &id_counters);
        coordinator.resumed_from_storage = true;
        coordinator.historical_middleware_injection_ids = historical_middleware_injection_ids;
        coordinator.next_turn_id = TurnId::new(
            max_turn_id
                .checked_add(1)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?,
        );
        coordinator.next_effect_id = EffectId::new(
            max_effect_id
                .checked_add(1)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?,
        );
        coordinator.logical_call_id_alloc = KernelLogicalCallIdAllocator::new(
            max_logical_call_id
                .checked_add(1)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?,
        );
        coordinator.next_entry_id = max_entry_id
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        coordinator.last_entry_id = last_entry_id;
        coordinator.next_journal_seq = max_journal_seq
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;

        // Imported sessions, and sessions from before a secret was registered, can still hold it.
        // The projection sent to the provider must not.
        coordinator.transcript = transcript
            .into_iter()
            .map(|mut message| {
                message.content = coordinator.redact_content_blocks(message.content);
                message
            })
            .collect();

        // 1. Reconcile pending `DispatchCommitted` / `Dispatched` journal entries -> `OutcomeUnknown`.
        let pending = coordinator
            .store
            .load_pending_dispatches(coordinator.session_id)?;
        let mut recovered_effects = Vec::with_capacity(pending.len());
        let mut recovered_unknown_receipts = Vec::new();
        let mut recovered_turns: BTreeSet<u64> = BTreeSet::new();

        for entry in pending {
            let tool_name = entry
                .payload_json
                .get("tool_name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);

            // Transition through the verified `oms_kernel::EffectCall` state machine!
            let k_lcid = to_kernel_logical_call_id(
                entry.logical_call_id.unwrap_or_else(LogicalCallId::initial),
            );
            let k_eid = to_kernel_effect_id(entry.effect_id.unwrap_or_else(EffectId::initial));
            let k_tool_id = canonical_tool_id(tool_name.as_deref().unwrap_or("provider_turn"));
            let k_digest = digest256_from_content_digest(&entry.payload_digest);

            let mut effect_call = EffectCall::propose(
                k_lcid,
                k_eid,
                k_tool_id,
                k_digest,
                oms_kernel::ExecutionOwner::Host,
                true,
            );
            effect_call.prepare(k_digest)?;
            effect_call.authorize()?;
            effect_call.commit_dispatch()?;
            if entry.state == EffectLifecycleState::Dispatched {
                effect_call.begin_dispatch()?;
            }

            let err_msg = format!(
                "crash recovery observed pending effect {:?} (call {:?}, tool {:?}) in {:?} without terminal outcome; conservatively marked OutcomeUnknown without automatic replay",
                entry.effect_id, entry.logical_call_id, tool_name, entry.state
            );
            effect_call.recover_uncertain(non_empty_error_payload(
                503,
                "crash_recovery_outcome_unknown",
                &err_msg,
            ))?;
            let _adopted = effect_call.adopt_recorded()?;

            // Collect every `Submitted` receipt associated with this pending provider dispatch
            // (both via `provider_effect_id` column and legacy `submitted_injection_ids` JSON)
            // and transition them conservatively to `DeliveryUnknown` (`delivered_at = None`).
            let mut candidate_receipt_ids: BTreeSet<String> = BTreeSet::new();
            if let Some(eid) = entry.effect_id {
                for receipt in coordinator
                    .store
                    .load_receipts_for_effect(coordinator.session_id, eid)?
                {
                    if receipt.delivery_state == DeliveryState::Submitted {
                        candidate_receipt_ids.insert(receipt.injection_id);
                    }
                }
            }
            if let Some(ids) = entry
                .payload_json
                .get("submitted_injection_ids")
                .and_then(Value::as_array)
            {
                for id_val in ids {
                    if let Some(inj_id) = id_val.as_str() {
                        candidate_receipt_ids.insert(inj_id.to_owned());
                    }
                }
            }
            for inj_id in candidate_receipt_ids {
                if let Some(existing) = coordinator.store.load_injection_receipt(&inj_id)? {
                    if existing.delivery_state == DeliveryState::Submitted {
                        let cid = coordinator.contribution_id_alloc.allocate()?;
                        let mut rec = ContributionRecord::freeze(
                            cid,
                            digest256_from_content_digest(&existing.rendered_content_digest),
                        );
                        rec.submit(k_eid)?;
                        rec.mark_delivery_unknown()?;
                        let fence = coordinator.storage_fence();
                        let (new_rev, _) =
                            coordinator.store.transition_injection_receipt_for_effect(
                                &fence,
                                &inj_id,
                                DeliveryState::DeliveryUnknown,
                                None,
                                entry.effect_id,
                            )?;
                        coordinator.observed_rev = new_rev;
                        recovered_unknown_receipts.push(inj_id);
                    }
                }
            }

            // Persist terminal OutcomeUnknown journal entry + canonical recovery notice atomically
            // WITHOUT adopting unrelated branch receipts (`H12`).
            let notice_entry_id = coordinator.allocate_entry_id()?;
            let notice_msg = CanonicalMessage {
                entry_id: notice_entry_id,
                parent_entry_id: coordinator.last_entry_id,
                turn_id: entry.turn_id,
                role: MessageRole::Developer,
                content: vec![ContentBlock::Text {
                    text: format!("[recovery:outcome_unknown] {err_msg}"),
                }],
                created_at_unix_ms: now_unix_ms(),
                injection_receipts: Vec::new(),
            };

            let journal_payload = json!({
                "kind": "crash_recovery_outcome_unknown",
                "previous_state": entry.state,
                "tool_name": tool_name,
                "reason": err_msg,
            });
            let terminal_journal = coordinator.make_journal_entry(
                entry.turn_id,
                entry.effect_id,
                entry.logical_call_id,
                EffectLifecycleState::OutcomeUnknown,
                journal_payload,
            )?;

            let commit = GroupedExchangeCommit {
                fence: coordinator.storage_fence(),
                terminal_journal_entries: vec![terminal_journal],
                canonical_messages: vec![notice_msg.clone()],
                adopted_injection_ids: Vec::new(),
                retention_records: Vec::new(),
                continuation_update: Some(None),
                id_counters: Some(coordinator.current_id_counters()),
            };
            let new_rev = coordinator
                .commit_grouped_exchange_atomic_async(commit)
                .await?;
            coordinator.observed_rev = new_rev;
            coordinator.last_entry_id = Some(notice_entry_id);
            coordinator.transcript.push(notice_msg);
            recovered_turns.insert(entry.turn_id.as_u64());

            publish_event(
                &coordinator.event_tx,
                EngineEvent::Warning {
                    code: "crash_recovery_outcome_unknown".to_owned(),
                    message: err_msg,
                },
            );

            recovered_effects.push(RecoveredEffect {
                effect_id: entry.effect_id,
                logical_call_id: entry.logical_call_id,
                tool_name,
                previous_state: entry.state,
                final_state: EffectLifecycleState::OutcomeUnknown,
            });
        }

        // 2. Reconcile completed-but-unadopted provider outcomes (`C2`) via
        //    `load_pending_provider_outcomes` without blindly re-executing tools or losing state!
        let pending_provider_outcomes = coordinator
            .store
            .load_pending_provider_outcomes(coordinator.session_id)?;
        let mut recovered_provider_outcomes = 0usize;

        for entry in pending_provider_outcomes {
            recovered_provider_outcomes += 1;
            let provider_eid = entry.effect_id;
            let reconstructed: Option<ProviderTurnResult> = entry
                .payload_json
                .get("turn_result")
                .and_then(|value| serde_json::from_value(value.clone()).ok());

            let effect_acked_receipts: Vec<InjectionReceipt> = match provider_eid {
                Some(eid) => coordinator
                    .store
                    .load_receipts_for_effect(coordinator.session_id, eid)?
                    .into_iter()
                    .filter(|receipt| receipt.delivery_state == DeliveryState::Acknowledged)
                    .collect(),
                None => Vec::new(),
            };

            let reconstructed_final_text = reconstructed.as_ref().filter(|tr| {
                !tr.tool_calls
                    .iter()
                    .any(|call| call.execution_owner == ExecutionOwner::Host)
            });

            if let Some(turn_result) = reconstructed_final_text {
                // Reconstructible final assistant text turn -> adopt cleanly & atomically!
                let redacted_content =
                    coordinator.redact_content_blocks(turn_result.assistant_content.clone());
                let adopted_ids: Vec<String> = effect_acked_receipts
                    .iter()
                    .map(|receipt| receipt.injection_id.clone())
                    .collect();
                let adopted_inline: Vec<InjectionReceipt> = effect_acked_receipts
                    .into_iter()
                    .map(|mut receipt| {
                        receipt.delivery_state = DeliveryState::CanonicallyAdopted;
                        receipt
                    })
                    .collect();

                let assistant_entry_id = coordinator.allocate_entry_id()?;
                let assistant_msg = CanonicalMessage {
                    entry_id: assistant_entry_id,
                    parent_entry_id: coordinator.last_entry_id,
                    turn_id: entry.turn_id,
                    role: MessageRole::Assistant,
                    content: redacted_content,
                    created_at_unix_ms: now_unix_ms(),
                    injection_receipts: adopted_inline,
                };
                let retention_records =
                    coordinator.build_retention_records(assistant_entry_id, &assistant_msg)?;
                let adopted_journal = coordinator.make_journal_entry(
                    entry.turn_id,
                    provider_eid,
                    None,
                    EffectLifecycleState::Recorded,
                    json!({
                        "kind": "provider_outcome_adopted",
                        "provider_effect_id": provider_eid.map(EffectId::as_u64),
                        "entry_id": assistant_entry_id,
                        "finish_reason": turn_result.finish_reason,
                    }),
                )?;
                let commit = GroupedExchangeCommit {
                    fence: coordinator.storage_fence(),
                    terminal_journal_entries: vec![adopted_journal],
                    canonical_messages: vec![assistant_msg.clone()],
                    adopted_injection_ids: adopted_ids,
                    retention_records,
                    continuation_update: Some(turn_result.continuation.clone()),
                    id_counters: Some(coordinator.current_id_counters()),
                };
                let new_rev = coordinator
                    .commit_grouped_exchange_atomic_async(commit)
                    .await?;
                coordinator.observed_rev = new_rev;
                coordinator.last_entry_id = Some(assistant_entry_id);
                coordinator.transcript.push(assistant_msg);
            } else {
                // Interrupted provider tool-call outcome (or non-reconstructible legacy entry):
                // record durable recovery adoption marker WITHOUT blindly executing tools!
                let tool_names: Vec<String> = reconstructed.as_ref().map_or_default(|tr| {
                    tr.tool_calls
                        .iter()
                        .map(|call| call.tool_name.clone())
                        .collect()
                });
                let warn_msg = format!(
                    "crash recovery found unadopted provider outcome (effect {:?}, turn {}, tools {:?}); marked recovered without blind tool replay",
                    provider_eid,
                    entry.turn_id.as_u64(),
                    tool_names,
                );
                let mut canonical_messages = Vec::new();
                let mut notice_id_opt = None;
                if !recovered_turns.contains(&entry.turn_id.as_u64()) {
                    let notice_entry_id = coordinator.allocate_entry_id()?;
                    canonical_messages.push(CanonicalMessage {
                        entry_id: notice_entry_id,
                        parent_entry_id: coordinator.last_entry_id,
                        turn_id: entry.turn_id,
                        role: MessageRole::Developer,
                        content: vec![ContentBlock::Text {
                            text: format!("[recovery:pending_provider_outcome] {warn_msg}"),
                        }],
                        created_at_unix_ms: now_unix_ms(),
                        injection_receipts: Vec::new(),
                    });
                    notice_id_opt = Some(notice_entry_id);
                }
                let adopted_journal = coordinator.make_journal_entry(
                    entry.turn_id,
                    provider_eid,
                    None,
                    EffectLifecycleState::Recorded,
                    json!({
                        "kind": "provider_outcome_adopted",
                        "provider_effect_id": provider_eid.map(EffectId::as_u64),
                        "interrupted_tool_calls": tool_names,
                        "reason": warn_msg,
                    }),
                )?;
                let commit = GroupedExchangeCommit {
                    fence: coordinator.storage_fence(),
                    terminal_journal_entries: vec![adopted_journal],
                    canonical_messages: canonical_messages.clone(),
                    adopted_injection_ids: Vec::new(),
                    retention_records: Vec::new(),
                    continuation_update: Some(None),
                    id_counters: Some(coordinator.current_id_counters()),
                };
                let new_rev = coordinator
                    .commit_grouped_exchange_atomic_async(commit)
                    .await?;
                coordinator.observed_rev = new_rev;
                if let Some(nid) = notice_id_opt {
                    coordinator.last_entry_id = Some(nid);
                    coordinator.transcript.extend(canonical_messages);
                }
                publish_event(
                    &coordinator.event_tx,
                    EngineEvent::Warning {
                        code: "crash_recovery_pending_provider_outcome".to_owned(),
                        message: warn_msg,
                    },
                );
            }
        }

        // 3. Replay frozen `CanonicallyAdopted` memory receipts (excluding live middleware
        //    receipts per `M10`) WITHOUT calling `MemorySystem::retrieve_contributions`!
        let adopted_receipts: Vec<InjectionReceipt> = coordinator
            .store
            .load_adopted_receipts(coordinator.session_id, coordinator.branch_id)?
            .into_iter()
            .filter(|receipt| !coordinator.is_middleware_receipt(receipt))
            .collect();
        let sid = coordinator.session_id;
        let store_ref = &coordinator.store;
        let replayed = coordinator.planner.replay_from_frozen_receipts(
            &adopted_receipts,
            &coordinator.revoked_scopes,
            |receipt| store_ref.load_receipt_content(&receipt.injection_id, sid),
        )?;

        if !adopted_receipts.is_empty() {
            coordinator.session_start_memory_retrieved = true;
        }
        if replayed.cache_invalidated {
            let mut cfg = coordinator.planner.config().clone();
            cfg.cache_epoch = replayed.cache_epoch;
            coordinator.planner = PromptPlanner::new(cfg);
        }
        coordinator.last_replay = Some(replayed.clone());

        // Per RFC-0001 v5 §3.2 & Scenario 11, provider `Continuation` (`previous_response_id`) is
        // strictly ephemeral within a live process and MUST NOT be restored across `recover_session`,
        // ensuring resumed sessions always project canonical truth + replayed frozen adopted receipts.
        coordinator.continuation = None;

        let pending_retention_count = coordinator
            .store
            .load_pending_retention(coordinator.session_id)?
            .len();

        let report = RecoveryReport {
            session_id: coordinator.session_id,
            branch_id: coordinator.branch_id,
            lease_epoch: coordinator.writer_lease_epoch,
            revision: coordinator.observed_rev,
            recovered_effects,
            recovered_provider_outcomes,
            recovered_unknown_receipts,
            replayed_contributions: replayed,
            pending_retention_count,
        };

        publish_event(
            &coordinator.event_tx,
            EngineEvent::SessionReady {
                session_id: coordinator.session_id,
                branch_id: coordinator.branch_id,
                lease_epoch: coordinator.writer_lease_epoch,
            },
        );

        Ok((coordinator, report))
    }
}
