//! Rebuilds a batch that a crash or a storage error interrupted, from its journal entries
//! (RFC-0001 §2.2 rule 4, Scenario 4). No tool runs again.

use std::collections::BTreeMap;

use oms_contracts::{
    ContentDigest, EffectId, EffectLifecycleState, InjectionReceipt, JournalEntry, LogicalCallId,
    ProviderTurnResult, RunId, ToolOutcome, TurnId,
};
use oms_kernel::{ContributionRecord, LogicalCallIdAllocator, NonExecutionProof};
use serde_json::Value;

use super::ToolBatch;
use crate::{
    coordinator::{recovery::RecoveredEffect, session::SessionCoordinator},
    error::RuntimeError,
    kernel_bridge::{digest256_from_content_digest, non_empty_error_payload},
};

/// What the journal knows about one call of the batch.
struct JournaledCall {
    effect_id: EffectId,
    logical_call_id: LogicalCallId,
    /// The latest state before the call ended, if it was committed for dispatch.
    dispatched: Option<EffectLifecycleState>,
    outcome: Option<ToolOutcome>,
}

/// The exchange that was interrupted.
pub(in crate::coordinator) struct InterruptedExchange<'journal> {
    pub(in crate::coordinator) run_id: RunId,
    pub(in crate::coordinator) turn_id: TurnId,
    pub(in crate::coordinator) responded_at_unix_ms: u64,
    pub(in crate::coordinator) provider_effect_id: EffectId,
    pub(in crate::coordinator) turn_result: &'journal ProviderTurnResult,
    pub(in crate::coordinator) journal: &'journal [JournalEntry],
    pub(in crate::coordinator) middleware_ids: &'journal [String],
}

impl SessionCoordinator {
    /// Give every host call of the exchange a terminal outcome and adopt the exchange into the
    /// transcript. Calls that may have run without a stored outcome end as `OutcomeUnknown`, and
    /// calls that were never committed for dispatch end as `Cancelled`.
    ///
    /// Returns the calls whose outcome was unknown.
    pub(in crate::coordinator) async fn restore_exchange(
        &mut self,
        exchange: &InterruptedExchange<'_>,
        contributions: &mut Vec<(InjectionReceipt, ContributionRecord)>,
    ) -> Result<Vec<RecoveredEffect>, RuntimeError> {
        let journaled = journaled_calls(exchange);
        let mut batch = self.propose_restored_batch(exchange, &journaled)?;
        let mut recovered = Vec::new();

        for slot_idx in 0..batch.slots.len() {
            let is_host_call = batch
                .kernel
                .calls()
                .get(slot_idx)
                .is_some_and(oms_kernel::EffectCall::requires_host_response);
            if !is_host_call {
                continue;
            }
            let call = journaled.get(&slot_idx);
            let dispatched = call.and_then(|known| known.dispatched);
            if let Some(outcome) = call.and_then(|known| known.outcome.clone()) {
                replay_outcome(&mut batch, slot_idx, dispatched.is_some(), &outcome)?;
                batch.slot_mut(slot_idx)?.outcome = Some(self.redact_tool_outcome(outcome));
                continue;
            }

            let outcome = if let Some(previous_state) = dispatched {
                let slot = batch.slot(slot_idx)?;
                recovered.push(RecoveredEffect {
                    effect_id: Some(slot.effect_id),
                    logical_call_id: Some(slot.spec.logical_call_id),
                    tool_name: Some(slot.spec.tool_name.clone()),
                    previous_state,
                    final_state: EffectLifecycleState::OutcomeUnknown,
                });
                ToolOutcome::OutcomeUnknown {
                    reason: format!(
                        "[recovery:outcome_unknown] the engine stopped before it stored the result of `{}`; the call may have run and is not repeated",
                        slot.spec.tool_name
                    ),
                    last_observed_state: previous_state,
                }
            } else {
                ToolOutcome::Cancelled {
                    reason: "the engine stopped before this call started".to_owned(),
                    non_execution_proven: true,
                }
            };
            replay_outcome(&mut batch, slot_idx, dispatched.is_some(), &outcome)?;
            self.end_call_that_never_ran(&mut batch, slot_idx, outcome)
                .await?;
        }
        let _published = batch.kernel.flush_canonical_publications();

        let mut frozen_receipts = Vec::new();
        self.record_exchange(
            exchange.run_id,
            &batch,
            exchange.turn_result,
            contributions,
            &mut frozen_receipts,
            exchange.middleware_ids,
        )
        .await?;
        Ok(recovered)
    }

    /// Propose the calls again under the IDs that the journal has for them.
    fn propose_restored_batch(
        &mut self,
        exchange: &InterruptedExchange<'_>,
        journaled: &BTreeMap<usize, JournaledCall>,
    ) -> Result<ToolBatch, RuntimeError> {
        let live = self.logical_call_id_alloc.peek_next().as_u64();
        if let Some(first) = first_logical_call_id(journaled) {
            self.logical_call_id_alloc = LogicalCallIdAllocator::new(first);
        }
        let proposed = self.propose_batch(
            exchange.turn_id,
            exchange.provider_effect_id,
            exchange.turn_result,
        );
        let next = self.logical_call_id_alloc.peek_next().as_u64().max(live);
        self.logical_call_id_alloc = LogicalCallIdAllocator::new(next);

        let mut batch = proposed?;
        batch.restored_from_unix_ms = Some(exchange.responded_at_unix_ms);
        for (slot_idx, call) in journaled {
            batch.slot_mut(*slot_idx)?.effect_id = call.effect_id;
        }
        Ok(batch)
    }
}

/// The ID of the first call of the batch. A batch numbers its calls without gaps, so one call
/// tells the IDs of all others. Returns `None` if the entries contradict each other.
fn first_logical_call_id(journaled: &BTreeMap<usize, JournaledCall>) -> Option<u64> {
    let mut first = None;
    for (slot_idx, call) in journaled {
        let candidate = call
            .logical_call_id
            .as_u64()
            .checked_sub(u64::try_from(*slot_idx).ok()?)
            .filter(|id| *id > 0)?;
        if *first.get_or_insert(candidate) != candidate {
            return None;
        }
    }
    first
}

/// Collect the entries of the calls by their position in the provider response.
fn journaled_calls(exchange: &InterruptedExchange<'_>) -> BTreeMap<usize, JournaledCall> {
    let mut calls: BTreeMap<usize, JournaledCall> = BTreeMap::new();
    let provider_effect_id = exchange.provider_effect_id.as_u64();
    for entry in exchange.journal {
        let (Some(effect_id), Some(logical_call_id)) = (entry.effect_id, entry.logical_call_id)
        else {
            continue;
        };
        let other_exchange = entry
            .payload_json
            .get("provider_effect_id")
            .and_then(Value::as_u64)
            .is_some_and(|id| id != provider_effect_id);
        if entry.turn_id != exchange.turn_id || other_exchange {
            continue;
        }
        let known = calls
            .iter()
            .find_map(|(slot_idx, call)| (call.effect_id == effect_id).then_some(*slot_idx));
        let Some(slot_idx) = known.or_else(|| call_position(exchange, &calls, entry)) else {
            continue;
        };
        let call = calls.entry(slot_idx).or_insert(JournaledCall {
            effect_id,
            logical_call_id,
            dispatched: None,
            outcome: None,
        });
        match entry.state {
            EffectLifecycleState::DispatchCommitted | EffectLifecycleState::Dispatched => {
                call.dispatched = Some(entry.state);
            }
            EffectLifecycleState::Completed
            | EffectLifecycleState::Failed
            | EffectLifecycleState::Denied
            | EffectLifecycleState::Cancelled
            | EffectLifecycleState::OutcomeUnknown => {
                call.outcome = Some(stored_outcome(entry));
            }
            EffectLifecycleState::Proposed
            | EffectLifecycleState::Prepared
            | EffectLifecycleState::Authorized
            | EffectLifecycleState::Recorded => {}
        }
    }
    calls
}

/// The position of the call that `entry` belongs to. Entries of older versions have no
/// `call_index` and are matched by the provider's ID, or by the tool name in order.
fn call_position(
    exchange: &InterruptedExchange<'_>,
    taken: &BTreeMap<usize, JournaledCall>,
    entry: &JournalEntry,
) -> Option<usize> {
    let specs = &exchange.turn_result.tool_calls;
    if let Some(index) = entry.payload_json.get("call_index") {
        let index = usize::try_from(index.as_u64()?).ok()?;
        return (index < specs.len()).then_some(index);
    }
    let field = |name: &str| entry.payload_json.get(name).and_then(Value::as_str);
    let provider_call_id = field("provider_call_id");
    let tool_name = field("tool_name");
    specs.iter().enumerate().position(|(slot_idx, spec)| {
        !taken.contains_key(&slot_idx)
            && match (provider_call_id, &spec.provider_call_id) {
                (Some(journaled), Some(native)) => native.as_str() == journaled,
                _ => tool_name == Some(spec.tool_name.as_str()),
            }
    })
}

fn stored_outcome(entry: &JournalEntry) -> ToolOutcome {
    entry
        .payload_json
        .get("outcome")
        .and_then(|outcome| serde_json::from_value(outcome.clone()).ok())
        .unwrap_or_else(|| ToolOutcome::OutcomeUnknown {
            reason: "[recovery:outcome_unknown] the stored result of this call cannot be read"
                .to_owned(),
            last_observed_state: entry.state,
        })
}

/// Move the kernel state of a call to `outcome`. No I/O happens here.
fn replay_outcome(
    batch: &mut ToolBatch,
    slot_idx: usize,
    dispatched: bool,
    outcome: &ToolOutcome,
) -> Result<(), RuntimeError> {
    let kernel = &mut batch.kernel;
    let digest =
        digest256_from_content_digest(&ContentDigest::sha256_of(&serde_json::to_vec(outcome)?));
    if !dispatched {
        match outcome {
            ToolOutcome::Denied { reason, .. } => {
                kernel.prepare_call(slot_idx, digest)?;
                kernel
                    .deny_prepared_call(slot_idx, non_empty_error_payload(403, "denied", reason))?;
            }
            ToolOutcome::Cancelled { .. } => {
                kernel.prepare_call(slot_idx, digest)?;
                kernel.authorize_call(slot_idx)?;
                kernel.cancel_before_commit_call(slot_idx)?;
            }
            ToolOutcome::Failed {
                error_code,
                message,
                ..
            } => {
                kernel.fail_proposal_call(
                    slot_idx,
                    non_empty_error_payload(400, error_code, message),
                )?;
            }
            // These need a dispatch, whose entry is missing. The outcome itself is kept.
            ToolOutcome::Completed { .. } | ToolOutcome::OutcomeUnknown { .. } => {
                return replay_outcome(batch, slot_idx, true, outcome);
            }
        }
        return Ok(());
    }

    kernel.prepare_call(slot_idx, digest)?;
    kernel.authorize_call(slot_idx)?;
    kernel.commit_dispatch_call(slot_idx)?;
    match outcome {
        ToolOutcome::Completed { .. } => {
            kernel.begin_dispatch_call(slot_idx)?;
            kernel.complete_call(slot_idx, digest)?;
        }
        ToolOutcome::Failed {
            error_code,
            message,
            ..
        } => {
            kernel.begin_dispatch_call(slot_idx)?;
            kernel.fail_dispatched_call(
                slot_idx,
                non_empty_error_payload(500, error_code, message),
            )?;
        }
        ToolOutcome::Denied { reason, .. } => {
            kernel.reject_post_commit_call(
                slot_idx,
                NonExecutionProof::ProvenNotStarted,
                non_empty_error_payload(403, "denied", reason),
            )?;
        }
        ToolOutcome::Cancelled {
            reason,
            non_execution_proven,
        } => {
            let evidence = if *non_execution_proven {
                NonExecutionProof::ProvenNotStarted
            } else {
                NonExecutionProof::NoNonExecutionProof
            };
            kernel.resolve_cancel_ack_call(
                slot_idx,
                evidence,
                non_empty_error_payload(499, "cancelled", reason),
            )?;
        }
        ToolOutcome::OutcomeUnknown { reason, .. } => {
            kernel.recover_uncertain_call(
                slot_idx,
                non_empty_error_payload(503, "crash_recovery_outcome_unknown", reason),
            )?;
        }
    }
    Ok(())
}
