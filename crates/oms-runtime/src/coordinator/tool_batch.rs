//! Runs one batch of tool calls in the steps of RFC-0001 §2.2 and §4.3: prepare, authorize,
//! dispatch and record. The kernel's `TurnBatch` holds the state of every call and
//! `FrontierScheduler` the order in which they may run.

mod authorize;
mod dispatch;
mod prepare;
mod record;
mod restore;

use oms_contracts::{
    AuthorizationBinding, BatchId, ConflictFootprint, EffectId, InjectionReceipt,
    ProviderTurnResult, RunId, ToolCallSpec, ToolOutcome, ToolResultBlock, TurnId,
};
use oms_kernel::{ApprovalBinding, ContributionRecord, FrontierScheduler, TurnBatch};
use oms_sdk::CancelSignal;
pub(super) use restore::InterruptedExchange;

use super::{approval::ResolvedCall, session::SessionCoordinator};
use crate::{error::RuntimeError, tool_host::RegisteredTool};

pub(super) struct BatchExecutionOutcome {
    pub(super) ordered_results: Vec<ToolResultBlock>,
    pub(super) approval_invalidations: usize,
    pub(super) broker_stale_epoch_rejections: usize,
}

/// One call of the batch. Slots are aligned 1:1 with `TurnBatch::calls`.
struct BatchCallSlot {
    spec: ToolCallSpec,
    effect_id: EffectId,
    authorized: Option<AuthorizedCall>,
    /// What the authorized call reads, writes and locks.
    footprint: Option<ConflictFootprint>,
    /// The redacted outcome, once the call ended.
    outcome: Option<ToolOutcome>,
}

/// What a call was approved for. It is checked again right before the tool runs.
struct AuthorizedCall {
    registered: RegisteredTool,
    approval: ApprovalBinding,
    binding: AuthorizationBinding,
    call: ResolvedCall,
}

/// State of the batch while it runs.
struct ToolBatch {
    turn_id: TurnId,
    batch_id: BatchId,
    provider_effect_id: EffectId,
    kernel: TurnBatch,
    slots: Vec<BatchCallSlot>,
    scheduler: FrontierScheduler,
    /// Slot of each operation of `scheduler`.
    queue: Vec<usize>,
    approval_invalidations: usize,
    broker_stale_epoch_rejections: usize,
    /// When the provider response was journaled, if recovery rebuilt this batch from the journal.
    restored_from_unix_ms: Option<u64>,
}

impl ToolBatch {
    fn slot(&self, slot_idx: usize) -> Result<&BatchCallSlot, RuntimeError> {
        self.slots.get(slot_idx).ok_or_else(missing_batch_slot)
    }

    fn slot_mut(&mut self, slot_idx: usize) -> Result<&mut BatchCallSlot, RuntimeError> {
        self.slots.get_mut(slot_idx).ok_or_else(missing_batch_slot)
    }
}

impl SessionCoordinator {
    /// Execute one provider-emitted tool batch strictly governed by the Verus-verified
    /// `oms_kernel::TurnBatch`, `FrontierScheduler`, `AuthorityLayers`, and `ApprovalBinding`.
    ///
    /// Every call ends in a terminal journal entry of its own as soon as its outcome is known. A
    /// call that is refused, fails, panics or loses its module does not affect the other calls.
    /// This returns an error only if the journal cannot be written or the kernel rejects a
    /// transition. The caller then has to reconcile the calls that were dispatched.
    #[expect(
        clippy::too_many_arguments,
        reason = "private step of the turn loop that borrows the loop's separate local state"
    )]
    pub(super) async fn execute_tool_batch(
        &mut self,
        run_id: RunId,
        turn_id: TurnId,
        provider_effect_id: EffectId,
        turn_result: &ProviderTurnResult,
        active_frozen_contributions: &mut Vec<(InjectionReceipt, ContributionRecord)>,
        all_frozen_receipts: &mut Vec<InjectionReceipt>,
        current_turn_middleware_ids: &[String],
        cancel: CancelSignal,
    ) -> Result<BatchExecutionOutcome, RuntimeError> {
        let mut batch = self.propose_batch(turn_id, provider_effect_id, turn_result)?;

        // `Proposed -> Prepared -> Authorized | Denied | Failed | Cancelled` for every host-owned
        // call.
        for slot_idx in 0..batch.slots.len() {
            let is_host_call = batch
                .kernel
                .calls()
                .get(slot_idx)
                .is_some_and(oms_kernel::EffectCall::requires_host_response);
            if !is_host_call {
                continue;
            }
            if cancel.is_cancelled() {
                self.cancel_proposed(&mut batch, slot_idx).await?;
            } else if let Some(prepared) = self.prepare_call(&mut batch, slot_idx).await? {
                self.authorize_call(&mut batch, slot_idx, prepared, cancel.clone())
                    .await?;
            }
        }

        self.commit_dispatches(&mut batch, &cancel).await?;
        self.run_calls(&mut batch, &cancel).await?;

        let ordered_results = self
            .record_exchange(
                run_id,
                &batch,
                turn_result,
                active_frozen_contributions,
                all_frozen_receipts,
                current_turn_middleware_ids,
            )
            .await?;
        Ok(BatchExecutionOutcome {
            ordered_results,
            approval_invalidations: batch.approval_invalidations,
            broker_stale_epoch_rejections: batch.broker_stale_epoch_rejections,
        })
    }
}

fn missing_batch_slot() -> RuntimeError {
    RuntimeError::Internal("missing batch slot for kernel call".to_owned())
}
