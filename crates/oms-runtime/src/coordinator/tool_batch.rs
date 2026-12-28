//! Runs one batch of tool calls in the steps of RFC-0001 §2.2 and §4.3: prepare, authorize,
//! dispatch and record. The kernel's `TurnBatch` holds the state of every call and
//! `FrontierScheduler` the order in which they may run.

mod authorize;
mod dispatch;
mod prepare;
mod record;
mod restore;

use oms_contracts::{
    AuthorizationBinding, BatchId, ConflictFootprint, EffectId, EffectLifecycleState,
    ExecutionOwner, InjectionReceipt, LogicalCallId, ProviderCallId, ProviderFinishReason,
    ProviderTurnResult, RunId, TokenUsage, ToolCallSpec, ToolOutcome, ToolResultBlock, TurnId,
};
use oms_kernel::{ApprovalBinding, ContributionRecord, FrontierScheduler, TurnBatch};
use oms_sdk::CancelSignal;
pub(super) use restore::InterruptedExchange;
use serde_json::Value;

use super::{approval::ResolvedCall, session::SessionCoordinator};
use crate::{
    error::RuntimeError,
    kernel_bridge::from_kernel_effect_state,
    tool_host::RegisteredTool,
    xdev::{ResolvedLazyTool, XdevDispatchOutcome},
};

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

    /// Funnel a resolved lazy `xd://` tool invocation through the EXACT
    /// `Proposed -> Prepared -> Authorized -> DispatchCommitted -> Dispatched -> Terminal`
    /// Verus-kernel, approval, capability, and pre-I/O revalidation pipeline (`R13`).
    pub(crate) async fn execute_authorized_xdev_call(
        &mut self,
        resolved: &ResolvedLazyTool,
        arguments_json: Value,
        cancel: CancelSignal,
    ) -> Result<XdevDispatchOutcome, RuntimeError> {
        let turn_id = self.allocate_turn_id()?;
        let dispatch_effect_id = self.allocate_effect_id()?;
        let tool_id = resolved.registered.descriptor.tool_id.clone();
        let synthetic_turn = ProviderTurnResult {
            response_id: None,
            assistant_content: Vec::new(),
            tool_calls: vec![ToolCallSpec {
                logical_call_id: LogicalCallId::new(1),
                provider_call_id: Some(ProviderCallId::new(format!(
                    "xdev:{}",
                    dispatch_effect_id.as_u64()
                ))?),
                provider_item_id: None,
                tool_name: tool_id.clone(),
                arguments_json,
                execution_owner: ExecutionOwner::Host,
            }],
            finish_reason: ProviderFinishReason::ToolCalls,
            usage: TokenUsage::default(),
            continuation: None,
            replay_attachments: Vec::new(),
        };

        let mut lifecycle_trace = Vec::with_capacity(6);
        let mut batch = self.propose_batch(turn_id, dispatch_effect_id, &synthetic_turn)?;
        push_kernel_state(&batch, &mut lifecycle_trace);

        if cancel.is_cancelled() {
            self.cancel_proposed(&mut batch, 0).await?;
            push_kernel_state(&batch, &mut lifecycle_trace);
        } else if let Some(prepared) = self.prepare_call(&mut batch, 0).await? {
            push_kernel_state(&batch, &mut lifecycle_trace);
            self.authorize_call(&mut batch, 0, prepared, cancel.clone())
                .await?;
            push_kernel_state(&batch, &mut lifecycle_trace);
        } else {
            push_kernel_state(&batch, &mut lifecycle_trace);
        }

        let authorized = batch.slot(0)?.authorized.is_some();
        self.commit_dispatches(&mut batch, &cancel).await?;
        let state_after_commit = kernel_slot_state(&batch);
        let dispatch_committed =
            state_after_commit == Some(EffectLifecycleState::DispatchCommitted);
        if let Some(state) = state_after_commit {
            push_distinct_state(&mut lifecycle_trace, state);
        }

        self.run_calls(&mut batch, &cancel).await?;
        let slot = batch.slot(0)?;
        let effect_id = slot.effect_id;
        let logical_call_id = slot.spec.logical_call_id;
        let outcome = slot.outcome.clone().ok_or_else(missing_batch_slot)?;
        let terminal = outcome_lifecycle_state(&outcome);
        push_distinct_state(&mut lifecycle_trace, terminal);
        push_kernel_state(&batch, &mut lifecycle_trace);

        self.persist_id_counters_best_effort().await;

        Ok(XdevDispatchOutcome {
            uri: resolved.uri.clone(),
            tool_id,
            mount_mode: resolved.mount_mode,
            turn_id,
            effect_id,
            logical_call_id,
            outcome,
            lifecycle_trace,
            authorized,
            dispatch_committed,
        })
    }
}

fn kernel_slot_state(batch: &ToolBatch) -> Option<EffectLifecycleState> {
    batch
        .kernel
        .calls()
        .first()
        .map(|call| from_kernel_effect_state(call.state))
}

fn push_kernel_state(batch: &ToolBatch, trace: &mut Vec<EffectLifecycleState>) {
    if let Some(state) = kernel_slot_state(batch) {
        push_distinct_state(trace, state);
    }
}

fn push_distinct_state(trace: &mut Vec<EffectLifecycleState>, state: EffectLifecycleState) {
    if trace.last().copied() != Some(state) {
        trace.push(state);
    }
}

const fn outcome_lifecycle_state(outcome: &ToolOutcome) -> EffectLifecycleState {
    match outcome {
        ToolOutcome::Completed { .. } => EffectLifecycleState::Completed,
        ToolOutcome::Failed { .. } => EffectLifecycleState::Failed,
        ToolOutcome::Denied { .. } => EffectLifecycleState::Denied,
        ToolOutcome::Cancelled { .. } => EffectLifecycleState::Cancelled,
        ToolOutcome::OutcomeUnknown { .. } => EffectLifecycleState::OutcomeUnknown,
    }
}

fn missing_batch_slot() -> RuntimeError {
    RuntimeError::Internal("missing batch slot for kernel call".to_owned())
}
