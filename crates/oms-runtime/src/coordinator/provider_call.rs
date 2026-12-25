//! One provider call from its dispatch commit to its terminal state (RFC-0001 §2.2).
//!
//! Each step stores its journal entry, the delivery state of the contributions and the ID counters
//! in one transaction, so a crash never separates them.

use oms_contracts::{
    ContentDigest, DeliveryState, EffectId, EffectLifecycleState, ExecutionOwner as CallOwner,
    InjectionReceipt, LogicalCallId, ProviderTurnResult, TurnId,
};
use oms_kernel::{ContributionRecord, EffectCall, ExecutionOwner, KernelError, NonExecutionProof};
use oms_sdk::SdkError;
use oms_storage_sqlite::{EffectStepCommit, ReceiptDeliveryUpdate, SessionIdCounters};
use serde_json::{Value, json};

use super::session::SessionCoordinator;
use crate::{
    error::RuntimeError,
    kernel_bridge::{
        canonical_tool_id, content_digest_from_json, digest256_from_content_digest,
        non_empty_error_payload, to_kernel_effect_id, to_kernel_logical_call_id,
    },
};

/// A provider call and the contributions that its request carries for the first time.
pub(super) struct ProviderCall<'run> {
    pub(super) turn_id: TurnId,
    pub(super) effect_id: EffectId,
    pub(super) effect: EffectCall,
    pub(super) contributions: &'run mut [(InjectionReceipt, ContributionRecord)],
    /// A side question does not use the continuation of the conversation, so it cannot break it.
    pub(super) is_side_question: bool,
}

impl<'run> ProviderCall<'run> {
    /// `Proposed -> Prepared -> Authorized` for a request that the kernel policy admitted.
    pub(super) fn authorized(
        provider_id: &str,
        turn_id: TurnId,
        effect_id: EffectId,
        plan_digest: &ContentDigest,
        contributions: &'run mut [(InjectionReceipt, ContributionRecord)],
    ) -> Result<Self, RuntimeError> {
        let digest = digest256_from_content_digest(plan_digest);
        let mut effect = EffectCall::propose(
            to_kernel_logical_call_id(LogicalCallId::new(effect_id.as_u64())),
            to_kernel_effect_id(effect_id),
            canonical_tool_id(provider_id),
            digest,
            ExecutionOwner::Host,
            true,
        );
        effect.prepare(digest)?;
        effect.authorize()?;
        Ok(Self {
            turn_id,
            effect_id,
            effect,
            contributions,
            is_side_question: false,
        })
    }

    fn injection_ids(&self) -> Vec<String> {
        self.contributions
            .iter()
            .map(|(receipt, _)| receipt.injection_id.clone())
            .collect()
    }
}

/// New delivery state of all contributions of a call.
type Delivery = (DeliveryState, Option<u64>);

/// Structured facts captured when a dispatched provider call terminates with an error or
/// cancellation so recovery/retry logic can fail closed accurately.
#[derive(Debug, Clone, Copy)]
pub(super) struct ProviderFailureDetails {
    pub(super) cancelled: bool,
    pub(super) acknowledged_at: Option<u64>,
    pub(super) emitted_any_delta: bool,
    pub(super) stream_stalled: bool,
}

impl SessionCoordinator {
    /// `Authorized -> DispatchCommitted`: store `MayHaveDispatched`, the frozen plan (`blobs`) and
    /// `Frozen -> Submitted` before the request leaves the process.
    ///
    /// `payload` is an object. The IDs of the submitted contributions are added to it.
    pub(super) async fn commit_provider_dispatch(
        &mut self,
        call: &mut ProviderCall<'_>,
        mut payload: Value,
        blobs: Vec<Vec<u8>>,
    ) -> Result<(), RuntimeError> {
        call.effect.commit_dispatch()?;
        self.needs_reconciliation = true;
        for (_, record) in call.contributions.iter_mut() {
            record.submit(to_kernel_effect_id(call.effect_id))?;
        }
        if let Some(fields) = payload.as_object_mut() {
            fields.insert(
                "submitted_injection_ids".to_owned(),
                Value::from(call.injection_ids()),
            );
        }
        self.commit_provider_step(
            call,
            EffectLifecycleState::DispatchCommitted,
            payload,
            (DeliveryState::Submitted, None),
            blobs,
            self.current_id_counters(),
        )
        .await
    }

    /// Record that a committed request was never sent, because the coordinator stopped it before
    /// the provider was called: `DispatchCommitted -> Denied | Cancelled`, `NotDelivered`.
    pub(super) async fn record_provider_not_started(
        &mut self,
        mut call: ProviderCall<'_>,
        state: EffectLifecycleState,
        payload: Value,
        reason: &str,
    ) -> Result<(), RuntimeError> {
        let proof = NonExecutionProof::ProvenNotStarted;
        if state == EffectLifecycleState::Cancelled {
            call.effect.resolve_cancel_ack(
                proof,
                non_empty_error_payload(499, "cancelled_before_io", reason),
            )?;
        } else {
            call.effect
                .reject_post_commit(proof, non_empty_error_payload(409, "stale_epoch", reason))?;
        }
        for (_, record) in call.contributions.iter_mut() {
            record.resolve_non_delivery(proof)?;
        }
        self.commit_provider_step(
            &mut call,
            state,
            payload,
            (DeliveryState::NotDelivered, None),
            Vec::new(),
            self.current_id_counters(),
        )
        .await?;
        self.needs_reconciliation = false;
        Ok(())
    }

    /// Record a provider call that failed after it was dispatched.
    ///
    /// Its outcome stays unknown. An error is no proof that the request was not sent, because a
    /// provider can fail after a redirect or a retry. Contributions count as delivered only if
    /// the provider acknowledged the request before it failed.
    pub(super) async fn record_provider_failure(
        &mut self,
        mut call: ProviderCall<'_>,
        error: &SdkError,
        details: ProviderFailureDetails,
    ) -> Result<(), RuntimeError> {
        // The provider may have changed or dropped the state that the continuation names.
        if !call.is_side_question {
            self.continuation = None;
        }
        let message = self.redact_str(&error.to_string());
        if details.cancelled {
            call.effect.resolve_cancel_ack(
                NonExecutionProof::NoNonExecutionProof,
                non_empty_error_payload(499, "provider_cancelled", &message),
            )?;
        } else {
            call.effect.recover_uncertain(non_empty_error_payload(
                502,
                "provider_stream_error",
                &message,
            ))?;
        }
        let disconnected = matches!(
            error,
            SdkError::ConnectionLost(_) | SdkError::TimedOut(_) | SdkError::Wire(_)
        );
        let mut payload = json!({
            "kind": if call.is_side_question {
                "side_question_error"
            } else {
                "provider_turn_error"
            },
            "cancelled": details.cancelled,
            "emitted_any_delta": details.emitted_any_delta,
            "stream_stalled": details.stream_stalled,
            "disconnected": disconnected,
            "error": message,
        });
        let delivery = if let Some(at_ms) = details.acknowledged_at {
            if let Some(fields) = payload.as_object_mut() {
                fields.insert("acknowledged_at_unix_ms".to_owned(), Value::from(at_ms));
            }
            for (_, record) in call.contributions.iter_mut() {
                record.acknowledge(at_ms)?;
            }
            (DeliveryState::Acknowledged, Some(at_ms))
        } else {
            for (_, record) in call.contributions.iter_mut() {
                record.mark_delivery_unknown()?;
            }
            (DeliveryState::DeliveryUnknown, None)
        };
        self.commit_provider_step(
            &mut call,
            EffectLifecycleState::OutcomeUnknown,
            payload,
            delivery,
            Vec::new(),
            self.current_id_counters(),
        )
        .await?;
        self.needs_reconciliation = false;
        Ok(())
    }

    /// `Dispatched -> Completed`: store the redacted response and the acknowledgement of the
    /// contributions, before a tool runs and before the exchange is adopted. Recovery can
    /// rebuild the exchange from this entry.
    ///
    /// The commit also reserves the IDs that the tool batch hands out, so that they are not used
    /// again if a crash hides the batch.
    pub(super) async fn record_provider_response(
        &mut self,
        call: &mut ProviderCall<'_>,
        turn_result: &ProviderTurnResult,
        mut payload: Value,
        acknowledged_at: u64,
    ) -> Result<(), RuntimeError> {
        let digest = content_digest_from_json(&json!({
            "response_id": turn_result.response_id,
            "finish_reason": turn_result.finish_reason,
            "tool_call_count": turn_result.tool_calls.len(),
        }));
        call.effect
            .complete(digest256_from_content_digest(&digest))?;
        for (_, record) in call.contributions.iter_mut() {
            record.acknowledge(acknowledged_at)?;
        }
        if let Some(fields) = payload.as_object_mut() {
            fields.insert(
                "turn_result".to_owned(),
                serde_json::to_value(self.redact_turn_result(turn_result))?,
            );
        }
        let runs_tool_batch = turn_result
            .tool_calls
            .iter()
            .any(|tool_call| tool_call.execution_owner == CallOwner::Host);
        let id_counters = if runs_tool_batch {
            self.id_counters_after_batch(turn_result.tool_calls.len())?
        } else {
            self.current_id_counters()
        };
        self.commit_provider_step(
            call,
            EffectLifecycleState::Completed,
            payload,
            (DeliveryState::Acknowledged, Some(acknowledged_at)),
            Vec::new(),
            id_counters,
        )
        .await
    }

    /// The counters after a batch of `calls` tool calls has taken its IDs.
    fn id_counters_after_batch(&self, calls: usize) -> Result<SessionIdCounters, RuntimeError> {
        let mut counters = self.current_id_counters();
        let calls = u64::try_from(calls)
            .map_err(|_too_large| RuntimeError::Kernel(KernelError::IdExhausted))?;
        for (counter, taken) in [
            (&mut counters.next_batch_id, 1),
            (&mut counters.next_effect_id, calls),
            (&mut counters.next_logical_call_id, calls),
        ] {
            *counter = counter
                .checked_add(taken)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        }
        Ok(counters)
    }

    async fn commit_provider_step(
        &mut self,
        call: &mut ProviderCall<'_>,
        state: EffectLifecycleState,
        payload: Value,
        (delivery_state, delivered_at_unix_ms): Delivery,
        blobs: Vec<Vec<u8>>,
        id_counters: SessionIdCounters,
    ) -> Result<(), RuntimeError> {
        let journal_entry =
            self.make_journal_entry(call.turn_id, Some(call.effect_id), None, state, payload)?;
        let step = EffectStepCommit {
            fence: self.storage_fence(),
            journal_entry,
            receipts: Some(ReceiptDeliveryUpdate {
                injection_ids: call.injection_ids(),
                state: delivery_state,
                delivered_at_unix_ms,
                provider_effect_id: call.effect_id,
            }),
            blobs,
            clear_continuation: state == EffectLifecycleState::OutcomeUnknown
                && !call.is_side_question,
            id_counters: Some(id_counters),
        };
        let updated = self.commit_effect_step(step).await?;
        for ((receipt, _), stored) in call.contributions.iter_mut().zip(updated) {
            *receipt = stored;
        }
        Ok(())
    }

    /// Commit `step` and return the receipts that it changed.
    pub(super) async fn commit_effect_step(
        &mut self,
        step: EffectStepCommit,
    ) -> Result<Vec<InjectionReceipt>, RuntimeError> {
        let store = self.store.clone();
        let (new_rev, receipts) =
            tokio::task::spawn_blocking(move || store.commit_effect_step_atomic(step))
                .await
                .map_err(|error| {
                    RuntimeError::Internal(format!("storage step commit task failed: {error}"))
                })??;
        self.observed_rev = new_rev;
        Ok(receipts)
    }
}
