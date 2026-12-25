//! One provider call from its dispatch commit to its terminal state (RFC-0001 §2.2).
//!
//! Each step stores its journal entry, the delivery state of the contributions and the ID counters
//! in one transaction, so a crash never separates them.

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use oms_contracts::{
    CanonicalMessage, CapabilitySpec, ContentDigest, DeliveryState, EffectId, EffectLifecycleState,
    ExecutionOwner as CallOwner, InjectionReceipt, LogicalCallId, ProviderEvent,
    ProviderRequestPlan, ProviderTurnResult, TokenUsage, TurnId,
};
use oms_kernel::{ContributionRecord, EffectCall, ExecutionOwner, KernelError, NonExecutionProof};
use oms_sdk::{CancelSignal, Provider, SdkError};
use oms_storage_sqlite::{
    EffectStepCommit, GroupedExchangeCommit, ReceiptDeliveryUpdate, SessionIdCounters,
};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::{
    provider_admission::default_provider_summarizer_capabilities,
    request_plan::{REQUEST_PLAN_REF, seal_plan, unsealed_digest},
    session::SessionCoordinator,
};
use crate::{
    error::RuntimeError,
    kernel_bridge::{
        canonical_tool_id, content_digest_from_json, digest256_from_content_digest,
        non_empty_error_payload, to_kernel_effect_id, to_kernel_logical_call_id,
    },
};

/// Semantic category of a provider call for journal labels and continuation handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProviderCallKind {
    Turn,
    SideQuestion,
    CompactionSummary,
}

impl ProviderCallKind {
    pub(super) const fn clears_continuation(self) -> bool {
        matches!(self, Self::Turn)
    }

    pub(super) const fn error_journal_kind(self) -> &'static str {
        match self {
            Self::Turn => "provider_turn_error",
            Self::SideQuestion => "side_question_error",
            Self::CompactionSummary => "compaction_summary_error",
        }
    }
}

/// Specification for a non-transcript auxiliary provider call (`/btw` side question or
/// provider-backed compaction summary) executed through the full TCB dispatch order.
pub(super) struct AuxiliaryProviderCallSpec {
    pub(super) kind: ProviderCallKind,
    pub(super) dispatch_kind: &'static str,
    pub(super) cancelled_kind: &'static str,
    pub(super) denied_kind: &'static str,
    pub(super) completed_kind: &'static str,
    pub(super) recorded_kind: &'static str,
    pub(super) cancel_before_io_reason: &'static str,
    pub(super) cancel_during_io_reason: &'static str,
    pub(super) timeout_label: &'static str,
    pub(super) provider: Arc<dyn Provider>,
    pub(super) capabilities: Vec<CapabilitySpec>,
    pub(super) model: String,
    pub(super) rendered_contributions: Vec<InjectionReceipt>,
    pub(super) dispatch_extra: Map<String, Value>,
    pub(super) timeout: Duration,
}

/// A provider call and the contributions that its request carries for the first time.
pub(super) struct ProviderCall<'run> {
    pub(super) turn_id: TurnId,
    pub(super) effect_id: EffectId,
    pub(super) effect: EffectCall,
    pub(super) contributions: &'run mut [(InjectionReceipt, ContributionRecord)],
    /// Category of the call (`Turn` clears continuation on failure; auxiliary calls do not).
    pub(super) kind: ProviderCallKind,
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
            kind: ProviderCallKind::Turn,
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
    pub(super) usage: Option<TokenUsage>,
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
    /// the provider acknowledged the request before it failed. When the provider returned a
    /// response whose post-processing failed (for example an empty compaction summary), `usage`
    /// records the billed token usage alongside the failure.
    pub(super) async fn record_provider_failure(
        &mut self,
        mut call: ProviderCall<'_>,
        error: &SdkError,
        details: ProviderFailureDetails,
    ) -> Result<(), RuntimeError> {
        // The provider may have changed or dropped the state that the continuation names.
        if call.kind.clears_continuation() {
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
            "kind": call.kind.error_journal_kind(),
            "cancelled": details.cancelled,
            "emitted_any_delta": details.emitted_any_delta,
            "stream_stalled": details.stream_stalled,
            "disconnected": disconnected,
            "error": message,
        });
        if let Some(token_usage) = details.usage {
            if let Some(fields) = payload.as_object_mut() {
                fields.insert("usage".to_owned(), serde_json::to_value(token_usage)?);
            }
        }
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
                && call.kind.clears_continuation(),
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

    /// Shared TCB execution path for auxiliary non-transcript provider calls (`/btw` side
    /// questions and provider-backed compaction summaries, `CS-85`):
    ///
    /// 1. Allocate fresh `run_id`, `turn_id`, `attempt_id`, `effect_id`.
    /// 2. Seal & store the frozen [`ProviderRequestPlan`] alongside `DispatchCommitted`.
    /// 3. Authorize capabilities + bind approval to `plan_digest`.
    /// 4. Enforce pre-I/O cancellation and approval revalidation (`NonExecutionProof`).
    /// 5. Race `provider.stream_turn` against both `cancel` and `spec.timeout` while capturing
    ///    any `ProviderEvent::RequestAcknowledged` timestamp.
    /// 6. Run `finalize` on the provider response; if EITHER streaming OR `finalize` fails,
    ///    durably record the terminal failure (including billed `usage` when a response arrived)
    ///    so `DispatchCommitted` never remains open in the journal.
    /// 7. Atomically commit `Completed` (with `usage`) + `Recorded` journal entries.
    pub(super) async fn execute_auxiliary_provider_call<T>(
        &mut self,
        spec: AuxiliaryProviderCallSpec,
        cancel: &CancelSignal,
        build_messages: impl FnOnce(&Self, TurnId) -> Result<Vec<CanonicalMessage>, RuntimeError>,
        finalize: impl FnOnce(
            &Self,
            ProviderTurnResult,
        ) -> Result<(T, ContentDigest, Map<String, Value>), RuntimeError>,
    ) -> Result<T, RuntimeError> {
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        let run_id = self.allocate_run_id()?;
        let turn_id = self.allocate_turn_id()?;
        let attempt_id = self.allocate_attempt_id()?;
        let effect_id = self.allocate_effect_id()?;

        let messages = build_messages(self, turn_id)?;
        let mut plan = ProviderRequestPlan {
            session_id: self.session_id,
            branch_id: self.branch_id,
            run_id,
            turn_id,
            attempt_id,
            model: spec.model,
            messages,
            tools: Vec::new(),
            rendered_contributions: spec.rendered_contributions,
            replay_attachments: Vec::new(),
            continuation: None,
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: self.authorization_domain.clone(),
            plan_digest: unsealed_digest(),
        };
        let plan_json = seal_plan(&mut plan)?;
        let stored_plan = self.stored_request_plan(&plan, plan_json)?;

        let provider = spec.provider;
        let fallback_caps = if spec.kind == ProviderCallKind::CompactionSummary
            && spec.capabilities.is_empty()
            && (provider.provider_id() != self.provider.provider_id()
                || self.provider_capabilities.is_empty())
        {
            Some(default_provider_summarizer_capabilities(
                provider.provider_id(),
            )?)
        } else {
            None
        };
        let effective_caps = if !spec.capabilities.is_empty() {
            spec.capabilities.as_slice()
        } else if let Some(ref baseline) = fallback_caps {
            baseline.as_slice()
        } else if provider.provider_id() == self.provider.provider_id() {
            self.provider_capabilities.as_slice()
        } else {
            spec.capabilities.as_slice()
        };

        let approval = self.authorize_provider_request_for(
            provider.provider_id(),
            effective_caps,
            effect_id,
            &plan.plan_digest,
        )?;
        let mut call = ProviderCall::authorized(
            provider.provider_id(),
            turn_id,
            effect_id,
            &plan.plan_digest,
            &mut [],
        )?;
        call.kind = spec.kind;

        let mut dispatch_payload = json!({
            "kind": spec.dispatch_kind,
            "provider_id": provider.provider_id(),
            "model": plan.model,
            "run_id": run_id.as_u64(),
            "attempt_id": attempt_id.as_u64(),
            "plan_digest": plan.plan_digest.as_hex(),
            REQUEST_PLAN_REF: stored_plan.plan_ref.as_str(),
        });
        if let Some(fields) = dispatch_payload.as_object_mut() {
            for (key, value) in spec.dispatch_extra {
                fields.insert(key, value);
            }
        }
        self.commit_provider_dispatch(&mut call, dispatch_payload, stored_plan.blobs)
            .await?;

        if cancel.is_cancelled() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "cancellation is returned below; the next run reconciles if this write fails"
            )]
            let _ = self
                .record_provider_not_started(
                    call,
                    EffectLifecycleState::Cancelled,
                    json!({
                        "kind": spec.cancelled_kind,
                        "non_execution_proven": true,
                        "reason": spec.cancel_before_io_reason,
                    }),
                    spec.cancel_before_io_reason,
                )
                .await;
            return Err(RuntimeError::Cancelled);
        }

        if let Err(denied) = self.revalidate_provider_request(&approval) {
            let reason = self.redact_str(&denied.to_string());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "denial is returned below; the next run reconciles if this write fails"
            )]
            let _ = self
                .record_provider_not_started(
                    call,
                    EffectLifecycleState::Denied,
                    json!({
                        "kind": spec.denied_kind,
                        "non_execution_proven": true,
                        "error": reason,
                    }),
                    &reason,
                )
                .await;
            return Err(denied);
        }

        call.effect.begin_dispatch()?;

        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let ack_ts_slot: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
        let ack_ts_writer = Arc::clone(&ack_ts_slot);
        let drain_task = tokio::spawn(async move {
            while let Some(ev) = prov_rx.recv().await {
                if let ProviderEvent::RequestAcknowledged {
                    acknowledged_at_unix_ms,
                    ..
                } = ev
                {
                    *ack_ts_writer.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(acknowledged_at_unix_ms);
                }
            }
        });

        let timeout = spec.timeout;
        let mut cancel_wait = cancel.clone();
        let streamed = tokio::select! {
            biased;
            () = cancel_wait.cancelled() => Err(SdkError::Cancelled(
                spec.cancel_during_io_reason.to_owned(),
            )),
            () = tokio::time::sleep(timeout) => Err(SdkError::TimedOut(format!(
                "{} timed out after {}ms",
                spec.timeout_label,
                timeout.as_millis()
            ))),
            res = provider.stream_turn(plan, prov_tx) => res,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "drain task only observes RequestAcknowledged and discards stream deltas"
        )]
        let _ = drain_task.await;
        let observed_ack_ts = *ack_ts_slot.lock().unwrap_or_else(PoisonError::into_inner);

        let turn_result = match streamed {
            Ok(result) => result,
            Err(error) => {
                let was_cancelled =
                    cancel.is_cancelled() || matches!(error, SdkError::Cancelled(_));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the provider error is returned below; the next run reconciles if this write fails"
                )]
                let _ = self
                    .record_provider_failure(
                        call,
                        &error,
                        ProviderFailureDetails {
                            cancelled: was_cancelled,
                            acknowledged_at: observed_ack_ts,
                            emitted_any_delta: false,
                            stream_stalled: false,
                            usage: None,
                        },
                    )
                    .await;
                return if was_cancelled {
                    Err(RuntimeError::Cancelled)
                } else {
                    Err(RuntimeError::from(error))
                };
            }
        };

        let usage = turn_result.usage;
        let response_id = turn_result.response_id.clone();
        let finish_reason = turn_result.finish_reason;

        let (value, output_digest, completed_extra) = match finalize(self, turn_result) {
            Ok(done) => done,
            Err(err) => {
                let sdk_err = SdkError::Internal(err.to_string());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the post-processing failure is returned below after journaling the billed usage"
                )]
                let _ = self
                    .record_provider_failure(
                        call,
                        &sdk_err,
                        ProviderFailureDetails {
                            cancelled: false,
                            acknowledged_at: observed_ack_ts,
                            emitted_any_delta: false,
                            stream_stalled: false,
                            usage: Some(usage),
                        },
                    )
                    .await;
                return Err(err);
            }
        };

        call.effect
            .complete(digest256_from_content_digest(&output_digest))?;
        call.effect.adopt_recorded()?;

        let mut completed_payload = json!({
            "kind": spec.completed_kind,
            "response_id": response_id,
            "finish_reason": finish_reason,
            "usage": usage,
        });
        if let Some(fields) = completed_payload.as_object_mut() {
            for (key, extra_val) in completed_extra {
                fields.insert(key, extra_val);
            }
        }
        let completed = self.make_journal_entry(
            turn_id,
            Some(effect_id),
            None,
            EffectLifecycleState::Completed,
            completed_payload,
        )?;
        let recorded = self.make_journal_entry(
            turn_id,
            Some(effect_id),
            None,
            EffectLifecycleState::Recorded,
            json!({ "kind": spec.recorded_kind }),
        )?;
        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![completed, recorded],
            canonical_messages: Vec::new(),
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            replay_attachments: Vec::new(),
            continuation_update: None,
            id_counters: Some(self.current_id_counters()),
        };
        self.observed_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.needs_reconciliation = false;
        Ok(value)
    }
}
