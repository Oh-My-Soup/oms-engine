//! The turn loop: provider requests and tool batches until the final answer.

use std::sync::Arc;

use oms_contracts::{
    CanonicalMessage, ContentBlock, DeliveryState, EffectId, EffectLifecycleState, EngineEvent,
    ExecutionOwner, InjectionReceipt, MessageRole, ProviderFinishReason, ProviderRequestPlan,
    ProviderTurnResult, ReplayAttachment, RunId, TokenUsage, ToolResultBlock, TurnId,
};
use oms_kernel::EffectCall;
use oms_sdk::{CancelSignal, SdkError};
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::json;

use super::{
    events::publish_event,
    provider_call::ProviderCall,
    request_plan::{REQUEST_PLAN_REF, seal_plan, unsealed_digest},
    run_contributions::RunContributions,
    session::{ActiveRunHandle, SessionCoordinator, UserMessageState, now_unix_ms},
};
use crate::error::{CrashFaultPoint, RuntimeError};

/// Summary returned by [`SessionCoordinator::run_turn`].
#[derive(Debug, Clone)]
pub struct TurnSummary {
    pub run_id: RunId,
    pub turn_id: TurnId,
    pub steps_executed: usize,
    pub final_text: String,
    pub finish_reason: ProviderFinishReason,
    pub tool_results: Vec<ToolResultBlock>,
    pub frozen_receipts: Vec<InjectionReceipt>,
    pub replayed_receipt_ids: Vec<String>,
    pub approval_invalidations: usize,
    pub broker_stale_epoch_rejections: usize,
    /// The sum over all provider requests of the turn.
    pub usage: TokenUsage,
    /// Tokens of the last provider request and its answer. Every request holds the whole
    /// conversation, so this is what the context takes up now.
    pub context_tokens: u64,
}

/// What one run collects over its provider requests and tool batches.
struct RunState {
    run_id: RunId,
    contributions: RunContributions,
    tool_results: Vec<ToolResultBlock>,
    frozen_receipts: Vec<InjectionReceipt>,
    approval_invalidations: usize,
    broker_stale_epoch_rejections: usize,
    usage: TokenUsage,
    context_tokens: u64,
}

/// A provider response that is journaled but not part of the transcript yet.
struct ProviderResponse {
    turn_id: TurnId,
    effect_id: EffectId,
    effect: EffectCall,
    result: ProviderTurnResult,
}

impl SessionCoordinator {
    /// Execute one complete user turn (looping across provider turns and tool batches
    /// until the assistant emits a final response with no pending host tool calls).
    pub async fn run_turn(&mut self, user_prompt: &str) -> Result<TurnSummary, RuntimeError> {
        self.run_turn_cancellable(user_prompt, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::run_turn`].
    ///
    /// - Tracks the live `(run_id, turn_id)` via [`Self::active_run`] and [`Self::active_run_tracker`].
    /// - Propagates `cancel` into provider streaming and tool execution (`TrustedStatic`,
    ///   `ConfinedRpc`, and `ConfinedWasm`), checking cancellation only at clean cooperative
    ///   boundaries so an in-flight SQLite commit is NEVER dropped mid-flight.
    /// - First gives every effect that a failed earlier run left open a terminal outcome.
    /// - Unconditionally emits [`EngineEvent::TurnFailed`] on every `Err` exit after
    ///   [`EngineEvent::TurnStarted`].
    ///
    /// After an error, [`Self::last_user_message_state`] tells whether the prompt was stored.
    pub async fn run_turn_cancellable(
        &mut self,
        user_prompt: &str,
        cancel: CancelSignal,
    ) -> Result<TurnSummary, RuntimeError> {
        self.user_message_state = UserMessageState::NotCommitted;
        let run_id = self.allocate_run_id()?;
        let initial_turn_id = self.allocate_turn_id()?;
        // The IDs leave the process with the event below, so another process must not use them.
        self.persist_id_counters_best_effort().await;

        let shown_run = self.show_active_run(ActiveRunHandle {
            run_id,
            turn_id: initial_turn_id,
        });

        publish_event(
            &self.event_tx,
            EngineEvent::TurnStarted {
                session_id: self.session_id,
                run_id,
                turn_id: initial_turn_id,
            },
        );

        let mut current_turn_id = initial_turn_id;
        let result = self
            .run_turn_cancellable_inner(run_id, &mut current_turn_id, user_prompt, cancel)
            .await;

        drop(shown_run);

        if let Err(err) = &result {
            self.persist_id_counters_best_effort().await;
            let code = runtime_error_code(err).to_owned();
            let message = self.redact_str(&err.to_string());
            publish_event(
                &self.event_tx,
                EngineEvent::TurnFailed {
                    session_id: self.session_id,
                    run_id,
                    turn_id: current_turn_id,
                    code,
                    message,
                },
            );
        }

        result
    }

    async fn run_turn_cancellable_inner(
        &mut self,
        run_id: RunId,
        current_turn_id: &mut TurnId,
        user_prompt: &str,
        cancel: CancelSignal,
    ) -> Result<TurnSummary, RuntimeError> {
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        self.journal_late_evidence().await?;

        // Everything below stores, sends or emits the prompt, so only the redacted text is used.
        let user_prompt = self.redact_str(user_prompt);
        self.commit_user_message(run_id, *current_turn_id, &user_prompt)
            .await?;
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        // Newly frozen receipts are bound to the first provider effect of the run.
        let first_effect_id = self.allocate_effect_id()?;
        let contributions = self
            .plan_run_contributions(&user_prompt, first_effect_id)
            .await?;
        let mut run = RunState {
            run_id,
            contributions,
            tool_results: Vec::new(),
            frozen_receipts: Vec::new(),
            approval_invalidations: 0,
            broker_stale_epoch_rejections: 0,
            usage: TokenUsage::default(),
            context_tokens: 0,
        };

        for step_idx in 0..self.max_turn_steps {
            if cancel.is_cancelled() {
                return Err(RuntimeError::Cancelled);
            }

            let effect_id = if step_idx == 0 {
                first_effect_id
            } else {
                let next_turn = self.allocate_turn_id()?;
                *current_turn_id = next_turn;
                self.set_active_run(ActiveRunHandle {
                    run_id,
                    turn_id: next_turn,
                });
                self.refresh_run_contributions(&mut run.contributions)?;
                self.allocate_effect_id()?
            };

            let mut response = self
                .request_provider_turn(&mut run, *current_turn_id, effect_id, &cancel)
                .await?;
            let usage = response.result.usage;
            accumulate_usage(&mut run.usage, usage);
            run.context_tokens = usage.input_tokens.saturating_add(usage.output_tokens);

            let has_host_calls = response
                .result
                .tool_calls
                .iter()
                .any(|call| call.execution_owner == ExecutionOwner::Host);
            if !has_host_calls {
                return self.adopt_final_answer(run, response, step_idx + 1).await;
            }

            // Execute the tool batch via the verified `oms_kernel::TurnBatch`,
            // `FrontierScheduler`, `AuthorityLayers` and `ApprovalBinding`.
            let batch_outcome = self
                .execute_tool_batch(
                    run_id,
                    response.turn_id,
                    response.effect_id,
                    &response.result,
                    &mut run.contributions.undelivered,
                    &mut run.frozen_receipts,
                    &run.contributions.middleware_ids,
                    cancel.clone(),
                )
                .await?;
            response.effect.adopt_recorded()?;
            self.needs_reconciliation = false;
            self.journal_late_evidence().await?;

            run.approval_invalidations += batch_outcome.approval_invalidations;
            run.broker_stale_epoch_rejections += batch_outcome.broker_stale_epoch_rejections;
            run.tool_results.extend(batch_outcome.ordered_results);

            if cancel.is_cancelled() {
                return Err(RuntimeError::Cancelled);
            }
        }

        Err(RuntimeError::MaxTurnsExceeded {
            max_steps: self.max_turn_steps,
        })
    }

    /// Persist the canonical user message atomically under fenced CAS, without adopting any
    /// receipt.
    async fn commit_user_message(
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
            created_at_unix_ms: now_unix_ms(),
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

    /// Freeze a request plan, send it, and journal the response.
    async fn request_provider_turn(
        &mut self,
        run: &mut RunState,
        turn_id: TurnId,
        effect_id: EffectId,
        cancel: &CancelSignal,
    ) -> Result<ProviderResponse, RuntimeError> {
        let attempt_id = self.allocate_attempt_id()?;
        let mut plan = ProviderRequestPlan {
            session_id: self.session_id,
            branch_id: self.branch_id,
            run_id: run.run_id,
            turn_id,
            attempt_id,
            model: self.model.clone(),
            messages: self.project_messages_for_provider(),
            tools: self.tools.descriptors(),
            rendered_contributions: run.contributions.for_request(),
            replay_attachments: self.replay_attachments.clone(),
            continuation: self.continuation.clone(),
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: self.authorization_domain.clone(),
            plan_digest: unsealed_digest(),
        };
        plan.projection_constraints = Some(self.provider.projection_constraints(&plan).await?);
        let plan_json = seal_plan(&mut plan)?;
        let stored_plan = self.stored_request_plan(&plan, plan_json)?;

        let approval = self.authorize_provider_request(effect_id, &plan.plan_digest)?;
        let provider = Arc::clone(&self.provider);
        let mut call = ProviderCall::authorized(
            provider.provider_id(),
            turn_id,
            effect_id,
            &plan.plan_digest,
            &mut run.contributions.undelivered,
        )?;
        self.commit_provider_dispatch(
            &mut call,
            json!({
                "kind": "provider_turn",
                "provider_id": provider.provider_id(),
                "run_id": run.run_id.as_u64(),
                "attempt_id": attempt_id.as_u64(),
                "plan_digest": plan.plan_digest.as_hex(),
                REQUEST_PLAN_REF: stored_plan.plan_ref.as_str(),
                "middleware_injection_ids": run.contributions.middleware_ids,
            }),
            stored_plan.blobs,
        )
        .await?;
        self.crash_at(CrashFaultPoint::AfterProviderDispatchCommitBeforeIo)?;

        // Last checks before provider I/O. If one fails, the request was provably not sent.
        if cancel.is_cancelled() {
            let reason = "turn cancelled before provider network dispatch";
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the cancellation is returned below, and the next run reconciles a call without a terminal entry"
            )]
            let _ = self
                .record_provider_not_started(
                    call,
                    EffectLifecycleState::Cancelled,
                    json!({
                        "kind": "provider_turn_cancelled",
                        "non_execution_proven": true,
                        "reason": reason,
                    }),
                    reason,
                )
                .await;
            return Err(RuntimeError::Cancelled);
        }
        if let Err(denied) = self.revalidate_provider_request(&approval) {
            let reason = self.redact_str(&denied.to_string());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the denial is returned below, and the next run reconciles a call without a terminal entry"
            )]
            let _ = self
                .record_provider_not_started(
                    call,
                    EffectLifecycleState::Denied,
                    json!({
                        "kind": "provider_turn_denied",
                        "non_execution_proven": true,
                        "error": reason,
                    }),
                    &reason,
                )
                .await;
            return Err(denied);
        }
        call.effect.begin_dispatch()?;

        // Stream with bounded-literal secret redaction. An observed `RequestAcknowledged`
        // timestamp is kept even if streaming fails.
        let (stream_res, observed_ack_ts) = self
            .execute_provider_stream(run.run_id, turn_id, plan, cancel.clone())
            .await;
        let result = match stream_res {
            Ok(result) => result,
            Err(error) => {
                let was_cancelled =
                    cancel.is_cancelled() || matches!(error, SdkError::Cancelled(_));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the provider error is returned below, and the next run reconciles a call without a terminal entry"
                )]
                let _ = self
                    .record_provider_failure(call, &error, was_cancelled, observed_ack_ts)
                    .await;
                return Err(if was_cancelled {
                    RuntimeError::Cancelled
                } else {
                    RuntimeError::from(error)
                });
            }
        };

        self.record_provider_response(
            &mut call,
            &result,
            json!({
                "kind": "provider_response_received",
                "provider_effect_id": effect_id.as_u64(),
                "run_id": run.run_id.as_u64(),
                "attempt_id": attempt_id.as_u64(),
                "response_id": result.response_id,
                "finish_reason": result.finish_reason,
            }),
            observed_ack_ts.unwrap_or_else(now_unix_ms),
        )
        .await?;
        let effect = call.effect;
        self.crash_at(CrashFaultPoint::AfterProviderResponseBeforeAdoption)?;

        Ok(ProviderResponse {
            turn_id,
            effect_id,
            effect,
            result,
        })
    }

    /// Commit the final assistant text with this turn's exact receipts, its retention records,
    /// replay attachments, continuation and ID counters in one transaction.
    async fn adopt_final_answer(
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
            created_at_unix_ms: now_unix_ms(),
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

pub(super) fn extract_text_from_blocks(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        if let ContentBlock::Text { text } = block {
            if !text.is_empty() {
                parts.push(text.as_str());
            }
        }
    }
    parts.join("")
}

fn accumulate_usage(total: &mut TokenUsage, delta: TokenUsage) {
    total.input_tokens = total.input_tokens.saturating_add(delta.input_tokens);
    total.output_tokens = total.output_tokens.saturating_add(delta.output_tokens);
    total.cached_input_tokens = total
        .cached_input_tokens
        .saturating_add(delta.cached_input_tokens);
    total.reasoning_tokens = total
        .reasoning_tokens
        .saturating_add(delta.reasoning_tokens);
}

fn runtime_error_code(err: &RuntimeError) -> &'static str {
    match err {
        RuntimeError::Cancelled | RuntimeError::Sdk(SdkError::Cancelled(_)) => "CANCELLED",
        RuntimeError::StaleEpoch(_) => "STALE_EPOCH",
        RuntimeError::FenceConflict(_) => "FENCE_CONFLICT",
        RuntimeError::MalformedNativeCorrelation(_) => "MALFORMED_NATIVE_CORRELATION",
        RuntimeError::ApprovalInvalidated(_) => "APPROVAL_INVALIDATED",
        RuntimeError::UntrustedApprovalChannel(_) => "UNTRUSTED_APPROVAL_CHANNEL",
        RuntimeError::CapabilityDenied(_) => "CAPABILITY_DENIED",
        RuntimeError::DelegationDenied => "DELEGATION_DENIED",
        RuntimeError::AuthorityAmplification => "AUTHORITY_AMPLIFICATION",
        RuntimeError::SessionNotFound(_) => "SESSION_NOT_FOUND",
        RuntimeError::ToolNotFound(_) => "TOOL_NOT_FOUND",
        RuntimeError::SchemaValidation { .. } => "SCHEMA_VALIDATION",
        RuntimeError::MaxTurnsExceeded { .. } => "MAX_TURNS_EXCEEDED",
        RuntimeError::CrashInjected(_) => "CRASH_INJECTED",
        RuntimeError::Sdk(SdkError::TimedOut(_)) => "TIMED_OUT",
        _ => "TURN_FAILED",
    }
}
