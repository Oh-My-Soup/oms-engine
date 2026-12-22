//! The turn loop: provider requests and tool batches until the final answer.

use std::collections::BTreeSet;

use oms_contracts::{
    CanonicalMessage, ContentBlock, ContentDigest, DeliveryState, EffectLifecycleState,
    EngineEvent, ExecutionOwner, InjectionReceipt, MessageRole, PromptRegion, ProviderFinishReason,
    ProviderRequestPlan, RunId, TokenUsage, ToolResultBlock, TurnId,
};
use oms_kernel::{ContributionRecord, EffectCall, NonExecutionProof};
use oms_memory_local::PromptPlanner;
use oms_sdk::{CancelSignal, SdkError, SessionStore};
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::json;

use super::{
    events::publish_event,
    session::{ActiveRunHandle, SessionCoordinator, now_unix_ms},
};
use crate::{
    error::{CrashFaultPoint, RuntimeError},
    kernel_bridge::{
        canonical_tool_id, content_digest_from_json, digest256_from_content_digest,
        non_empty_error_payload, to_kernel_effect_id,
    },
};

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
    pub usage: TokenUsage,
}

impl SessionCoordinator {
    /// Execute one complete user turn (looping across provider turns and tool batches
    /// until the assistant emits a final response with no pending host tool calls).
    pub async fn run_turn(&mut self, user_prompt: &str) -> Result<TurnSummary, RuntimeError> {
        self.run_turn_cancellable(user_prompt, CancelSignal::never())
            .await
    }

    /// Cooperative-cancellable variant of [`Self::run_turn`] (`H7`, `H17`, `H19`, `C1`, `C2`,
    /// `H9`, `H10`, `H11`, `H12`, `H13`, `M7`, `M10`, `M11`, `M19`, `M20`, `M22`).
    ///
    /// - Tracks the live `(run_id, turn_id)` via [`Self::active_run`] and [`Self::active_run_tracker`].
    /// - Propagates `cancel` into provider streaming and tool execution (`TrustedStatic`,
    ///   `ConfinedRpc`, and `ConfinedWasm`), checking cancellation only at clean cooperative
    ///   boundaries so an in-flight SQLite commit is NEVER dropped mid-flight.
    /// - Unconditionally emits [`EngineEvent::TurnFailed`] on every `Err` exit after
    ///   [`EngineEvent::TurnStarted`].
    pub async fn run_turn_cancellable(
        &mut self,
        user_prompt: &str,
        cancel: CancelSignal,
    ) -> Result<TurnSummary, RuntimeError> {
        let run_id = self.allocate_run_id()?;
        let initial_turn_id = self.allocate_turn_id()?;

        self.set_active_run(Some(ActiveRunHandle {
            run_id,
            turn_id: initial_turn_id,
        }));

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

        self.set_active_run(None);

        if let Err(ref err) = result {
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
        let initial_turn_id = *current_turn_id;

        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        // Everything below stores, sends or emits the prompt, so only the redacted text is used.
        let user_prompt = self.redact_str(user_prompt);

        // 1. Persist canonical User message atomically under fenced CAS via
        //    `commit_grouped_exchange_atomic` with `adopted_injection_ids = []` (`H12`, `H9`).
        let user_entry_id = self.allocate_entry_id()?;
        let user_msg = CanonicalMessage {
            entry_id: user_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: initial_turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: user_prompt.clone(),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let user_journal = self.make_journal_entry(
            initial_turn_id,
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
            retention_records: Vec::new(),
            continuation_update: None,
            id_counters: Some(self.current_id_counters()),
        };
        let new_rev = self
            .commit_grouped_exchange_atomic_async(user_commit)
            .await?;
        self.observed_rev = new_rev;
        self.last_entry_id = Some(user_entry_id);
        self.push_transcript_message(user_msg);

        self.emit_trajectory_event(
            Some(initial_turn_id),
            "user_message",
            json!({
                "role": "user",
                "text": user_prompt,
                "entry_id": user_entry_id,
            }),
        )
        .await;

        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        // Pre-allocate step 0's `provider_effect_id` so newly frozen receipts are bound
        // directly to `provider_effect_id` via `store_frozen_receipt_for_effect` (`H12`).
        let mut pending_first_provider_effect_id = Some(self.allocate_effect_id()?);
        let first_provider_effect_id = pending_first_provider_effect_id;

        // 2. Prompt planning & pre-dispatch freezing (`B1`, `R12`, `H10`, `M10`, `M11`, Scenario 11).
        //    - Memory contributions (`SessionStartMemory` vs per-turn `TurnLocalRecall`) are
        //      strictly separated from live `Middleware::contribute_prompt` contributions!
        //    - On resumed sessions with `retrieve_memory_on_resume == false`, ZERO calls are
        //      made to `MemorySystem::retrieve_contributions` (RFC-0001 Scenario 11).
        let mut active_frozen_contributions: Vec<(InjectionReceipt, ContributionRecord)> =
            Vec::new();
        let mut replayed_adopted_receipts: Vec<InjectionReceipt> = Vec::new();
        let mut replayed_receipt_ids: Vec<String> = Vec::new();
        let mut current_turn_middleware_receipts: Vec<InjectionReceipt> = Vec::new();
        let mut current_turn_middleware_ids: Vec<String> = Vec::new();

        let allow_memory_retrieval = !self.resumed_from_storage || self.retrieve_memory_on_resume;

        if allow_memory_retrieval && !self.session_start_memory_retrieved {
            // Initial fresh retrieval on a new session: fetch all memory contributions.
            let mut memory_contributions = Vec::new();
            if let Some(ref mem) = self.memory {
                let mut retrieved = mem
                    .retrieve_contributions(
                        self.session_id,
                        self.branch_id,
                        &user_prompt,
                        &self.context_scope,
                    )
                    .await?;
                memory_contributions.append(&mut retrieved);
            }

            if !memory_contributions.is_empty() {
                let frozen_plan = self.plan_contributions_for_session(memory_contributions)?;
                for (receipt, rendered_bytes) in frozen_plan.frozen_receipts {
                    let _ = self.stage_frozen_receipt(
                        receipt,
                        &rendered_bytes,
                        first_provider_effect_id,
                        &mut active_frozen_contributions,
                        &mut replayed_adopted_receipts,
                    )?;
                }
            }
            self.session_start_memory_retrieved = true;
        } else {
            // Replay canonically adopted non-middleware memory receipts WITHOUT re-querying
            // `SessionStartMemory`!
            let adopted: Vec<InjectionReceipt> = self
                .store
                .load_adopted_receipts(self.session_id, self.branch_id)?
                .into_iter()
                .filter(|receipt| !self.is_middleware_receipt(receipt))
                .collect();
            let sid = self.session_id;
            let store_ref = &self.store;
            let replay = self.planner.replay_from_frozen_receipts(
                &adopted,
                &self.revoked_scopes,
                |receipt| store_ref.load_receipt_content(&receipt.injection_id, sid),
            )?;
            let active_ids: BTreeSet<&str> = replay
                .replayed_injection_ids
                .iter()
                .map(String::as_str)
                .collect();
            replayed_adopted_receipts = adopted
                .into_iter()
                .filter(|receipt| {
                    active_ids.contains(receipt.injection_id.as_str())
                        && (!allow_memory_retrieval
                            || !matches!(
                                receipt.placement,
                                PromptRegion::TurnLocalRecall | PromptRegion::VolatileTail
                            ))
                })
                .collect();
            replayed_receipt_ids = replay.replayed_injection_ids.clone();
            if replay.cache_invalidated {
                let mut cfg = self.planner.config().clone();
                cfg.cache_epoch = replay.cache_epoch;
                self.planner = PromptPlanner::new(cfg);
            }
            self.last_replay = Some(replay);

            // `M11`: On a genuinely new user turn when memory retrieval is enabled (live session
            // Turn 2+ or resumed session with `retrieve_memory_on_resume == true`), retrieve fresh
            // turn-local (`TurnLocalRecall` / `VolatileTail`) contributions without touching
            // frozen `SessionStartMemory` receipts!
            if allow_memory_retrieval {
                if let Some(ref mem) = self.memory {
                    let retrieved = mem
                        .retrieve_contributions(
                            self.session_id,
                            self.branch_id,
                            &user_prompt,
                            &self.context_scope,
                        )
                        .await?;
                    let turn_local: Vec<_> = retrieved
                        .into_iter()
                        .filter(|contribution| {
                            matches!(
                                contribution.placement,
                                PromptRegion::TurnLocalRecall | PromptRegion::VolatileTail
                            )
                        })
                        .collect();
                    if !turn_local.is_empty() {
                        let frozen_plan = self.plan_contributions_for_session(turn_local)?;
                        for (receipt, rendered_bytes) in frozen_plan.frozen_receipts {
                            let _ = self.stage_frozen_receipt(
                                receipt,
                                &rendered_bytes,
                                first_provider_effect_id,
                                &mut active_frozen_contributions,
                                &mut replayed_adopted_receipts,
                            )?;
                        }
                    }
                }
            }
        }

        // `M10`: Always recompute live `Middleware::contribute_prompt` contributions fresh on
        // EVERY turn (including recovered sessions!), completely separate from historical
        // memory receipt replay, so switching `ModeGateMiddleware` (e.g. `Plan` -> `Normal`)
        // never replays obsolete instructions!
        if !self.middlewares.is_empty() {
            let mut mw_contribs = Vec::new();
            for mw in &self.middlewares {
                let mut contributed = mw
                    .contribute_prompt(self.session_id, self.branch_id, &self.context_scope)
                    .await?;
                mw_contribs.append(&mut contributed);
            }
            if !mw_contribs.is_empty() {
                let mw_plan = self.plan_contributions_for_session(mw_contribs)?;
                for (receipt, rendered_bytes) in mw_plan.frozen_receipts {
                    let staged_id = self.stage_frozen_receipt(
                        receipt,
                        &rendered_bytes,
                        first_provider_effect_id,
                        &mut active_frozen_contributions,
                        &mut current_turn_middleware_receipts,
                    )?;
                    self.historical_middleware_injection_ids
                        .insert(staged_id.clone());
                    if !current_turn_middleware_ids.contains(&staged_id) {
                        current_turn_middleware_ids.push(staged_id);
                    }
                }
            }
        }

        // Track aggregates across the multi-turn agentic loop.
        let mut all_tool_results: Vec<ToolResultBlock> = Vec::new();
        let mut all_frozen_receipts: Vec<InjectionReceipt> = Vec::new();
        let mut total_approval_invalidations: usize = 0;
        let mut total_broker_stale_rejections: usize = 0;
        let mut total_usage = TokenUsage::default();

        for step_idx in 0..self.max_turn_steps {
            if cancel.is_cancelled() {
                self.cancel_frozen_contributions_before_dispatch(
                    &mut active_frozen_contributions,
                    None,
                );
                return Err(RuntimeError::Cancelled);
            }

            if step_idx > 0 {
                let next_turn = self.allocate_turn_id()?;
                *current_turn_id = next_turn;
                self.set_active_run(Some(ActiveRunHandle {
                    run_id,
                    turn_id: next_turn,
                }));
                // Refresh adopted non-middleware memory receipts for subsequent steps in this run.
                let adopted: Vec<InjectionReceipt> = self
                    .store
                    .load_adopted_receipts(self.session_id, self.branch_id)?
                    .into_iter()
                    .filter(|receipt| {
                        !self.is_middleware_receipt(receipt)
                            && !self.revoked_scopes.contains(&receipt.visibility_scope)
                    })
                    .collect();
                replayed_adopted_receipts = adopted;
                // Keep this turn's active live middleware receipts present across tool-loop steps.
                current_turn_middleware_receipts.clear();
                for mw_id in &current_turn_middleware_ids {
                    if let Some(receipt) = self.store.load_injection_receipt(mw_id)? {
                        current_turn_middleware_receipts.push(receipt);
                    }
                }
            }

            let step_turn_id = *current_turn_id;
            let attempt_id = self.allocate_attempt_id()?;
            let provider_effect_id = match pending_first_provider_effect_id.take() {
                Some(eid) => eid,
                None => self.allocate_effect_id()?,
            };

            // Assemble frozen `ProviderRequestPlan` (using active compacted projection if set!).
            let mut rendered_contributions = replayed_adopted_receipts.clone();
            let mut seen_plan_ids: BTreeSet<String> = rendered_contributions
                .iter()
                .map(|receipt| receipt.injection_id.clone())
                .collect();
            for receipt in &current_turn_middleware_receipts {
                if seen_plan_ids.insert(receipt.injection_id.clone()) {
                    rendered_contributions.push(receipt.clone());
                }
            }
            for (receipt, _) in &active_frozen_contributions {
                if seen_plan_ids.insert(receipt.injection_id.clone()) {
                    rendered_contributions.push(receipt.clone());
                }
            }

            let mut plan = ProviderRequestPlan {
                session_id: self.session_id,
                branch_id: self.branch_id,
                run_id,
                turn_id: step_turn_id,
                attempt_id,
                model: self.model.clone(),
                messages: self.project_messages_for_provider(),
                tools: self.tools.descriptors(),
                rendered_contributions,
                replay_attachments: self.replay_attachments.clone(),
                continuation: self.continuation.clone(),
                projection_constraints: None,
                cache_routing_key: None,
                prefix_fingerprint: None,
                authorization_domain: self.authorization_domain.clone(),
                plan_digest: ContentDigest::sha256_of(b"pending"),
            };

            if let Ok(constraints) = self.provider.projection_constraints(&plan).await {
                plan.projection_constraints = Some(constraints);
            }
            let plan_json = serde_json::to_value(&plan)?;
            plan.plan_digest = content_digest_from_json(&plan_json);

            // Snapshot epochs immediately before durable `DispatchCommitted` so any lease,
            // policy, or capability epoch invalidation prior to provider I/O is caught.
            let pre_commit_epochs = self.epochs.current();

            // Transition provider effect through `Proposed -> Prepared -> Authorized -> DispatchCommitted`.
            let k_provider_eid = to_kernel_effect_id(provider_effect_id);
            let k_plan_digest = digest256_from_content_digest(&plan.plan_digest);
            let mut provider_effect = EffectCall::propose(
                oms_kernel::LogicalCallId::new(provider_effect_id.as_u64()),
                k_provider_eid,
                canonical_tool_id(self.provider.provider_id()),
                k_plan_digest,
                oms_kernel::ExecutionOwner::Host,
                true,
            );
            provider_effect.prepare(k_plan_digest)?;
            provider_effect.authorize()?;
            provider_effect.commit_dispatch()?;

            // Commit `MayHaveDispatched` for the provider request BEFORE I/O!
            let submitted_ids: Vec<String> = active_frozen_contributions
                .iter()
                .map(|(receipt, _)| receipt.injection_id.clone())
                .collect();
            let provider_dispatch_entry = self.make_journal_entry(
                step_turn_id,
                Some(provider_effect_id),
                None,
                EffectLifecycleState::DispatchCommitted,
                json!({
                    "kind": "provider_turn",
                    "provider_id": self.provider.provider_id(),
                    "run_id": run_id.as_u64(),
                    "attempt_id": attempt_id.as_u64(),
                    "plan_digest": plan.plan_digest.as_hex(),
                    "submitted_injection_ids": submitted_ids,
                    "middleware_injection_ids": current_turn_middleware_ids,
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, provider_dispatch_entry)
                .await?;
            self.observed_rev = new_rev;

            // Transition new contributions `Frozen -> Submitted` bound to `provider_effect_id`
            // (`delivered_at` MUST remain `None`!).
            for (receipt, k_rec) in &mut active_frozen_contributions {
                k_rec.submit(k_provider_eid)?;
                let fence = self.storage_fence();
                let (new_rev, updated) = self.store.transition_injection_receipt_for_effect(
                    &fence,
                    &receipt.injection_id,
                    DeliveryState::Submitted,
                    None,
                    Some(provider_effect_id),
                )?;
                self.observed_rev = new_rev;
                *receipt = updated;
            }

            // Optional crash-fault injection right after provider `MayHaveDispatched` commit!
            if self.crash_hook == Some(CrashFaultPoint::AfterProviderDispatchCommitBeforeIo) {
                return Err(RuntimeError::CrashInjected(
                    CrashFaultPoint::AfterProviderDispatchCommitBeforeIo,
                ));
            }

            // Cooperative cancellation check right after `DispatchCommitted`, BEFORE provider I/O!
            if cancel.is_cancelled() {
                let err_msg = "turn cancelled before provider network dispatch".to_owned();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a rejected kernel transition must not replace the cancellation error returned below"
                )]
                let _ = provider_effect.resolve_cancel_ack(
                    NonExecutionProof::ProvenNotStarted,
                    non_empty_error_payload(499, "cancelled_before_io", &err_msg),
                );
                for (receipt, k_rec) in &mut active_frozen_contributions {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a rejected kernel transition must not replace the turn error returned below"
                    )]
                    let _ = k_rec.resolve_non_delivery(NonExecutionProof::ProvenNotStarted);
                    let fence = self.storage_fence();
                    if let Ok((new_rev, updated)) =
                        self.store.transition_injection_receipt_for_effect(
                            &fence,
                            &receipt.injection_id,
                            DeliveryState::NotDelivered,
                            None,
                            Some(provider_effect_id),
                        )
                    {
                        self.observed_rev = new_rev;
                        *receipt = updated;
                    }
                }
                if let Ok(cancelled_entry) = self.make_journal_entry(
                    step_turn_id,
                    Some(provider_effect_id),
                    None,
                    EffectLifecycleState::Cancelled,
                    json!({
                        "kind": "provider_turn_cancelled",
                        "non_execution_proven": true,
                        "reason": err_msg,
                    }),
                ) {
                    let fence = self.storage_fence();
                    if let Ok(new_rev) = self
                        .store
                        .append_journal_entry(&fence, cancelled_entry)
                        .await
                    {
                        self.observed_rev = new_rev;
                    }
                }
                return Err(RuntimeError::Cancelled);
            }

            // Broker pre-I/O lease/epoch validation before invoking provider network I/O.
            if let Err(stale_err) = self.epochs.validate(
                self.writer_lease_epoch,
                pre_commit_epochs.policy_epoch,
                pre_commit_epochs.capability_epoch,
            ) {
                let err_msg = self.redact_str(&stale_err.to_string());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a rejected kernel transition must not replace the stale epoch error returned below"
                )]
                let _ = provider_effect.reject_post_commit(
                    NonExecutionProof::ProvenNotStarted,
                    non_empty_error_payload(409, "stale_epoch", &err_msg),
                );
                for (receipt, k_rec) in &mut active_frozen_contributions {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a rejected kernel transition must not replace the turn error returned below"
                    )]
                    let _ = k_rec.resolve_non_delivery(NonExecutionProof::ProvenNotStarted);
                    let fence = self.storage_fence();
                    if let Ok((new_rev, updated)) =
                        self.store.transition_injection_receipt_for_effect(
                            &fence,
                            &receipt.injection_id,
                            DeliveryState::NotDelivered,
                            None,
                            Some(provider_effect_id),
                        )
                    {
                        self.observed_rev = new_rev;
                        *receipt = updated;
                    }
                }
                // Best-effort terminal `Denied` journal entry so crash recovery does not
                // misclassify a policy/capability epoch rejection (while lease is still held)
                // as `OutcomeUnknown`.
                if let Ok(denied_entry) = self.make_journal_entry(
                    step_turn_id,
                    Some(provider_effect_id),
                    None,
                    EffectLifecycleState::Denied,
                    json!({
                        "kind": "provider_turn_denied",
                        "error": err_msg,
                    }),
                ) {
                    let fence = self.storage_fence();
                    if let Ok(new_rev) = self.store.append_journal_entry(&fence, denied_entry).await
                    {
                        self.observed_rev = new_rev;
                    }
                }
                return Err(RuntimeError::StaleEpoch(err_msg));
            }

            provider_effect.begin_dispatch()?;

            // Stream provider turn concurrently with bounded-literal streaming secret redaction,
            // preserving any observed `RequestAcknowledged` timestamp EVEN IF streaming fails (`H11`)!
            let (stream_res, observed_ack_ts) = self
                .execute_provider_stream(run_id, step_turn_id, plan, cancel.clone())
                .await;

            let turn_result = match stream_res {
                Ok(res) => res,
                Err(sdk_err) => {
                    let was_cancelled =
                        cancel.is_cancelled() || matches!(sdk_err, SdkError::Cancelled(_));
                    let redacted_err = self.redact_str(&sdk_err.to_string());

                    // `H11`: If `RequestAcknowledged` was ALREADY observed prior to stream error
                    // or cancellation, preserve `DeliveryState::Acknowledged` with that exact
                    // `ack_ts` BEFORE handling the stream error!
                    if let Some(ack_ts) = observed_ack_ts {
                        for (receipt, k_rec) in &mut active_frozen_contributions {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "a rejected kernel transition must not replace the stream error returned below"
                            )]
                            let _ = k_rec.acknowledge(ack_ts);
                            let fence = self.storage_fence();
                            if let Ok((new_rev, updated)) =
                                self.store.transition_injection_receipt_for_effect(
                                    &fence,
                                    &receipt.injection_id,
                                    DeliveryState::Acknowledged,
                                    Some(ack_ts),
                                    Some(provider_effect_id),
                                )
                            {
                                self.observed_rev = new_rev;
                                *receipt = updated;
                            }
                        }

                        if was_cancelled {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "a rejected kernel transition must not replace the cancellation error returned below"
                            )]
                            let _ = provider_effect.resolve_cancel_ack(
                                NonExecutionProof::NoNonExecutionProof,
                                non_empty_error_payload(499, "provider_cancelled", &redacted_err),
                            );
                        } else {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "a rejected kernel transition must not replace the stream error returned below"
                            )]
                            let _ = provider_effect.recover_uncertain(non_empty_error_payload(
                                502,
                                "provider_stream_error_after_ack",
                                &redacted_err,
                            ));
                        }

                        let fail_entry = self.make_journal_entry(
                            step_turn_id,
                            Some(provider_effect_id),
                            None,
                            EffectLifecycleState::OutcomeUnknown,
                            json!({
                                "kind": "provider_turn_error",
                                "acknowledged_at_unix_ms": ack_ts,
                                "cancelled": was_cancelled,
                                "error": redacted_err,
                            }),
                        )?;
                        let fence = self.storage_fence();
                        if let Ok(new_rev) =
                            self.store.append_journal_entry(&fence, fail_entry).await
                        {
                            self.observed_rev = new_rev;
                        }
                        if was_cancelled {
                            return Err(RuntimeError::Cancelled);
                        }
                        return Err(RuntimeError::from(sdk_err));
                    }

                    let proven_not_started = !was_cancelled
                        && matches!(
                            sdk_err,
                            SdkError::StaleEpoch(_) | SdkError::CapabilityDenied(_)
                        );
                    let (target_delivery, proof, target_effect_state) = if proven_not_started {
                        (
                            DeliveryState::NotDelivered,
                            NonExecutionProof::ProvenNotStarted,
                            EffectLifecycleState::Denied,
                        )
                    } else {
                        (
                            DeliveryState::DeliveryUnknown,
                            NonExecutionProof::NoNonExecutionProof,
                            EffectLifecycleState::OutcomeUnknown,
                        )
                    };

                    for (receipt, k_rec) in &mut active_frozen_contributions {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "a rejected kernel transition must not replace the stream error returned below"
                        )]
                        let _ = k_rec.resolve_non_delivery(proof);
                        let fence = self.storage_fence();
                        if let Ok((new_rev, updated)) =
                            self.store.transition_injection_receipt_for_effect(
                                &fence,
                                &receipt.injection_id,
                                target_delivery,
                                None,
                                Some(provider_effect_id),
                            )
                        {
                            self.observed_rev = new_rev;
                            *receipt = updated;
                        }
                    }

                    let fail_entry = self.make_journal_entry(
                        step_turn_id,
                        Some(provider_effect_id),
                        None,
                        target_effect_state,
                        json!({
                            "kind": "provider_turn_error",
                            "cancelled": was_cancelled,
                            "error": redacted_err,
                        }),
                    )?;
                    let fence = self.storage_fence();
                    if let Ok(new_rev) = self.store.append_journal_entry(&fence, fail_entry).await {
                        self.observed_rev = new_rev;
                    }
                    if was_cancelled {
                        return Err(RuntimeError::Cancelled);
                    }
                    return Err(RuntimeError::from(sdk_err));
                }
            };

            // Transition submitted contributions `Submitted -> Acknowledged` (populating
            // `delivered_at` and binding `provider_effect_id`!).
            let ack_ts = observed_ack_ts.unwrap_or_else(now_unix_ms);
            for (receipt, k_rec) in &mut active_frozen_contributions {
                k_rec.acknowledge(ack_ts)?;
                let fence = self.storage_fence();
                let (new_rev, updated) = self.store.transition_injection_receipt_for_effect(
                    &fence,
                    &receipt.injection_id,
                    DeliveryState::Acknowledged,
                    Some(ack_ts),
                    Some(provider_effect_id),
                )?;
                self.observed_rev = new_rev;
                *receipt = updated;
            }

            // Transition `provider_effect` in verified kernel (`Dispatched -> Completed`).
            let resp_digest = content_digest_from_json(&json!({
                "response_id": turn_result.response_id,
                "finish_reason": turn_result.finish_reason,
                "tool_call_count": turn_result.tool_calls.len(),
            }));
            provider_effect.complete(digest256_from_content_digest(&resp_digest))?;

            self.replay_attachments
                .extend(turn_result.replay_attachments.clone());
            accumulate_usage(&mut total_usage, turn_result.usage);

            // Check whether there are host-owned tool calls to execute.
            let has_host_calls = turn_result
                .tool_calls
                .iter()
                .any(|call| call.execution_owner == ExecutionOwner::Host);

            if !has_host_calls {
                // `C2` + `H12` + `H13`: Final assistant text turn — commit `provider_turn_completed`
                // + `assistant_turn_recorded` + canonical `assistant_msg` + ONLY this turn's exact
                // `adopted_injection_ids` + retention records (with scoped blob!) + `continuation`
                // + `id_counters` in ONE SINGLE `commit_grouped_exchange_atomic` transaction!
                let redacted_content = self.redact_content_blocks(turn_result.assistant_content);
                // Joining the blocks can complete a secret that was split between two of them.
                let final_text = self.redact_str(&extract_text_from_blocks(&redacted_content));

                // Verify kernel adoption transition ONLY for this turn's exact acknowledged receipts.
                let mut adopted_receipts_for_msg: Vec<InjectionReceipt> =
                    Vec::with_capacity(active_frozen_contributions.len());
                let mut adopted_injection_ids: Vec<String> =
                    Vec::with_capacity(active_frozen_contributions.len());
                for (receipt, k_rec) in &mut active_frozen_contributions {
                    k_rec.adopt_canonically()?;
                    let mut adopted_copy = receipt.clone();
                    adopted_copy.delivery_state = DeliveryState::CanonicallyAdopted;
                    adopted_injection_ids.push(adopted_copy.injection_id.clone());
                    adopted_receipts_for_msg.push(adopted_copy);
                }

                let assistant_entry_id = self.allocate_entry_id()?;
                let assistant_msg = CanonicalMessage {
                    entry_id: assistant_entry_id,
                    parent_entry_id: self.last_entry_id,
                    turn_id: step_turn_id,
                    role: MessageRole::Assistant,
                    content: redacted_content,
                    created_at_unix_ms: now_unix_ms(),
                    injection_receipts: adopted_receipts_for_msg.clone(),
                };

                let retention_outbox =
                    self.build_retention_records(assistant_entry_id, &assistant_msg)?;
                let provider_done_entry = self.make_journal_entry(
                    step_turn_id,
                    Some(provider_effect_id),
                    None,
                    EffectLifecycleState::Completed,
                    json!({
                        "kind": "provider_turn_completed",
                        "provider_effect_id": provider_effect_id.as_u64(),
                        "run_id": run_id.as_u64(),
                        "attempt_id": attempt_id.as_u64(),
                        "response_id": turn_result.response_id,
                        "finish_reason": turn_result.finish_reason,
                    }),
                )?;
                let terminal_journal = self.make_journal_entry(
                    step_turn_id,
                    None,
                    None,
                    EffectLifecycleState::Recorded,
                    json!({
                        "kind": "assistant_turn_recorded",
                        "provider_effect_id": provider_effect_id.as_u64(),
                        "run_id": run_id.as_u64(),
                        "entry_id": assistant_entry_id,
                        "finish_reason": turn_result.finish_reason,
                        "middleware_injection_ids": current_turn_middleware_ids,
                    }),
                )?;

                let commit = GroupedExchangeCommit {
                    fence: self.storage_fence(),
                    terminal_journal_entries: vec![provider_done_entry, terminal_journal],
                    canonical_messages: vec![assistant_msg.clone()],
                    adopted_injection_ids,
                    retention_records: retention_outbox,
                    continuation_update: Some(turn_result.continuation.clone()),
                    id_counters: Some(self.current_id_counters()),
                };
                let new_rev = self.commit_grouped_exchange_atomic_async(commit).await?;

                self.observed_rev = new_rev;
                self.last_entry_id = Some(assistant_entry_id);
                self.continuation.clone_from(&turn_result.continuation);
                all_frozen_receipts.extend(adopted_receipts_for_msg);
                active_frozen_contributions.clear();
                self.push_transcript_message(assistant_msg.clone());

                for block in &assistant_msg.content {
                    if let ContentBlock::Reasoning { text, .. } = block {
                        if !text.is_empty() {
                            self.emit_trajectory_event(
                                Some(step_turn_id),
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
                    Some(step_turn_id),
                    "assistant_message",
                    json!({
                        "role": "assistant",
                        "text": final_text,
                        "entry_id": assistant_entry_id,
                        "finish_reason": turn_result.finish_reason,
                    }),
                )
                .await;
                if !self.observers.is_empty() {
                    self.persist_id_counters_best_effort().await;
                }

                // Best-effort destination-routed delivery of enqueued retention outbox.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the turn is already committed, and undelivered records stay pending in the outbox"
                )]
                let _ = self.drain_pending_retention().await;

                publish_event(
                    &self.event_tx,
                    EngineEvent::TurnCompleted {
                        session_id: self.session_id,
                        run_id,
                        turn_id: step_turn_id,
                        finish_reason: turn_result.finish_reason,
                    },
                );

                return Ok(TurnSummary {
                    run_id,
                    turn_id: step_turn_id,
                    steps_executed: step_idx + 1,
                    final_text,
                    finish_reason: turn_result.finish_reason,
                    tool_results: all_tool_results,
                    frozen_receipts: all_frozen_receipts,
                    replayed_receipt_ids,
                    approval_invalidations: total_approval_invalidations,
                    broker_stale_epoch_rejections: total_broker_stale_rejections,
                    usage: total_usage,
                });
            }

            // `C2`: Provider returned tool calls -> persist the complete immutable,
            // reconstructible (redacted) `ProviderTurnResult` JSON inside
            // `provider_response_received` BEFORE tool execution begins so crash recovery can
            // inspect/recover it via `load_pending_provider_outcomes` without silently losing the
            // provider result!
            let journaled_turn_result = self.redact_turn_result(&turn_result);
            let provider_response_entry = self.make_journal_entry(
                step_turn_id,
                Some(provider_effect_id),
                None,
                EffectLifecycleState::Completed,
                json!({
                    "kind": "provider_response_received",
                    "provider_effect_id": provider_effect_id.as_u64(),
                    "run_id": run_id.as_u64(),
                    "attempt_id": attempt_id.as_u64(),
                    "response_id": turn_result.response_id,
                    "finish_reason": turn_result.finish_reason,
                    "turn_result": journaled_turn_result,
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, provider_response_entry)
                .await?;
            self.observed_rev = new_rev;

            // =================================================================
            // Step 3: Execute Tool Batch via Verified `oms_kernel::TurnBatch` +
            // `FrontierScheduler` + `AuthorityLayers` + `ApprovalBinding`
            // =================================================================
            let batch_outcome = self
                .execute_tool_batch(
                    run_id,
                    step_turn_id,
                    provider_effect_id,
                    &turn_result,
                    &mut active_frozen_contributions,
                    &mut all_frozen_receipts,
                    &current_turn_middleware_ids,
                    cancel.clone(),
                )
                .await?;

            total_approval_invalidations += batch_outcome.approval_invalidations;
            total_broker_stale_rejections += batch_outcome.broker_stale_epoch_rejections;
            all_tool_results.extend(batch_outcome.ordered_results);

            if cancel.is_cancelled() {
                return Err(RuntimeError::Cancelled);
            }
        }

        Err(RuntimeError::MaxTurnsExceeded {
            max_steps: self.max_turn_steps,
        })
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
