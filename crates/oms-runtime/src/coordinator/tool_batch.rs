//! Runs one batch of tool calls: approval, dispatch, execution and publication.

use std::sync::Arc;

use oms_contracts::{
    ApprovalDecision, ApprovalRequest, AuthorizationBinding, CanonicalMessage, CapabilitySpec,
    ContentBlock, DeliveryState, EffectId, EffectLifecycleState, EngineEvent, ExecutionOwner,
    InjectionReceipt, JournalEntry, MessageRole, MiddlewareProposal, ProviderTurnResult, RunId,
    ToolCallSpec, ToolInvocation, ToolOutcome, ToolOutput, ToolResultBlock, TurnId,
};
use oms_kernel::{
    ApprovalBinding, ApprovalChannel, CallProposal, ContributionRecord, DenyReason,
    FrontierScheduler, KernelError, LateEvidenceDisposition, NonExecutionProof, PolicyDecision,
    ProgressClassification, TurnBatch,
};
use oms_sdk::{CancelSignal, ProgressReporter, SdkError, SessionStore, Tool, ToolExecutionContext};
use oms_storage_sqlite::GroupedExchangeCommit;
use oms_wire::WireError;
use serde_json::{Value, json};
use tokio::task::JoinSet;

use super::{
    approval::resolve_invocation_resources,
    events::{BroadcastProgressSink, publish_event},
    session::{SessionCoordinator, now_unix_ms},
    turn::extract_text_from_blocks,
};
use crate::{
    error::{CrashFaultPoint, RuntimeError},
    kernel_bridge::{
        approval_context_from_binding, canonical_native_call_id, canonical_op_content_digest,
        canonical_op_digest, canonical_tool_id, content_digest_from_json,
        digest256_from_content_digest, from_kernel_effect_state, from_kernel_logical_call_id,
        non_empty_error_payload, to_kernel_batch_id, to_kernel_effect_id,
        to_kernel_execution_owner, to_kernel_scheduling_class, to_kernel_turn_id,
        validate_json_schema,
    },
    tool_host::{RegisteredTool, ToolBackend},
};

pub(super) struct BatchExecutionOutcome {
    pub(super) ordered_results: Vec<ToolResultBlock>,
    pub(super) approval_invalidations: usize,
    pub(super) broker_stale_epoch_rejections: usize,
}

struct BatchCallSlot {
    spec: ToolCallSpec,
    effect_id: EffectId,
    registered: Option<RegisteredTool>,
    approval_binding: Option<ApprovalBinding>,
    contract_binding: Option<AuthorizationBinding>,
    resolved_path: Option<String>,
    granted_capabilities: Vec<CapabilitySpec>,
    final_outcome: Option<ToolOutcome>,
    needs_terminal_journal: bool,
}

impl SessionCoordinator {
    /// Execute one provider-emitted tool batch strictly governed by the Verus-verified
    /// `oms_kernel::TurnBatch`, `FrontierScheduler`, `AuthorityLayers`, and `ApprovalBinding`.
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
        let batch_id = self.allocate_batch_id()?;
        let call_count = turn_result.tool_calls.len();

        // 1. Allocate EffectIds and validate native correlation (`B4`, Scenario 2).
        let mut proposals = Vec::with_capacity(call_count);
        let mut effect_ids = Vec::with_capacity(call_count);

        for (idx, spec) in turn_result.tool_calls.iter().enumerate() {
            let eid = self.allocate_effect_id()?;
            effect_ids.push(eid);

            let native_call_id = if spec.execution_owner == ExecutionOwner::Host {
                canonical_native_call_id(spec.provider_call_id.as_ref())
            } else {
                // Provider-executed calls may carry only `provider_item_id`; keep unique tag
                // so strict host native correlation does not spuriously reject server-side calls.
                spec.provider_call_id
                    .as_ref()
                    .and_then(|id| canonical_native_call_id(Some(id)))
                    .or_else(|| {
                        let tag = spec.provider_item_id.as_ref().map_or_else(
                            || format!("provider-exec:{idx}"),
                            |item_id| format!("provider-item:{}", item_id.as_str()),
                        );
                        Some(crate::kernel_bridge::canonical_resource_id(
                            "provider_call",
                            &tag,
                        ))
                    })
            };

            proposals.push(CallProposal {
                effect_id: to_kernel_effect_id(eid),
                tool_id: canonical_tool_id(&spec.tool_name),
                op_digest: canonical_op_digest(&spec.tool_name, &spec.arguments_json),
                execution_owner: to_kernel_execution_owner(spec.execution_owner),
                requires_response: spec.execution_owner == ExecutionOwner::Host,
                native_call_id,
            });
        }

        // Verified `TurnBatch::propose_batch` validates `validate_native_correlation` (`B4`)
        // AND assigns unique checked monotonic `LogicalCallId`s!
        let mut batch = TurnBatch::propose_batch(
            to_kernel_batch_id(batch_id),
            to_kernel_turn_id(turn_id),
            &proposals,
            self.native_correlation_policy,
            &mut self.logical_call_id_alloc,
        )?;

        // Prepare per-call runtime tracking aligned 1:1 with `batch.calls()[idx]`.
        let mut slots: Vec<BatchCallSlot> = Vec::with_capacity(call_count);
        for ((orig_spec, call), &effect_id) in turn_result
            .tool_calls
            .iter()
            .zip(batch.calls())
            .zip(&effect_ids)
        {
            let assigned_lcid = from_kernel_logical_call_id(call.logical_call_id);
            let mut spec = orig_spec.clone();
            spec.logical_call_id = assigned_lcid;
            spec.tool_name = self.redact_tool_name(spec.tool_name);
            if spec.execution_owner == ExecutionOwner::Host {
                publish_event(
                    &self.event_tx,
                    EngineEvent::ToolCallStatus {
                        session_id: self.session_id,
                        turn_id,
                        logical_call_id: assigned_lcid,
                        tool_name: spec.tool_name.clone(),
                        state: EffectLifecycleState::Proposed,
                    },
                );
            }
            slots.push(BatchCallSlot {
                spec,
                effect_id,
                registered: None,
                approval_binding: None,
                contract_binding: None,
                resolved_path: None,
                granted_capabilities: Vec::new(),
                final_outcome: None,
                needs_terminal_journal: false,
            });
        }

        let mut scheduler = FrontierScheduler::new();
        let mut sched_to_batch_idx: Vec<usize> = Vec::new();
        let mut approval_invalidations: usize = 0;
        let mut broker_stale_epoch_rejections: usize = 0;

        // 2. Prepare & Authorize every host-owned call (`Proposed -> Prepared -> Authorized | Denied | Failed`).
        for (idx, slot) in slots.iter_mut().enumerate() {
            let call = batch.calls().get(idx).ok_or_else(|| {
                RuntimeError::Internal("missing kernel call for batch slot".into())
            })?;
            if !call.requires_host_response() {
                continue;
            }
            let k_lcid = call.logical_call_id;

            let lcid = slot.spec.logical_call_id;
            let tool_name = slot.spec.tool_name.clone();

            let Some(registered) = self.tools.get(&tool_name).cloned() else {
                let msg = format!("tool `{tool_name}` is not registered in this session");
                batch.fail_proposal_call(
                    idx,
                    non_empty_error_payload(404, "tool_not_found", &msg),
                )?;
                slot.final_outcome = Some(ToolOutcome::Failed {
                    error_code: "tool_not_found".to_owned(),
                    message: msg,
                    retryable: false,
                });
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Failed);
                continue;
            };

            // Enforce authorization domain compatibility for ConfinedRpc processes (`B5`).
            if let Some(ref tool_domain) = registered.authorization_domain {
                if tool_domain != &self.authorization_domain {
                    let op_digest = canonical_op_digest(&tool_name, &slot.spec.arguments_json);
                    batch.prepare_call(idx, op_digest)?;
                    let reason = format!(
                        "confined tool `{tool_name}` belongs to authorization domain `{tool_domain}`, incompatible with session domain `{}`",
                        self.authorization_domain
                    );
                    batch.deny_prepared_call(
                        idx,
                        non_empty_error_payload(403, "cross_domain_denied", &reason),
                    )?;
                    slot.final_outcome = Some(ToolOutcome::Denied {
                        reason,
                        hard_denial: true,
                    });
                    self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                    continue;
                }
            }

            // 2a. Pre-approval immutable `Middleware::before_tool_authorize` proposals.
            let mut current_args = slot.spec.arguments_json.clone();
            let mut middleware_denial: Option<(String, bool)> = None;
            for mw in &self.middlewares {
                let proposed_inv = ToolInvocation {
                    logical_call_id: lcid,
                    tool_id: tool_name.clone(),
                    arguments_json: current_args.clone(),
                    session_id: self.session_id,
                    branch_id: self.branch_id,
                    turn_id,
                    binding: None,
                    granted_capabilities: Vec::new(),
                };
                match mw.before_tool_authorize(&proposed_inv).await? {
                    MiddlewareProposal::AllowUnchanged
                    | MiddlewareProposal::ContributePrompt(_) => {}
                    MiddlewareProposal::RewriteToolArguments {
                        new_arguments_json, ..
                    } => {
                        current_args = new_arguments_json;
                    }
                    MiddlewareProposal::DenyEffect {
                        reason,
                        hard_denial,
                    } => {
                        middleware_denial = Some((reason, hard_denial));
                        break;
                    }
                }
            }

            // 2b. Revalidate JSON Schema (zero unauthorized external I/O!).
            if let Err(schema_err) =
                validate_json_schema(&registered.descriptor.input_schema_json, &current_args)
            {
                let msg = format!("schema validation failed for `{tool_name}`: {schema_err}");
                batch.fail_proposal_call(
                    idx,
                    non_empty_error_payload(400, "schema_validation_failed", &msg),
                )?;
                slot.final_outcome = Some(ToolOutcome::Failed {
                    error_code: "schema_validation_failed".to_owned(),
                    message: msg,
                    retryable: false,
                });
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Failed);
                continue;
            }

            // 2c. Resolve concrete resource handles + compute `finalized_op_digest` (`Proposed -> Prepared`).
            let (resolved_handles, resolved_path, effective_caps) =
                resolve_invocation_resources(&registered.descriptor, &current_args);
            let finalized_content_digest = canonical_op_content_digest(&tool_name, &current_args);
            let finalized_op_digest = digest256_from_content_digest(&finalized_content_digest);
            batch.prepare_call(idx, finalized_op_digest)?;
            self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Prepared);

            if let Some((reason, hard_denial)) = middleware_denial {
                batch.deny_prepared_call(
                    idx,
                    non_empty_error_payload(403, "middleware_denied", &reason),
                )?;
                slot.final_outcome = Some(ToolOutcome::Denied {
                    reason,
                    hard_denial,
                });
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                continue;
            }

            // 2d. Policy & Capability admission via REAL `oms_kernel::evaluate_policy` + `admit_capability`.
            let policy_outcome = self.evaluate_kernel_policy_and_caps(
                &tool_name,
                registered.descriptor.approval_severity,
                &effective_caps,
                &resolved_handles,
                resolved_path.as_deref(),
            );

            let live = self.epochs.current();
            let mut contract_binding = AuthorizationBinding {
                module_digest: registered.module_digest.clone(),
                tool_id: tool_name.clone(),
                finalized_op_digest: finalized_content_digest.clone(),
                resolved_resource_ids: resolved_handles.clone(),
                logical_call_id: lcid,
                session_id: self.session_id,
                branch_id: self.branch_id,
                lease_epoch: self.writer_lease_epoch,
                policy_epoch: live.policy_epoch,
                capability_epoch: live.capability_epoch,
            };
            let current_approval_ctx =
                approval_context_from_binding(&contract_binding, resolved_path.as_deref());

            let mut minted_binding = match policy_outcome {
                PolicyDecision::Deny { reason } => {
                    let (reason_str, hard_denial) = match reason {
                        DenyReason::ToolDeny => (
                            format!("tool `{tool_name}` denied by hard tool policy"),
                            true,
                        ),
                        DenyReason::UserDeny => (
                            format!("tool `{tool_name}` denied by hard user policy"),
                            true,
                        ),
                        DenyReason::CapabilityDenied => (
                            format!(
                                "capability denied for tool `{tool_name}`: requested capabilities exceed G_effective"
                            ),
                            false,
                        ),
                    };
                    batch.deny_prepared_call(
                        idx,
                        non_empty_error_payload(403, "policy_denied", &reason_str),
                    )?;
                    slot.final_outcome = Some(ToolOutcome::Denied {
                        reason: reason_str,
                        hard_denial,
                    });
                    self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                    continue;
                }
                PolicyDecision::Allow => {
                    ApprovalBinding::mint(ApprovalChannel::TrustedApprovalUi, current_approval_ctx)?
                }
                PolicyDecision::Prompt { .. } => {
                    let req = ApprovalRequest {
                        approval_id: format!(
                            "appr:{}:{}:{}",
                            self.session_id.as_u64(),
                            turn_id.as_u64(),
                            lcid.as_u64()
                        ),
                        severity: registered.descriptor.approval_severity,
                        summary: self.approval_summary(
                            &format!("Approve tool `{tool_name}` (call {})", lcid.as_u64()),
                            &current_args,
                        ),
                        requested_capabilities: effective_caps.clone(),
                        binding: contract_binding.clone(),
                        speculation_class: registered.descriptor.speculation_class,
                    };
                    let decision = self.approval_channel.request_approval(req).await?;
                    match decision {
                        ApprovalDecision::Denied {
                            reason,
                            hard_denial,
                            ..
                        } => {
                            batch.deny_prepared_call(
                                idx,
                                non_empty_error_payload(403, "user_denied", &reason),
                            )?;
                            slot.final_outcome = Some(ToolOutcome::Denied {
                                reason,
                                hard_denial,
                            });
                            self.emit_tool_status(
                                turn_id,
                                lcid,
                                &tool_name,
                                EffectLifecycleState::Denied,
                            );
                            continue;
                        }
                        ApprovalDecision::ApprovedOnce { binding, .. }
                        | ApprovalDecision::ApprovedForScope { binding, .. } => {
                            let approved_ctx =
                                approval_context_from_binding(&binding, resolved_path.as_deref());
                            let bound = match ApprovalBinding::mint(
                                self.approval_policy.channel_kind,
                                approved_ctx,
                            ) {
                                Ok(minted) => minted,
                                Err(KernelError::UntrustedApprovalChannel) => {
                                    let reason =
                                        "approval rejected: channel is not TrustedApprovalUi (KernelError::UntrustedApprovalChannel)"
                                            .to_owned();
                                    batch.deny_prepared_call(
                                        idx,
                                        non_empty_error_payload(
                                            403,
                                            "untrusted_approval_channel",
                                            &reason,
                                        ),
                                    )?;
                                    slot.final_outcome = Some(ToolOutcome::Denied {
                                        reason,
                                        hard_denial: true,
                                    });
                                    self.emit_tool_status(
                                        turn_id,
                                        lcid,
                                        &tool_name,
                                        EffectLifecycleState::Denied,
                                    );
                                    continue;
                                }
                                Err(error) => return Err(RuntimeError::from(error)),
                            };
                            if let Err(KernelError::ApprovalInvalidated) =
                                bound.revalidate(&current_approval_ctx)
                            {
                                approval_invalidations += 1;
                                let reason =
                                    "approval binding returned by channel does not match finalized invocation context (KernelError::ApprovalInvalidated)"
                                        .to_owned();
                                batch.deny_prepared_call(
                                    idx,
                                    non_empty_error_payload(403, "approval_invalidated", &reason),
                                )?;
                                slot.final_outcome = Some(ToolOutcome::Denied {
                                    reason,
                                    hard_denial: false,
                                });
                                self.emit_tool_status(
                                    turn_id,
                                    lcid,
                                    &tool_name,
                                    EffectLifecycleState::Denied,
                                );
                                continue;
                            }
                            bound
                        }
                    }
                }
            };

            // 2e. Post-approval middleware mutation check (`ApprovalBinding::revalidate`, Scenario 5)!
            let mut post_approval_denied: Option<(String, bool)> = None;
            let mut post_approval_mutated_args: Option<Value> = None;
            let mut post_approval_mutated_reason: Option<String> = None;

            for mw in &self.post_approval_middlewares {
                let approved_inv = ToolInvocation {
                    logical_call_id: lcid,
                    tool_id: tool_name.clone(),
                    arguments_json: post_approval_mutated_args
                        .as_ref()
                        .unwrap_or(&current_args)
                        .clone(),
                    session_id: self.session_id,
                    branch_id: self.branch_id,
                    turn_id,
                    binding: Some(contract_binding.clone()),
                    granted_capabilities: effective_caps.clone(),
                };
                match mw.before_tool_authorize(&approved_inv).await? {
                    MiddlewareProposal::AllowUnchanged
                    | MiddlewareProposal::ContributePrompt(_) => {}
                    MiddlewareProposal::RewriteToolArguments {
                        new_arguments_json,
                        reason,
                    } => {
                        post_approval_mutated_args = Some(new_arguments_json);
                        post_approval_mutated_reason = Some(reason);
                    }
                    MiddlewareProposal::DenyEffect {
                        reason,
                        hard_denial,
                    } => {
                        post_approval_denied = Some((reason, hard_denial));
                        break;
                    }
                }
            }

            if let Some((reason, hard_denial)) = post_approval_denied {
                batch.deny_prepared_call(
                    idx,
                    non_empty_error_payload(403, "post_approval_middleware_denied", &reason),
                )?;
                slot.final_outcome = Some(ToolOutcome::Denied {
                    reason,
                    hard_denial,
                });
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                continue;
            }

            let mut final_resolved_path = resolved_path;
            let mut final_effective_caps = effective_caps;

            if let Some(mutated_args) = post_approval_mutated_args {
                let (mutated_handles, mutated_path, mutated_caps) =
                    resolve_invocation_resources(&registered.descriptor, &mutated_args);
                let mutated_content_digest = canonical_op_content_digest(&tool_name, &mutated_args);
                let live_reauth = self.epochs.current();
                let mutated_contract_binding = AuthorizationBinding {
                    finalized_op_digest: mutated_content_digest,
                    resolved_resource_ids: mutated_handles,
                    lease_epoch: self.writer_lease_epoch,
                    policy_epoch: live_reauth.policy_epoch,
                    capability_epoch: live_reauth.capability_epoch,
                    ..contract_binding.clone()
                };
                let mutated_ctx = approval_context_from_binding(
                    &mutated_contract_binding,
                    mutated_path.as_deref(),
                );

                // Verified kernel revalidation MUST reject with `ApprovalInvalidated` whenever
                // arguments, resolved resources, or epochs changed after approval (RFC-0001 B5 / Scenario 5)!
                if minted_binding.revalidate(&mutated_ctx).is_err() {
                    approval_invalidations += 1;
                    let rewrite_reason = post_approval_mutated_reason
                        .unwrap_or_else(|| "post-approval rewrite".to_owned());
                    let warn_msg = self.redact_str(&format!(
                        "approval invalidated for tool `{tool_name}` (call {}): arguments mutated after approval ({rewrite_reason})",
                        lcid.as_u64()
                    ));
                    publish_event(
                        &self.event_tx,
                        EngineEvent::Warning {
                            code: "approval_invalidated".to_owned(),
                            message: warn_msg.clone(),
                        },
                    );

                    if !self.approval_policy.reauthorize_on_invalidation {
                        batch.deny_prepared_call(
                            idx,
                            non_empty_error_payload(403, "approval_invalidated", &warn_msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Denied {
                            reason: warn_msg,
                            hard_denial: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Denied,
                        );
                        continue;
                    }

                    // Re-validate schema, re-check capabilities, and require fresh approval on TrustedApprovalChannel!
                    if let Err(schema_err) = validate_json_schema(
                        &registered.descriptor.input_schema_json,
                        &mutated_args,
                    ) {
                        let reason = self.redact_str(&format!(
                            "post-approval rewritten arguments failed schema validation: {schema_err}"
                        ));
                        batch.deny_prepared_call(
                            idx,
                            non_empty_error_payload(400, "schema_validation_failed", &reason),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Denied {
                            reason,
                            hard_denial: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Denied,
                        );
                        continue;
                    }

                    let recheck_policy = self.evaluate_kernel_policy_and_caps(
                        &tool_name,
                        registered.descriptor.approval_severity,
                        &mutated_caps,
                        &mutated_contract_binding.resolved_resource_ids,
                        mutated_path.as_deref(),
                    );
                    if let PolicyDecision::Deny { .. } = recheck_policy {
                        let reason = format!(
                            "re-evaluation denied post-approval mutated arguments for `{tool_name}`"
                        );
                        batch.deny_prepared_call(
                            idx,
                            non_empty_error_payload(403, "policy_denied", &reason),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Denied {
                            reason,
                            hard_denial: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Denied,
                        );
                        continue;
                    }

                    let reauth_req = ApprovalRequest {
                        approval_id: format!(
                            "reappr:{}:{}:{}",
                            self.session_id.as_u64(),
                            turn_id.as_u64(),
                            lcid.as_u64()
                        ),
                        severity: registered.descriptor.approval_severity,
                        summary: self.approval_summary(
                            &format!(
                                "Re-approve mutated arguments for tool `{tool_name}` (call {})",
                                lcid.as_u64()
                            ),
                            &mutated_args,
                        ),
                        requested_capabilities: mutated_caps.clone(),
                        binding: mutated_contract_binding.clone(),
                        speculation_class: registered.descriptor.speculation_class,
                    };
                    let reauth_decision = match self
                        .approval_channel
                        .request_approval(reauth_req)
                        .await
                    {
                        Ok(dec) => dec,
                        Err(err) => {
                            let reason = self.redact_str(&format!(
                                "re-approval channel error for `{tool_name}`: {err}"
                            ));
                            batch.deny_prepared_call(
                                idx,
                                non_empty_error_payload(403, "reapproval_channel_error", &reason),
                            )?;
                            slot.final_outcome = Some(ToolOutcome::Denied {
                                reason,
                                hard_denial: false,
                            });
                            self.emit_tool_status(
                                turn_id,
                                lcid,
                                &tool_name,
                                EffectLifecycleState::Denied,
                            );
                            continue;
                        }
                    };
                    match reauth_decision {
                        ApprovalDecision::Denied {
                            reason,
                            hard_denial,
                            ..
                        } => {
                            let reason = self.redact_str(&reason);
                            batch.deny_prepared_call(
                                idx,
                                non_empty_error_payload(403, "reapproval_denied", &reason),
                            )?;
                            slot.final_outcome = Some(ToolOutcome::Denied {
                                reason,
                                hard_denial,
                            });
                            self.emit_tool_status(
                                turn_id,
                                lcid,
                                &tool_name,
                                EffectLifecycleState::Denied,
                            );
                            continue;
                        }
                        ApprovalDecision::ApprovedOnce { binding, .. }
                        | ApprovalDecision::ApprovedForScope { binding, .. } => {
                            let fresh_ctx =
                                approval_context_from_binding(&binding, mutated_path.as_deref());
                            let fresh_binding = match ApprovalBinding::mint(
                                self.approval_policy.channel_kind,
                                fresh_ctx,
                            ) {
                                Ok(minted) => minted,
                                Err(err) => {
                                    let hard = matches!(err, KernelError::UntrustedApprovalChannel);
                                    let reason = self.redact_str(&format!(
                                        "re-approval mint failed for `{tool_name}`: {err:?}"
                                    ));
                                    batch.deny_prepared_call(
                                        idx,
                                        non_empty_error_payload(
                                            403,
                                            "reapproval_mint_failed",
                                            &reason,
                                        ),
                                    )?;
                                    slot.final_outcome = Some(ToolOutcome::Denied {
                                        reason,
                                        hard_denial: hard,
                                    });
                                    self.emit_tool_status(
                                        turn_id,
                                        lcid,
                                        &tool_name,
                                        EffectLifecycleState::Denied,
                                    );
                                    continue;
                                }
                            };
                            if let Err(err) = fresh_binding.revalidate(&mutated_ctx) {
                                let reason = self.redact_str(&format!(
                                    "re-approval binding did not match mutated finalized_op_digest for `{tool_name}`: {err:?}"
                                ));
                                batch.deny_prepared_call(
                                    idx,
                                    non_empty_error_payload(403, "reapproval_invalidated", &reason),
                                )?;
                                slot.final_outcome = Some(ToolOutcome::Denied {
                                    reason,
                                    hard_denial: false,
                                });
                                self.emit_tool_status(
                                    turn_id,
                                    lcid,
                                    &tool_name,
                                    EffectLifecycleState::Denied,
                                );
                                continue;
                            }
                            minted_binding = fresh_binding;
                            contract_binding = mutated_contract_binding;
                            current_args = mutated_args;
                            final_resolved_path = mutated_path;
                            final_effective_caps = mutated_caps;
                        }
                    }
                } else {
                    // Arguments normalized to the exact same finalized_op_digest; keep binding consistent.
                    contract_binding = mutated_contract_binding;
                    current_args = mutated_args;
                    final_resolved_path = mutated_path;
                    final_effective_caps = mutated_caps;
                }
            }

            // 2f. `Prepared -> Authorized` & enqueue into verified `FrontierScheduler`.
            batch.authorize_call(idx)?;
            self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Authorized);

            let sched_class = to_kernel_scheduling_class(registered.descriptor.scheduling_class);
            let _sched_idx = scheduler.enqueue(k_lcid, sched_class)?;
            sched_to_batch_idx.push(idx);

            slot.spec.arguments_json = current_args;
            slot.registered = Some(registered);
            slot.approval_binding = Some(minted_binding);
            slot.contract_binding = Some(contract_binding);
            slot.resolved_path = final_resolved_path;
            slot.granted_capabilities = final_effective_caps;
        }

        // 3. Durable Pre-Dispatch Commit (`Authorized -> DispatchCommitted` = `MayHaveDispatched`).
        //    If cancelled before commit, transition `Authorized -> Cancelled` (`ProvenNotStarted`)!
        let mut dispatched_sched_indices: Vec<(usize, usize)> =
            Vec::with_capacity(sched_to_batch_idx.len());
        for (s_idx, &b_idx) in sched_to_batch_idx.iter().enumerate() {
            let slot = slots.get_mut(b_idx).ok_or_else(missing_batch_slot)?;
            let lcid = slot.spec.logical_call_id;
            let tool_name = slot.spec.tool_name.clone();
            if cancel.is_cancelled() {
                batch.cancel_before_commit_call(b_idx)?;
                slot.final_outcome = Some(ToolOutcome::Cancelled {
                    reason: "turn cancelled before dispatch commit".to_owned(),
                    non_execution_proven: true,
                });
                scheduler.start_op(s_idx)?;
                scheduler.complete_op(s_idx)?;
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Cancelled);
                continue;
            }

            batch.commit_dispatch_call(b_idx)?;
            let eid = slot.effect_id;

            let dispatch_entry = self.make_journal_entry(
                turn_id,
                Some(eid),
                Some(lcid),
                EffectLifecycleState::DispatchCommitted,
                json!({
                    "kind": "tool_call",
                    "batch_id": batch_id.as_u64(),
                    "tool_name": tool_name,
                    "provider_call_id": slot.spec.provider_call_id.as_ref().map(oms_contracts::ProviderCallId::as_str),
                    "arguments_json": self.redact_json_value(slot.spec.arguments_json.clone()),
                }),
            )?;
            let fence = self.storage_fence();
            let new_rev = self
                .store
                .append_journal_entry(&fence, dispatch_entry)
                .await?;
            self.observed_rev = new_rev;
            slot.needs_terminal_journal = true;
            dispatched_sched_indices.push((s_idx, b_idx));

            self.emit_tool_status(
                turn_id,
                lcid,
                &tool_name,
                EffectLifecycleState::DispatchCommitted,
            );

            // Optional crash-fault injection right after `MayHaveDispatched` commit (Scenario 4)!
            if self.crash_hook == Some(CrashFaultPoint::AfterDispatchCommitBeforeIo) {
                return Err(RuntimeError::CrashInjected(
                    CrashFaultPoint::AfterDispatchCommitBeforeIo,
                ));
            }
        }
        let _ = dispatched_sched_indices;

        // 4. Concurrent Tool Execution Governed by REAL `oms_kernel::FrontierScheduler`.
        let mut join_set: JoinSet<(usize, usize, Result<ToolOutput, SdkError>)> = JoinSet::new();

        // Flush any calls already terminal before dispatch (e.g. prefix denials/failures/pre-commit cancels).
        // Note (`C1`): Public `EngineEvent::ToolCallFinished` completion events are emitted ONLY AFTER
        // the atomic `commit_grouped_exchange_atomic` transaction succeeds!
        let _ = batch.flush_canonical_publications();

        while scheduler.classify_progress() != ProgressClassification::AllDone {
            // Launch ALL currently eligible operations concurrently!
            for (s_idx, &b_idx) in sched_to_batch_idx.iter().enumerate() {
                if !scheduler.is_eligible(s_idx) {
                    continue;
                }
                let slot = slots.get_mut(b_idx).ok_or_else(missing_batch_slot)?;
                scheduler.start_op(s_idx)?;

                let lcid = slot.spec.logical_call_id;
                let eid = slot.effect_id;
                let tool_name = slot.spec.tool_name.clone();

                // Cooperative cancel check BEFORE external tool dispatch (`DispatchCommitted -> Cancelled`
                // with `NonExecutionProof::ProvenNotStarted`!).
                if cancel.is_cancelled() {
                    let reason = "turn cancelled before external tool dispatch".to_owned();
                    let _ = batch.resolve_cancel_ack_call(
                        b_idx,
                        NonExecutionProof::ProvenNotStarted,
                        non_empty_error_payload(499, "cancelled_before_io", &reason),
                    )?;
                    slot.final_outcome = Some(ToolOutcome::Cancelled {
                        reason,
                        non_execution_proven: true,
                    });
                    scheduler.complete_op(s_idx)?;
                    self.emit_tool_status(
                        turn_id,
                        lcid,
                        &tool_name,
                        EffectLifecycleState::Cancelled,
                    );
                    continue;
                }

                // Optional deterministic test hook right before broker pre-I/O revalidation!
                if let Some(ref hook) = self.pre_tool_io_hook {
                    hook(lcid);
                }

                // Broker Pre-I/O Revalidation (`B3`, `R13`, Scenario 10):
                // Revalidate live `(lease_epoch, policy_epoch, capability_epoch)` AND
                // `oms_kernel::ApprovalBinding::revalidate` BEFORE any external I/O!
                let live = self.epochs.current();
                let contract_binding = slot
                    .contract_binding
                    .clone()
                    .ok_or_else(|| RuntimeError::Internal("missing AuthorizationBinding".into()))?;
                let approval_binding = slot
                    .approval_binding
                    .ok_or_else(|| RuntimeError::Internal("missing ApprovalBinding".into()))?;

                let live_binding_snapshot = AuthorizationBinding {
                    finalized_op_digest: canonical_op_content_digest(
                        &tool_name,
                        &slot.spec.arguments_json,
                    ),
                    lease_epoch: live.lease_epoch,
                    policy_epoch: live.policy_epoch,
                    capability_epoch: live.capability_epoch,
                    ..contract_binding.clone()
                };
                let live_ctx = approval_context_from_binding(
                    &live_binding_snapshot,
                    slot.resolved_path.as_deref(),
                );

                let epoch_check = self.epochs.validate(
                    self.writer_lease_epoch,
                    contract_binding.policy_epoch,
                    contract_binding.capability_epoch,
                );
                let binding_check = approval_binding.revalidate(&live_ctx);

                let rejection = match (&epoch_check, &binding_check) {
                    (Err(error), _) => {
                        Some(format!("broker pre-I/O rejected stale epoch: {error}"))
                    }
                    (Ok(()), Err(error)) => Some(format!(
                        "broker pre-I/O approval revalidation failed: {error:?}"
                    )),
                    (Ok(()), Ok(())) => None,
                };

                if let Some(reason) = rejection {
                    // Authoritative pre-I/O rejection: `DispatchCommitted -> Denied` (`ProvenNotStarted`)!
                    if epoch_check.is_err() {
                        broker_stale_epoch_rejections += 1;
                    }
                    if binding_check.is_err() {
                        approval_invalidations += 1;
                    }
                    batch.reject_post_commit_call(
                        b_idx,
                        NonExecutionProof::ProvenNotStarted,
                        non_empty_error_payload(409, "broker_pre_io_rejected", &reason),
                    )?;
                    slot.final_outcome = Some(ToolOutcome::Denied {
                        reason,
                        hard_denial: false,
                    });
                    scheduler.complete_op(s_idx)?;
                    self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Denied);
                    continue;
                }

                // Transition `DispatchCommitted -> Dispatched` and record in SQLite BEFORE spawning I/O.
                batch.begin_dispatch_call(b_idx)?;
                let dispatched_entry = self.make_journal_entry(
                    turn_id,
                    Some(eid),
                    Some(lcid),
                    EffectLifecycleState::Dispatched,
                    json!({
                        "kind": "tool_dispatched",
                        "batch_id": batch_id.as_u64(),
                        "tool_name": tool_name,
                    }),
                )?;
                let fence = self.storage_fence();
                let new_rev = self
                    .store
                    .append_journal_entry(&fence, dispatched_entry)
                    .await?;
                self.observed_rev = new_rev;
                self.emit_tool_status(turn_id, lcid, &tool_name, EffectLifecycleState::Dispatched);

                if self.crash_hook == Some(CrashFaultPoint::AfterToolDispatchedBeforeOutcome) {
                    return Err(RuntimeError::CrashInjected(
                        CrashFaultPoint::AfterToolDispatchedBeforeOutcome,
                    ));
                }

                // Spawn external tool execution outside the serialized reducer!
                let registered = slot
                    .registered
                    .clone()
                    .ok_or_else(|| RuntimeError::Internal("missing RegisteredTool".into()))?;
                let invocation = ToolInvocation {
                    logical_call_id: lcid,
                    tool_id: tool_name,
                    arguments_json: slot.spec.arguments_json.clone(),
                    session_id: self.session_id,
                    branch_id: self.branch_id,
                    turn_id,
                    binding: Some(contract_binding),
                    granted_capabilities: slot.granted_capabilities.clone(),
                };
                let host_caps = Arc::clone(&self.host_caps);
                let event_tx = self.event_tx.clone();
                let progress_redactor = self.redactor.clone();
                let tool_cancel = cancel.clone();

                join_set.spawn(async move {
                    let result = match registered.backend {
                        ToolBackend::TrustedStatic(tool) => {
                            let sink = Arc::new(BroadcastProgressSink {
                                event_tx,
                                redactor: progress_redactor,
                            });
                            let ctx = ToolExecutionContext {
                                host_caps,
                                progress: ProgressReporter::new(lcid, sink),
                                cancel: tool_cancel,
                            };
                            tool.execute(invocation, ctx).await
                        }
                        ToolBackend::ConfinedRpc(handle) => {
                            handle
                                .invoke_tool_with_events_redacted_cancellable(
                                    invocation,
                                    Some(&event_tx),
                                    progress_redactor.as_ref(),
                                    tool_cancel,
                                )
                                .await
                        }
                        ToolBackend::ConfinedWasm(wasm_tool) => {
                            let sink = Arc::new(BroadcastProgressSink {
                                event_tx,
                                redactor: progress_redactor,
                            });
                            let ctx = ToolExecutionContext {
                                host_caps,
                                progress: ProgressReporter::new(lcid, sink),
                                cancel: tool_cancel,
                            };
                            wasm_tool.execute(invocation, ctx).await
                        }
                    };
                    (s_idx, b_idx, result)
                });
            }

            // Flush any newly-ready pre-I/O rejections inside verified kernel.
            let _ = batch.flush_canonical_publications();

            // Wait for the next concurrently running task (completions may arrive in ANY order!).
            if let Some(joined) = join_set.join_next().await {
                let (s_idx, b_idx, exec_res) = match joined {
                    Ok(tuple) => tuple,
                    Err(join_err) => {
                        return Err(RuntimeError::Internal(format!(
                            "tool worker task panicked or aborted: {join_err}"
                        )));
                    }
                };

                scheduler.complete_op(s_idx)?;
                let slot = slots.get_mut(b_idx).ok_or_else(missing_batch_slot)?;
                let lcid = slot.spec.logical_call_id;
                let tool_name = slot.spec.tool_name.clone();

                match exec_res {
                    Ok(mut output) => {
                        output.content_blocks = self.redact_content_blocks(output.content_blocks);
                        output.details_json = self.redact_json_value(output.details_json);
                        let out_digest = content_digest_from_json(&json!({
                            "content_blocks": output.content_blocks,
                            "details_json": output.details_json,
                            "is_error": output.is_error,
                        }));
                        batch.complete_call(b_idx, digest256_from_content_digest(&out_digest))?;
                        slot.final_outcome = Some(ToolOutcome::Completed { output });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Completed,
                        );
                    }
                    Err(SdkError::TimedOut(msg)) => {
                        // `M19`: Execution timeout after `Dispatched` -> conservatively `OutcomeUnknown`!
                        let msg = self.redact_str(&msg);
                        batch.recover_uncertain_call(
                            b_idx,
                            non_empty_error_payload(504, "tool_execution_timed_out", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::OutcomeUnknown {
                            reason: msg,
                            last_observed_state: EffectLifecycleState::Dispatched,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::OutcomeUnknown,
                        );
                    }
                    Err(SdkError::Wire(
                        err @ (WireError::ConnectionClosed(_)
                        | WireError::UnexpectedEof
                        | WireError::Io(_)
                        | WireError::WriteDeadlineExceeded
                        | WireError::InvocationDeadlineExceeded { .. }
                        | WireError::CallbackDeadlineExceeded { .. }
                        | WireError::CancelDeadlineExceeded { .. }
                        | WireError::ControlQueueBackpressure
                        | WireError::Overload(_)
                        | WireError::FlowControlViolation { .. }),
                    )) => {
                        // Mid-flight crash/disconnect/deadline/forced-teardown -> conservatively `OutcomeUnknown` (Scenario 3/8)!
                        let msg = self.redact_str(&err.to_string());
                        batch.recover_uncertain_call(
                            b_idx,
                            non_empty_error_payload(503, "plugin_outcome_unknown", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::OutcomeUnknown {
                            reason: msg,
                            last_observed_state: EffectLifecycleState::Dispatched,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::OutcomeUnknown,
                        );
                    }
                    Err(SdkError::Cancelled(msg)) => {
                        // `M20`: Without verifiable non-execution proof after `Dispatched` ->
                        // verified `resolve_cancel_ack_call(NoNonExecutionProof)` -> `OutcomeUnknown` (`B1` rule 4)!
                        let msg = self.redact_str(&msg);
                        let _ = batch.resolve_cancel_ack_call(
                            b_idx,
                            NonExecutionProof::NoNonExecutionProof,
                            non_empty_error_payload(499, "cancelled_outcome_unknown", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::OutcomeUnknown {
                            reason: msg,
                            last_observed_state: EffectLifecycleState::Dispatched,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::OutcomeUnknown,
                        );
                    }
                    Err(SdkError::CapabilityDenied(msg)) => {
                        let msg = self.redact_str(&msg);
                        batch.fail_dispatched_call(
                            b_idx,
                            non_empty_error_payload(403, "capability_denied", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Failed {
                            error_code: "capability_denied".to_owned(),
                            message: msg,
                            retryable: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Failed,
                        );
                    }
                    Err(SdkError::StaleEpoch(msg)) => {
                        broker_stale_epoch_rejections += 1;
                        let msg = self.redact_str(&msg);
                        batch.fail_dispatched_call(
                            b_idx,
                            non_empty_error_payload(409, "stale_epoch", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Failed {
                            error_code: "stale_epoch".to_owned(),
                            message: msg,
                            retryable: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Failed,
                        );
                    }
                    Err(other) => {
                        let msg = self.redact_str(&other.to_string());
                        batch.fail_dispatched_call(
                            b_idx,
                            non_empty_error_payload(500, "tool_execution_failed", &msg),
                        )?;
                        slot.final_outcome = Some(ToolOutcome::Failed {
                            error_code: "tool_execution_failed".to_owned(),
                            message: msg,
                            retryable: false,
                        });
                        self.emit_tool_status(
                            turn_id,
                            lcid,
                            &tool_name,
                            EffectLifecycleState::Failed,
                        );
                    }
                }

                // Flush canonical publications strictly in call order `0..n` (Scenario 1)!
                let _ = batch.flush_canonical_publications();
            }
        }

        // Final flush ensures all remaining calls (including all-denied batches) are Recorded!
        let _ = batch.flush_canonical_publications();
        debug_assert!(
            batch.is_batch_complete(),
            "all host-owned calls must reach Recorded before canonical commit"
        );

        // Verify at-most-once late-evidence disposition on every recorded call (`B1` rule 5).
        for call in batch.calls() {
            if call.requires_host_response() {
                let disp = call.observe_late_evidence(oms_kernel::Digest256::zero())?;
                debug_assert_eq!(disp, LateEvidenceDisposition::JournalOnlyIgnored);
            }
        }

        // 5. Build ALL terminal tool journal entries (each carrying full reconstructible
        //    redacted `ToolOutcome` JSON!) + Assistant tool-call `CanonicalMessage` + ordered
        //    Tool-result `CanonicalMessage` + ONLY exact `adopted_injection_ids` + BOTH messages'
        //    `RetentionRecord`s + updated `id_counters` and commit in ONE SINGLE atomic
        //    `commit_grouped_exchange_atomic(...)` transaction (`C1`, `H12`, `H13`)!
        let mut terminal_journal_entries: Vec<JournalEntry> = Vec::with_capacity(slots.len() + 2);
        for (slot, call) in slots.iter().zip(batch.calls()) {
            if slot.needs_terminal_journal {
                let redacted_outcome =
                    self.redact_tool_outcome(slot.final_outcome.clone().unwrap_or_else(|| {
                        ToolOutcome::OutcomeUnknown {
                            reason: "missing runtime outcome for recorded kernel effect".to_owned(),
                            last_observed_state: EffectLifecycleState::Recorded,
                        }
                    }));
                let terminal_state = match &redacted_outcome {
                    ToolOutcome::Completed { .. } => EffectLifecycleState::Completed,
                    ToolOutcome::Failed { .. } => EffectLifecycleState::Failed,
                    ToolOutcome::Denied { .. } => EffectLifecycleState::Denied,
                    ToolOutcome::Cancelled { .. } => EffectLifecycleState::Cancelled,
                    ToolOutcome::OutcomeUnknown { .. } => EffectLifecycleState::OutcomeUnknown,
                };
                let term_entry = self.make_journal_entry(
                    turn_id,
                    Some(slot.effect_id),
                    Some(slot.spec.logical_call_id),
                    terminal_state,
                    json!({
                        "kind": "tool_terminal",
                        "batch_id": batch_id.as_u64(),
                        "tool_name": slot.spec.tool_name,
                        "state": terminal_state,
                        "kernel_state": from_kernel_effect_state(call.state),
                        "outcome": &redacted_outcome,
                    }),
                )?;
                terminal_journal_entries.push(term_entry);
            }
        }

        // Build ordered Assistant `CanonicalMessage` (with kernel-assigned `LogicalCallId`s).
        let mut assistant_blocks = Vec::new();
        let mut tool_call_cursor = 0usize;
        let mut saw_tool_call_blocks = false;
        for block in &turn_result.assistant_content {
            match block {
                ContentBlock::ToolCall(_) => {
                    saw_tool_call_blocks = true;
                    if let Some(slot) = slots.get(tool_call_cursor) {
                        assistant_blocks.push(ContentBlock::ToolCall(slot.spec.clone()));
                        tool_call_cursor += 1;
                    }
                }
                other => {
                    assistant_blocks.push(other.clone());
                }
            }
        }
        if !saw_tool_call_blocks {
            for slot in &slots {
                assistant_blocks.push(ContentBlock::ToolCall(slot.spec.clone()));
            }
        }
        let assistant_blocks = self.redact_content_blocks(assistant_blocks);

        // Adopt ONLY this turn's exact acknowledged contributions in kernel records (`H12`).
        let mut adopted_receipts_for_msg: Vec<InjectionReceipt> =
            Vec::with_capacity(active_frozen_contributions.len());
        let mut adopted_injection_ids: Vec<String> =
            Vec::with_capacity(active_frozen_contributions.len());
        for (receipt, k_rec) in active_frozen_contributions.iter_mut() {
            k_rec.adopt_canonically()?;
            let mut adopted = receipt.clone();
            adopted.delivery_state = DeliveryState::CanonicallyAdopted;
            adopted_injection_ids.push(adopted.injection_id.clone());
            adopted_receipts_for_msg.push(adopted);
        }

        let assistant_entry_id = self.allocate_entry_id()?;
        let assistant_msg = CanonicalMessage {
            entry_id: assistant_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id,
            role: MessageRole::Assistant,
            content: assistant_blocks,
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: adopted_receipts_for_msg.clone(),
        };
        let assistant_retention =
            self.build_retention_records(assistant_entry_id, &assistant_msg)?;
        let assistant_journal = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "assistant_tool_call_turn_recorded",
                "provider_effect_id": provider_effect_id.as_u64(),
                "run_id": run_id.as_u64(),
                "entry_id": assistant_entry_id,
                "batch_id": batch_id.as_u64(),
                "middleware_injection_ids": current_turn_middleware_ids,
            }),
        )?;

        // Build ToolResultBlocks strictly in `batch.published_outcomes()` canonical order!
        let mut ordered_results: Vec<ToolResultBlock> =
            Vec::with_capacity(batch.published_outcomes().len());
        let mut tool_content_blocks: Vec<ContentBlock> =
            Vec::with_capacity(batch.published_outcomes().len());

        for published in batch.published_outcomes() {
            let slot = slots
                .get(published.canonical_index)
                .ok_or_else(missing_batch_slot)?;
            let outcome =
                self.redact_tool_outcome(slot.final_outcome.clone().unwrap_or_else(|| {
                    ToolOutcome::OutcomeUnknown {
                        reason: "missing runtime outcome for recorded kernel effect".to_owned(),
                        last_observed_state: EffectLifecycleState::Recorded,
                    }
                }));
            let block = ToolResultBlock {
                logical_call_id: from_kernel_logical_call_id(published.logical_call_id),
                provider_call_id: slot.spec.provider_call_id.clone(),
                provider_item_id: slot.spec.provider_item_id.clone(),
                tool_name: slot.spec.tool_name.clone(),
                outcome,
            };
            tool_content_blocks.push(ContentBlock::ToolResult(block.clone()));
            ordered_results.push(block);
        }

        let tool_entry_id = self.allocate_entry_id()?;
        let tool_msg = CanonicalMessage {
            entry_id: tool_entry_id,
            parent_entry_id: Some(assistant_entry_id),
            turn_id,
            role: MessageRole::Tool,
            content: tool_content_blocks,
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let tool_retention = self.build_retention_records(tool_entry_id, &tool_msg)?;
        let batch_journal = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "tool_batch_recorded",
                "provider_effect_id": provider_effect_id.as_u64(),
                "run_id": run_id.as_u64(),
                "batch_id": batch_id.as_u64(),
                "entry_id": tool_entry_id,
                "published_count": ordered_results.len(),
            }),
        )?;

        terminal_journal_entries.push(assistant_journal);
        terminal_journal_entries.push(batch_journal);

        let mut combined_retention = assistant_retention;
        combined_retention.extend(tool_retention);

        let grouped_commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries,
            canonical_messages: vec![assistant_msg.clone(), tool_msg.clone()],
            adopted_injection_ids,
            retention_records: combined_retention,
            continuation_update: Some(turn_result.continuation.clone()),
            id_counters: Some(self.current_id_counters()),
        };

        // ONE SINGLE atomic SQLite transaction committing terminal tool journals, both canonical
        // messages + their scoped blobs, exact adopted receipts, retention outbox, continuation,
        // and monotonic ID counters (`C1`, `H9`, `H12`, `H13`)!
        let new_rev = self
            .commit_grouped_exchange_atomic_async(grouped_commit)
            .await?;

        self.observed_rev = new_rev;
        self.last_entry_id = Some(tool_entry_id);
        self.continuation.clone_from(&turn_result.continuation);
        all_frozen_receipts.extend(adopted_receipts_for_msg);
        active_frozen_contributions.clear();
        self.push_transcript_message(assistant_msg.clone());
        self.push_transcript_message(tool_msg);

        // Emit final public `EngineEvent::ToolCallFinished` completion events ONLY AFTER
        // storage accepts the atomic grouped transaction (`C1`, `M22`)!
        let mut published_emitted_count: usize = 0;
        self.emit_newly_published_events(turn_id, &batch, &slots, &mut published_emitted_count);

        for block in &assistant_msg.content {
            match block {
                ContentBlock::Reasoning { text, .. } if !text.is_empty() => {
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
                ContentBlock::ToolCall(spec) => {
                    self.emit_trajectory_event(
                        Some(turn_id),
                        "tool_call",
                        json!({
                            "role": "assistant",
                            "entry_id": assistant_entry_id,
                            "logical_call_id": spec.logical_call_id.as_u64(),
                            "tool_name": spec.tool_name,
                            "arguments": spec.arguments_json,
                            "providerItemId": spec.provider_item_id.as_ref().map(oms_contracts::ProviderItemId::as_str),
                        }),
                    )
                    .await;
                }
                _ => {}
            }
        }
        for block in &ordered_results {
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
                Some(turn_id),
                "tool_result",
                json!({
                    "role": "tool",
                    "entry_id": tool_entry_id,
                    "logical_call_id": block.logical_call_id.as_u64(),
                    "tool_name": block.tool_name,
                    "text": summary_text,
                    "outcome": block.outcome,
                    "providerItemId": block.provider_item_id.as_ref().map(oms_contracts::ProviderItemId::as_str),
                }),
            )
            .await;
        }

        // Best-effort destination-routed delivery of enqueued retention records.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the batch is already committed, and undelivered records stay pending in the outbox"
        )]
        let _ = self.drain_pending_retention().await;

        Ok(BatchExecutionOutcome {
            ordered_results,
            approval_invalidations,
            broker_stale_epoch_rejections,
        })
    }

    /// Emit `EngineEvent::ToolCallFinished` strictly for newly published canonical outcomes
    /// by indexing `&[BatchCallSlot]` directly with zero quadratic cloning (`M22`).
    fn emit_newly_published_events(
        &self,
        turn_id: TurnId,
        batch: &TurnBatch,
        slots: &[BatchCallSlot],
        emitted_count: &mut usize,
    ) {
        for item in batch.published_outcomes().iter().skip(*emitted_count) {
            #[expect(
                clippy::indexing_slicing,
                reason = "canonical_index is an index into the kernel batch, which has one call per slot"
            )]
            let slot = &slots[item.canonical_index];
            let outcome =
                self.redact_tool_outcome(slot.final_outcome.clone().unwrap_or_else(|| {
                    ToolOutcome::OutcomeUnknown {
                        reason: "outcome unavailable at publication".to_owned(),
                        last_observed_state: EffectLifecycleState::Recorded,
                    }
                }));
            let result = ToolResultBlock {
                logical_call_id: from_kernel_logical_call_id(item.logical_call_id),
                provider_call_id: slot.spec.provider_call_id.clone(),
                provider_item_id: slot.spec.provider_item_id.clone(),
                tool_name: slot.spec.tool_name.clone(),
                outcome,
            };
            publish_event(
                &self.event_tx,
                EngineEvent::ToolCallFinished {
                    session_id: self.session_id,
                    turn_id,
                    result,
                },
            );
            *emitted_count += 1;
        }
    }
}

fn missing_batch_slot() -> RuntimeError {
    RuntimeError::Internal("missing batch slot for kernel call".to_owned())
}
