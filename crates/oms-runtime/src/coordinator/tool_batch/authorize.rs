//! Second step: decide each prepared call and bind the approval to it (RFC-0001 §4.3).

use oms_contracts::{
    ApprovalDecision, ApprovalRequest, AuthorizationBinding, EffectLifecycleState, EngineEvent,
    ExecutionContextScope, MiddlewareProposal, ToolCallSpec, ToolInvocation, ToolOutcome, TurnId,
};
use oms_kernel::{
    ApprovalBinding, ApprovalChannel, ApprovalMode, DenyReason, KernelError, PolicyDecision,
};
use oms_sdk::CancelSignal;
use serde_json::Value;

use super::{AuthorizedCall, ToolBatch, prepare::PreparedCall, record::Refusal};
use crate::{
    coordinator::{
        approval::{ResolvedCall, prompt_severity},
        events::publish_event,
        session::SessionCoordinator,
        session_approvals::{compute_capability_fingerprint, is_call_cacheable_for_session},
    },
    error::RuntimeError,
    kernel_bridge::{
        approval_context_from_binding, canonical_op_content_digest, canonical_op_digest,
        to_kernel_logical_call_id, to_kernel_scheduling_class, validate_json_schema,
    },
    tool_host::RegisteredTool,
};

/// Which of the two approvals of a call the user is asked for.
#[derive(Debug, Clone, Copy)]
enum ApprovalRound {
    First,
    /// Middleware changed the arguments after the first approval.
    AfterRewrite,
}

impl SessionCoordinator {
    /// `Prepared -> Authorized | Denied | Cancelled`. An authorized call is queued in the verified
    /// `FrontierScheduler`. A cancellation of the turn withdraws an open approval prompt.
    pub(super) async fn authorize_call(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
        prepared: PreparedCall,
        mut cancel: CancelSignal,
    ) -> Result<(), RuntimeError> {
        let mut invalidations = 0;
        let spec = &batch.slot(slot_idx)?.spec;
        let decision = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            decision = self.decide_call(batch.turn_id, spec, prepared, &mut invalidations) => {
                Some(decision)
            }
        };
        batch.approval_invalidations += invalidations;
        let (authorized, arguments) = match decision {
            Some(Ok(decided)) => decided,
            Some(Err(refusal)) => return self.refuse_prepared(batch, slot_idx, refusal).await,
            None => return self.cancel_prepared(batch, slot_idx).await,
        };

        batch.kernel.authorize_call(slot_idx)?;
        let turn_id = batch.turn_id;
        let scheduling_class =
            to_kernel_scheduling_class(authorized.registered.descriptor.scheduling_class);
        let slot = batch.slot_mut(slot_idx)?;
        let logical_call_id = slot.spec.logical_call_id;
        slot.footprint = authorized.registered.call_footprint(&arguments);
        slot.spec.arguments_json = arguments;
        slot.authorized = Some(authorized);
        self.emit_tool_status(
            turn_id,
            logical_call_id,
            &slot.spec.tool_name,
            EffectLifecycleState::Authorized,
        );
        batch
            .scheduler
            .enqueue(to_kernel_logical_call_id(logical_call_id), scheduling_class)?;
        batch.queue.push(slot_idx);
        Ok(())
    }

    /// `Proposed -> Cancelled`, for a call that nobody looked at before the turn was cancelled.
    pub(super) async fn cancel_proposed(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
    ) -> Result<(), RuntimeError> {
        let spec = &batch.slot(slot_idx)?.spec;
        let op_digest = canonical_op_digest(&spec.tool_name, &spec.arguments_json);
        batch.kernel.prepare_call(slot_idx, op_digest)?;
        self.cancel_prepared(batch, slot_idx).await
    }

    /// `Prepared -> Cancelled`. The kernel reaches that state only through `Authorized`. The call
    /// is not queued in between, so it cannot run.
    async fn cancel_prepared(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
    ) -> Result<(), RuntimeError> {
        batch.kernel.authorize_call(slot_idx)?;
        batch.kernel.cancel_before_commit_call(slot_idx)?;
        let outcome = ToolOutcome::Cancelled {
            reason: "turn cancelled before this call was approved".to_owned(),
            non_execution_proven: true,
        };
        self.end_call_that_never_ran(batch, slot_idx, outcome).await
    }

    /// Decide a call and return what it was approved for with its final arguments.
    async fn decide_call(
        &self,
        turn_id: TurnId,
        spec: &ToolCallSpec,
        prepared: PreparedCall,
        invalidations: &mut usize,
    ) -> Result<(AuthorizedCall, Value), Refusal> {
        let PreparedCall {
            registered,
            arguments,
            op_digest,
            call,
        } = prepared;

        self.check_grants(&registered)?;
        let live = self.epochs.current();
        let binding = AuthorizationBinding {
            module_digest: registered.module_digest.clone(),
            tool_id: spec.tool_name.clone(),
            finalized_op_digest: op_digest,
            resolved_resource_ids: call.handles.clone(),
            logical_call_id: spec.logical_call_id,
            session_id: self.session_id,
            branch_id: self.branch_id,
            lease_epoch: self.writer_lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        };

        let mut pending_cache_fingerprint: Option<String> = None;

        let approval =
            match self.evaluate_call_policy(&spec.tool_name, &registered, &call, &arguments) {
                PolicyDecision::Deny { reason } => {
                    return Err(policy_refusal(&spec.tool_name, &registered, &call, reason));
                }
                // The policy that allows the call is trusted host configuration, so its binding is
                // minted like that of a trusted approval.
                PolicyDecision::Allow => ApprovalBinding::mint(
                    ApprovalChannel::TrustedApprovalUi,
                    approval_context_from_binding(&binding, call.path.as_deref()),
                )
                .map_err(untrusted_channel)?,
                PolicyDecision::Prompt { cacheable, .. } => {
                    // PromptAll and high-risk / effectful capabilities MUST NEVER be cached (R13/R16).
                    let allow_session_cache = cacheable
                        && self.approval_policy.mode != ApprovalMode::PromptAll
                        && is_call_cacheable_for_session(&registered, &call);
                    let fingerprint = compute_capability_fingerprint(
                        &spec.tool_name,
                        &registered.module_digest,
                        &call.capabilities,
                        &call.handles,
                        call.path.as_deref(),
                        &arguments,
                    );
                    if allow_session_cache
                        && live.lease_epoch == self.writer_lease_epoch
                        && self.session_approvals.is_approved_for_session(
                            self.session_id,
                            self.branch_id,
                            &fingerprint,
                            live.lease_epoch,
                            live.policy_epoch,
                            live.capability_epoch,
                        )
                    {
                        ApprovalBinding::mint(
                            self.approval_policy.channel_kind,
                            approval_context_from_binding(&binding, call.path.as_deref()),
                        )
                        .map_err(untrusted_channel)?
                    } else {
                        let request = self.approval_request(
                            ApprovalRound::First,
                            turn_id,
                            &registered,
                            &call,
                            &binding,
                            &arguments,
                        );
                        let (approval, approved_scope) = self
                            .ask_user(request, call.path.as_deref(), invalidations)
                            .await?;
                        let scope_authorizes_session =
                            approved_scope.as_ref().is_some_and(|scope| {
                                *scope
                                    == ExecutionContextScope::Session {
                                        session_id: self.session_id,
                                        branch_id: self.branch_id,
                                    }
                                    || *scope == self.context_scope
                            });
                        if allow_session_cache && scope_authorizes_session {
                            pending_cache_fingerprint = Some(fingerprint);
                        }
                        approval
                    }
                }
            };

        let authorized = AuthorizedCall {
            registered,
            approval,
            binding,
            call,
        };
        let rewrite = self
            .post_approval_rewrite(turn_id, &authorized, &arguments)
            .await?;
        if let Some((rewritten, reason)) = rewrite {
            self.reauthorize_rewrite(turn_id, authorized, rewritten, &reason, invalidations)
                .await
        } else {
            // Only cache after post-approval middleware accepts the call unchanged AND live epochs
            // still match the coordinator's active lease so a middleware denial, rewrite, or lease
            // takeover can never poison `SessionApprovalMemory`.
            if let Some(fingerprint) = pending_cache_fingerprint {
                let post_live = self.epochs.current();
                if post_live == live && post_live.lease_epoch == self.writer_lease_epoch {
                    if let Err(error) = self.session_approvals.remember_session_approval(
                        self.session_id,
                        self.branch_id,
                        fingerprint,
                        post_live.lease_epoch,
                        post_live.policy_epoch,
                        post_live.capability_epoch,
                    ) {
                        publish_event(
                            &self.event_tx,
                            EngineEvent::Warning {
                                code: "SESSION_APPROVAL_CACHE_SKIPPED".to_owned(),
                                message: self.redact_str(&error.to_string()),
                            },
                        );
                    }
                }
            }
            Ok((authorized, arguments))
        }
    }

    /// Read the live epochs again and check that the grant of the module is still valid.
    pub(super) fn check_grants(&self, registered: &RegisteredTool) -> Result<(), Refusal> {
        self.tools
            .refresh_epochs(&self.epochs)
            .and_then(|()| match &registered.grant {
                Some(grant) => grant.revalidate(),
                None => Ok(()),
            })
            .map_err(|error| Refusal::soft("grant_check_failed", error.to_string()))
    }

    fn approval_request(
        &self,
        round: ApprovalRound,
        turn_id: TurnId,
        registered: &RegisteredTool,
        call: &ResolvedCall,
        binding: &AuthorizationBinding,
        arguments: &Value,
    ) -> ApprovalRequest {
        let tool_name = &binding.tool_id;
        let call_number = binding.logical_call_id.as_u64();
        let (id_prefix, title) = match round {
            ApprovalRound::First => (
                "appr",
                format!("Approve tool `{tool_name}` (call {call_number})"),
            ),
            ApprovalRound::AfterRewrite => (
                "reappr",
                format!("Re-approve mutated arguments for tool `{tool_name}` (call {call_number})"),
            ),
        };
        ApprovalRequest {
            approval_id: format!(
                "{id_prefix}:{}:{}:{call_number}",
                self.session_id.as_u64(),
                turn_id.as_u64()
            ),
            severity: prompt_severity(registered, call),
            summary: self.approval_summary(&title, &call.capabilities, arguments),
            requested_capabilities: call.capabilities.clone(),
            binding: binding.clone(),
            speculation_class: registered.descriptor.speculation_class,
        }
    }

    /// Ask over the trusted approval channel and bind the answer to exactly what was asked.
    ///
    /// Returns `(binding, approved_scope)` where `approved_scope` is `Some(scope)` only when the
    /// operator explicitly chose `ApprovalDecision::ApprovedForScope` (`S`).
    async fn ask_user(
        &self,
        request: ApprovalRequest,
        path: Option<&str>,
        invalidations: &mut usize,
    ) -> Result<(ApprovalBinding, Option<ExecutionContextScope>), Refusal> {
        let requested = approval_context_from_binding(&request.binding, path);
        let decision = self
            .approval_channel
            .request_approval(request)
            .await
            .map_err(|error| {
                Refusal::soft(
                    "approval_channel_error",
                    format!("the approval channel failed: {error}"),
                )
            })?;
        let (approved, approved_scope) = match decision {
            ApprovalDecision::Denied {
                reason,
                hard_denial,
                ..
            } => return Err(Refusal::new("user_denied", reason, hard_denial)),
            ApprovalDecision::ApprovedOnce { binding, .. } => (binding, None),
            ApprovalDecision::ApprovedForScope { binding, scope, .. } => (binding, Some(scope)),
        };
        let approval = ApprovalBinding::mint(
            self.approval_policy.channel_kind,
            approval_context_from_binding(&approved, path),
        )
        .map_err(untrusted_channel)?;
        if approval.revalidate(&requested).is_err() {
            *invalidations += 1;
            return Err(Refusal::soft(
                "approval_invalidated",
                "approval binding returned by channel does not match finalized invocation context (KernelError::ApprovalInvalidated)"
                    .to_owned(),
            ));
        }
        Ok((approval, approved_scope))
    }

    /// Run the post-approval middlewares and return the arguments that they changed, with the
    /// reason (`ApprovalBinding::revalidate`, Scenario 5).
    async fn post_approval_rewrite(
        &self,
        turn_id: TurnId,
        authorized: &AuthorizedCall,
        arguments: &Value,
    ) -> Result<Option<(Value, String)>, Refusal> {
        if self.post_approval_middlewares.is_empty() {
            return Ok(None);
        }
        let mut approved = ToolInvocation {
            logical_call_id: authorized.binding.logical_call_id,
            tool_id: authorized.binding.tool_id.clone(),
            arguments_json: arguments.clone(),
            session_id: self.session_id,
            branch_id: self.branch_id,
            turn_id,
            binding: Some(authorized.binding.clone()),
            granted_capabilities: authorized.call.capabilities.clone(),
        };
        let mut rewrite_reason = None;
        for middleware in &self.post_approval_middlewares {
            let proposal = middleware
                .before_tool_authorize(&approved)
                .await
                .map_err(|error| {
                    Refusal::soft(
                        "middleware_failed",
                        format!(
                            "middleware `{}` could not check the approved call: {error}",
                            middleware.middleware_id()
                        ),
                    )
                })?;
            match proposal {
                MiddlewareProposal::AllowUnchanged | MiddlewareProposal::ContributePrompt(_) => {}
                MiddlewareProposal::RewriteToolArguments {
                    new_arguments_json,
                    reason,
                } => {
                    approved.arguments_json = new_arguments_json;
                    rewrite_reason = Some(reason);
                }
                MiddlewareProposal::DenyEffect {
                    reason,
                    hard_denial,
                } => {
                    return Err(Refusal::new(
                        "post_approval_middleware_denied",
                        reason,
                        hard_denial,
                    ));
                }
            }
        }
        Ok(rewrite_reason.map(|reason| (approved.arguments_json, reason)))
    }

    /// Handle arguments that middleware rewrote after the approval.
    ///
    /// Verified kernel revalidation MUST reject with `ApprovalInvalidated` whenever the arguments
    /// or epochs changed after approval (RFC-0001 B5 / Scenario 5). The call then needs a fresh
    /// approval, or is denied if the policy does not allow asking again.
    async fn reauthorize_rewrite(
        &self,
        turn_id: TurnId,
        authorized: AuthorizedCall,
        arguments: Value,
        rewrite_reason: &str,
        invalidations: &mut usize,
    ) -> Result<(AuthorizedCall, Value), Refusal> {
        let live = self.epochs.current();
        let mut binding = AuthorizationBinding {
            finalized_op_digest: canonical_op_content_digest(
                &authorized.binding.tool_id,
                &arguments,
            ),
            lease_epoch: self.writer_lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
            ..authorized.binding.clone()
        };
        let rewritten_context =
            approval_context_from_binding(&binding, authorized.call.path.as_deref());
        if authorized.approval.revalidate(&rewritten_context).is_ok() {
            // The rewrite kept the operation as it was approved.
            return Ok((authorized, arguments));
        }

        *invalidations += 1;
        let tool_name = binding.tool_id.clone();
        let warning = self.redact_str(&format!(
            "approval invalidated for tool `{tool_name}` (call {}): arguments mutated after approval ({rewrite_reason})",
            binding.logical_call_id.as_u64()
        ));
        publish_event(
            &self.event_tx,
            EngineEvent::Warning {
                code: "approval_invalidated".to_owned(),
                message: warning.clone(),
            },
        );
        if !self.approval_policy.reauthorize_on_invalidation {
            return Err(Refusal::soft("approval_invalidated", warning));
        }

        // Re-validate schema, re-check capabilities, and require fresh approval on
        // TrustedApprovalChannel!
        let registered = authorized.registered;
        validate_json_schema(&registered.descriptor.input_schema_json, &arguments).map_err(
            |error| {
                Refusal::soft(
                    "schema_validation_failed",
                    format!("post-approval rewritten arguments failed schema validation: {error}"),
                )
            },
        )?;
        let required = registered.call_capabilities(&arguments).map_err(|error| {
            Refusal::soft(
                "invalid_arguments",
                format!("post-approval rewritten arguments are invalid: {error}"),
            )
        })?;
        let call = ResolvedCall::new(required, registered.grant.as_deref(), &arguments);
        binding.resolved_resource_ids.clone_from(&call.handles);
        if let PolicyDecision::Deny { reason } =
            self.evaluate_call_policy(&tool_name, &registered, &call, &arguments)
        {
            return Err(policy_refusal(&tool_name, &registered, &call, reason));
        }
        let request = self.approval_request(
            ApprovalRound::AfterRewrite,
            turn_id,
            &registered,
            &call,
            &binding,
            &arguments,
        );
        let (approval, _approved_for_scope) = self
            .ask_user(request, call.path.as_deref(), invalidations)
            .await?;
        Ok((
            AuthorizedCall {
                registered,
                approval,
                binding,
                call,
            },
            arguments,
        ))
    }
}

fn policy_refusal(
    tool_name: &str,
    registered: &RegisteredTool,
    call: &ResolvedCall,
    reason: DenyReason,
) -> Refusal {
    match reason {
        DenyReason::ToolDeny => Refusal::hard(
            "policy_denied",
            format!("tool `{tool_name}` denied by hard tool policy"),
        ),
        DenyReason::UserDeny => Refusal::hard(
            "policy_denied",
            format!("tool `{tool_name}` denied by hard user policy"),
        ),
        DenyReason::CapabilityDenied => {
            let mut text = format!(
                "capability denied for tool `{tool_name}`: requested capabilities exceed G_effective"
            );
            let exceeds_grant = registered.grant.as_ref().is_some_and(|grant| {
                call.capabilities
                    .iter()
                    .any(|capability| grant.limit(capability).is_none())
            });
            if exceeds_grant {
                text.push_str(" (the host grant of its module does not cover this call)");
            }
            Refusal::soft("policy_denied", text)
        }
    }
}

fn untrusted_channel(error: KernelError) -> Refusal {
    match error {
        KernelError::UntrustedApprovalChannel => Refusal::hard(
            "untrusted_approval_channel",
            "approval rejected: channel is not TrustedApprovalUi (KernelError::UntrustedApprovalChannel)"
                .to_owned(),
        ),
        other => Refusal::hard(
            "approval_rejected",
            format!("the approval could not be bound to the call: {other:?}"),
        ),
    }
}
