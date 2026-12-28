//! First step: identify the calls and resolve what each one touches, without external I/O.

use oms_contracts::{
    ContentDigest, EffectId, EffectLifecycleState, EngineEvent, ExecutionOwner, MiddlewareProposal,
    ProviderTurnResult, ToolInvocation, ToolOutcome, TurnId,
};
use oms_kernel::{CallProposal, FrontierScheduler, TurnBatch};
use serde_json::Value;

use super::{BatchCallSlot, ToolBatch, record::Refusal};
use crate::{
    coordinator::{approval::ResolvedCall, events::publish_event, session::SessionCoordinator},
    error::RuntimeError,
    kernel_bridge::{
        canonical_native_call_id, canonical_op_content_digest, canonical_op_digest,
        canonical_resource_id, canonical_tool_id, digest256_from_content_digest,
        from_kernel_logical_call_id, non_empty_error_payload, to_kernel_batch_id,
        to_kernel_effect_id, to_kernel_execution_owner, to_kernel_turn_id, validate_json_schema,
    },
    tool_host::RegisteredTool,
    xdev::{XDEV_SCHEME_PREFIX, resolve_lazy_tool},
};

/// A call with its final arguments, ready for the policy decision.
pub(super) struct PreparedCall {
    pub(super) registered: RegisteredTool,
    pub(super) arguments: Value,
    pub(super) op_digest: ContentDigest,
    pub(super) call: ResolvedCall,
}

impl SessionCoordinator {
    /// Allocate `EffectId`s, validate the native correlation (`B4`, Scenario 2) and set up one
    /// slot per call.
    pub(super) fn propose_batch(
        &mut self,
        turn_id: TurnId,
        provider_effect_id: EffectId,
        turn_result: &ProviderTurnResult,
    ) -> Result<ToolBatch, RuntimeError> {
        let batch_id = self.allocate_batch_id()?;
        let call_count = turn_result.tool_calls.len();
        let mut proposals = Vec::with_capacity(call_count);
        let mut effect_ids = Vec::with_capacity(call_count);
        let mut canonical_names = Vec::with_capacity(call_count);

        for (idx, spec) in turn_result.tool_calls.iter().enumerate() {
            let effect_id = self.allocate_effect_id()?;
            effect_ids.push(effect_id);

            // If a provider invokes a lazy `xd://` URI directly and a catalog is attached,
            // canonicalize to the registered `tool_id` BEFORE entering `Proposed -> Prepared ->
            // Authorized -> DispatchCommitted` so denied_tools, policy, and approval bindings
            // always apply to the canonical tool identity (`R13`).
            let resolved_tool_name = if spec.tool_name.starts_with(XDEV_SCHEME_PREFIX) {
                match self.lazy_tool_catalog.as_ref().and_then(|catalog| {
                    resolve_lazy_tool(&spec.tool_name, catalog, &self.tools).ok()
                }) {
                    Some(resolved) => resolved.registered.descriptor.tool_id,
                    None => spec.tool_name.clone(),
                }
            } else {
                spec.tool_name.clone()
            };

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
                        Some(canonical_resource_id("provider_call", &tag))
                    })
            };

            proposals.push(CallProposal {
                effect_id: to_kernel_effect_id(effect_id),
                tool_id: canonical_tool_id(&resolved_tool_name),
                op_digest: canonical_op_digest(&resolved_tool_name, &spec.arguments_json),
                execution_owner: to_kernel_execution_owner(spec.execution_owner),
                requires_response: spec.execution_owner == ExecutionOwner::Host,
                native_call_id,
            });
            canonical_names.push(resolved_tool_name);
        }

        // Verified `TurnBatch::propose_batch` validates `validate_native_correlation` (`B4`)
        // AND assigns unique checked monotonic `LogicalCallId`s!
        let kernel = TurnBatch::propose_batch(
            to_kernel_batch_id(batch_id),
            to_kernel_turn_id(turn_id),
            &proposals,
            self.native_correlation_policy,
            &mut self.logical_call_id_alloc,
        )?;

        let mut slots = Vec::with_capacity(call_count);
        for (((original, call), effect_id), canonical_name) in turn_result
            .tool_calls
            .iter()
            .zip(kernel.calls())
            .zip(effect_ids)
            .zip(canonical_names)
        {
            let mut spec = original.clone();
            spec.logical_call_id = from_kernel_logical_call_id(call.logical_call_id);
            spec.tool_name = self.redact_tool_name(canonical_name);
            if spec.execution_owner == ExecutionOwner::Host {
                publish_event(
                    &self.event_tx,
                    EngineEvent::ToolCallStatus {
                        session_id: self.session_id,
                        turn_id,
                        logical_call_id: spec.logical_call_id,
                        tool_name: spec.tool_name.clone(),
                        state: EffectLifecycleState::Proposed,
                    },
                );
            }
            slots.push(BatchCallSlot {
                spec,
                effect_id,
                authorized: None,
                footprint: None,
                outcome: None,
            });
        }

        Ok(ToolBatch {
            turn_id,
            batch_id,
            provider_effect_id,
            kernel,
            slots,
            scheduler: FrontierScheduler::new(),
            queue: Vec::with_capacity(call_count),
            approval_invalidations: 0,
            broker_stale_epoch_rejections: 0,
            restored_from_unix_ms: None,
        })
    }

    /// `Proposed -> Prepared | Failed`. Returns `None` if the call ended here.
    pub(super) async fn prepare_call(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
    ) -> Result<Option<PreparedCall>, RuntimeError> {
        let spec = &batch.slot(slot_idx)?.spec;
        let logical_call_id = spec.logical_call_id;
        let tool_name = spec.tool_name.clone();
        let proposed_arguments = spec.arguments_json.clone();

        let Some(registered) = self.tools.get(&tool_name).cloned() else {
            let message = format!("tool `{tool_name}` is not registered in this session");
            self.fail_proposal(batch, slot_idx, 404, "tool_not_found", message)
                .await?;
            return Ok(None);
        };
        if let Some(reason) = registered.stop_reason() {
            let message = format!("tool `{tool_name}` is not available: {reason}");
            self.fail_proposal(batch, slot_idx, 503, "module_stopped", message)
                .await?;
            return Ok(None);
        }

        // Enforce authorization domain compatibility for ConfinedRpc processes (`B5`).
        if let Some(tool_domain) = &registered.authorization_domain {
            if tool_domain != &self.authorization_domain {
                let reason = format!(
                    "confined tool `{tool_name}` belongs to authorization domain `{tool_domain}`, incompatible with session domain `{}`",
                    self.authorization_domain
                );
                let op_digest = canonical_op_digest(&tool_name, &proposed_arguments);
                batch.kernel.prepare_call(slot_idx, op_digest)?;
                let refusal = Refusal::hard("cross_domain_denied", reason);
                self.refuse_prepared(batch, slot_idx, refusal).await?;
                return Ok(None);
            }
        }

        // Pre-approval immutable `Middleware::before_tool_authorize` proposals.
        let proposal = ToolInvocation {
            logical_call_id,
            tool_id: tool_name.clone(),
            arguments_json: proposed_arguments,
            session_id: self.session_id,
            branch_id: self.branch_id,
            turn_id: batch.turn_id,
            binding: None,
            granted_capabilities: Vec::new(),
        };
        let (arguments, refusal) = self.apply_middlewares(proposal).await;

        // Revalidate JSON Schema (zero unauthorized external I/O!).
        if let Err(error) =
            validate_json_schema(&registered.descriptor.input_schema_json, &arguments)
        {
            let message = format!("schema validation failed for `{tool_name}`: {error}");
            self.fail_proposal(batch, slot_idx, 400, "schema_validation_failed", message)
                .await?;
            return Ok(None);
        }

        // Resolve concrete resource handles and the needed capabilities, and finalize the operation.
        let call = match registered.call_capabilities(&arguments) {
            Ok(required) => ResolvedCall::new(required, registered.grant.as_deref(), &arguments),
            Err(error) => {
                let message = format!("invalid arguments for `{tool_name}`: {error}");
                self.fail_proposal(batch, slot_idx, 400, "invalid_arguments", message)
                    .await?;
                return Ok(None);
            }
        };
        let op_digest = canonical_op_content_digest(&tool_name, &arguments);
        batch
            .kernel
            .prepare_call(slot_idx, digest256_from_content_digest(&op_digest))?;
        self.emit_tool_status(
            batch.turn_id,
            logical_call_id,
            &tool_name,
            EffectLifecycleState::Prepared,
        );

        if let Some(refusal) = refusal {
            self.refuse_prepared(batch, slot_idx, refusal).await?;
            return Ok(None);
        }
        Ok(Some(PreparedCall {
            registered,
            arguments,
            op_digest,
            call,
        }))
    }

    /// Let every middleware rewrite the arguments or refuse the call. A middleware that fails
    /// refuses the call.
    async fn apply_middlewares(&self, mut proposal: ToolInvocation) -> (Value, Option<Refusal>) {
        for middleware in &self.middlewares {
            match middleware.before_tool_authorize(&proposal).await {
                Ok(
                    MiddlewareProposal::AllowUnchanged | MiddlewareProposal::ContributePrompt(_),
                ) => {}
                Ok(MiddlewareProposal::RewriteToolArguments {
                    new_arguments_json, ..
                }) => proposal.arguments_json = new_arguments_json,
                Ok(MiddlewareProposal::DenyEffect {
                    reason,
                    hard_denial,
                }) => {
                    let refusal = Refusal::new("middleware_denied", reason, hard_denial);
                    return (proposal.arguments_json, Some(refusal));
                }
                Err(error) => {
                    let reason = format!(
                        "middleware `{}` could not check the call: {error}",
                        middleware.middleware_id()
                    );
                    return (
                        proposal.arguments_json,
                        Some(Refusal::soft("middleware_failed", reason)),
                    );
                }
            }
        }
        (proposal.arguments_json, None)
    }

    /// `Proposed -> Failed`.
    async fn fail_proposal(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
        status: u32,
        error_code: &str,
        message: String,
    ) -> Result<(), RuntimeError> {
        batch.kernel.fail_proposal_call(
            slot_idx,
            non_empty_error_payload(status, error_code, &message),
        )?;
        let outcome = ToolOutcome::Failed {
            error_code: error_code.to_owned(),
            message,
            retryable: false,
        };
        self.end_call_that_never_ran(batch, slot_idx, outcome).await
    }
}
