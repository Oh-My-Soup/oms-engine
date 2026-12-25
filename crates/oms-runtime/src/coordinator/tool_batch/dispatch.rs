//! Third step: commit the dispatch of authorized calls, check each one again and run it.

use std::{collections::HashMap, sync::Arc};

use oms_contracts::{
    AuthorizationBinding, ConflictFootprint, EffectLifecycleState, EngineEvent, ExecutionOwner,
    LogicalCallId, ProviderCallId, ToolInvocation, ToolOutcome, ToolOutput,
};
use oms_kernel::{NonExecutionProof, ProgressClassification};
use oms_sdk::{
    CancelSignal, EarlierSettled, HostCapProxy, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_security_runtime::{LiveEpochFence, StreamingLiteralRedactor};
use oms_wire::{WireError, proto::WireFaultCode};
use serde_json::{Value, json};
use tokio::{
    sync::{broadcast, watch},
    task::{Id, JoinSet},
};

use super::{AuthorizedCall, ToolBatch, missing_batch_slot};
use crate::{
    coordinator::session::SessionCoordinator,
    error::{CrashFaultPoint, RuntimeError},
    kernel_bridge::{
        approval_context_from_binding, canonical_op_content_digest, content_digest_from_json,
        digest256_from_content_digest, non_empty_error_payload,
    },
    tool_host::{
        CallError, FinishedCall, GrantedHostCaps, LateReplySender, ProgressPublisher,
        RegisteredTool, ToolBackend,
    },
};

/// Why the broker refused a committed call before any I/O.
struct PreIoRejection {
    reason: String,
    stale_epoch: bool,
    invalidated_approval: bool,
}

/// What a tool call needs from the session while it runs.
struct CallEnvironment {
    host_caps: Arc<dyn HostCapProxy>,
    epochs: LiveEpochFence,
    event_tx: broadcast::Sender<EngineEvent>,
    redactor: Option<StreamingLiteralRedactor>,
    cancel: CancelSignal,
    earlier_settled: EarlierSettled,
    late_replies: LateReplySender,
}

/// How a dispatched call without an output ended.
enum FailedCall {
    /// Proven that nothing ran.
    NeverStarted { reason: String },
    /// The tool may have taken effect.
    Unknown {
        status: u32,
        code: &'static str,
        reason: String,
        cancelled: bool,
    },
    /// The tool, or the host before it sent the call, reported a definite failure.
    Failed {
        status: u32,
        code: &'static str,
        reason: String,
    },
}

impl SessionCoordinator {
    /// Durable pre-dispatch commit (`Authorized -> DispatchCommitted` = `MayHaveDispatched`).
    /// A turn that was cancelled before moves its calls to `Cancelled` (`ProvenNotStarted`).
    pub(super) async fn commit_dispatches(
        &mut self,
        batch: &mut ToolBatch,
        cancel: &CancelSignal,
    ) -> Result<(), RuntimeError> {
        for op_idx in 0..batch.queue.len() {
            let slot_idx = queued_slot(batch, op_idx)?;
            if cancel.is_cancelled() {
                batch.kernel.cancel_before_commit_call(slot_idx)?;
                let outcome = ToolOutcome::Cancelled {
                    reason: "turn cancelled before dispatch commit".to_owned(),
                    non_execution_proven: true,
                };
                self.end_call_that_never_ran(batch, slot_idx, outcome)
                    .await?;
                continue;
            }

            batch.kernel.commit_dispatch_call(slot_idx)?;
            let slot = batch.slot(slot_idx)?;
            let effect_id = slot.effect_id;
            let logical_call_id = slot.spec.logical_call_id;
            let tool_name = slot.spec.tool_name.clone();
            let payload = json!({
                "kind": "tool_call",
                "batch_id": batch.batch_id.as_u64(),
                "provider_effect_id": batch.provider_effect_id.as_u64(),
                "call_index": slot_idx,
                "tool_name": tool_name,
                "provider_call_id": slot.spec.provider_call_id.as_ref().map(ProviderCallId::as_str),
                "arguments_json": self.redact_json_value(slot.spec.arguments_json.clone()),
            });
            let entry = self.make_journal_entry(
                batch.turn_id,
                Some(effect_id),
                Some(logical_call_id),
                EffectLifecycleState::DispatchCommitted,
                payload,
            )?;
            self.append_to_journal(entry).await?;
            self.emit_tool_status(
                batch.turn_id,
                logical_call_id,
                &tool_name,
                EffectLifecycleState::DispatchCommitted,
            );

            // Optional crash-fault injection right after `MayHaveDispatched` commit (Scenario 4)!
            self.crash_at(CrashFaultPoint::AfterDispatchCommitBeforeIo)?;
        }
        Ok(())
    }

    /// Run the committed calls concurrently, as far as `FrontierScheduler` and the conflict
    /// footprints allow, and record each outcome when it is known.
    pub(super) async fn run_calls(
        &mut self,
        batch: &mut ToolBatch,
        cancel: &CancelSignal,
    ) -> Result<(), RuntimeError> {
        let mut tasks: JoinSet<FinishedCall> = JoinSet::new();
        let mut running: HashMap<Id, usize> = HashMap::new();
        let (first_open_tx, first_open_rx) = watch::channel(first_open_call(batch));
        publish_ready_outcomes(batch);

        while batch.scheduler.classify_progress() != ProgressClassification::AllDone {
            for op_idx in 0..batch.queue.len() {
                if !batch.scheduler.is_eligible(op_idx) || waits_for_conflict(batch, op_idx) {
                    continue;
                }
                batch.scheduler.start_op(op_idx)?;
                let slot_idx = queued_slot(batch, op_idx)?;
                // A call that was cancelled before its commit has ended already.
                let started = if batch.slot(slot_idx)?.outcome.is_some() {
                    None
                } else {
                    self.begin_call(batch, slot_idx, cancel).await?
                };
                if let Some((registered, invocation)) = started {
                    let environment = CallEnvironment {
                        host_caps: Arc::clone(&self.host_caps),
                        epochs: self.epochs.clone(),
                        event_tx: self.event_tx.clone(),
                        redactor: self.redactor.clone(),
                        cancel: cancel.clone(),
                        earlier_settled: EarlierSettled::new(first_open_rx.clone(), slot_idx),
                        late_replies: self.late_evidence.sender(),
                    };
                    let task = tasks.spawn(run_tool(registered, invocation, environment));
                    running.insert(task.id(), op_idx);
                } else {
                    batch.scheduler.complete_op(op_idx)?;
                }
            }
            first_open_tx.send_replace(first_open_call(batch));
            publish_ready_outcomes(batch);

            // Wait for the next concurrently running task (completions may arrive in ANY order!).
            let Some(joined) = tasks.join_next_with_id().await else {
                continue;
            };
            let (task_id, result) = match joined {
                Ok((task_id, finished)) => (task_id, finished.take_result()),
                Err(error) => (error.id(), None),
            };
            let op_idx = running.remove(&task_id).ok_or_else(|| {
                RuntimeError::Internal("a finished tool task belongs to no call".to_owned())
            })?;
            let slot_idx = queued_slot(batch, op_idx)?;
            self.end_dispatched_call(batch, slot_idx, result).await?;
            batch.scheduler.complete_op(op_idx)?;
            first_open_tx.send_replace(first_open_call(batch));

            // Flush canonical publications strictly in call order `0..n` (Scenario 1)!
            publish_ready_outcomes(batch);
        }
        Ok(())
    }

    /// `DispatchCommitted -> Dispatched | Denied | Cancelled`. Returns what to run, or `None` if
    /// the call ended here.
    async fn begin_call(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
        cancel: &CancelSignal,
    ) -> Result<Option<(RegisteredTool, ToolInvocation)>, RuntimeError> {
        // Cooperative cancel check BEFORE external tool dispatch (`DispatchCommitted -> Cancelled`
        // with `NonExecutionProof::ProvenNotStarted`!).
        if cancel.is_cancelled() {
            let reason = "turn cancelled before external tool dispatch".to_owned();
            batch.kernel.resolve_cancel_ack_call(
                slot_idx,
                NonExecutionProof::ProvenNotStarted,
                non_empty_error_payload(499, "cancelled_before_io", &reason),
            )?;
            let outcome = ToolOutcome::Cancelled {
                reason,
                non_execution_proven: true,
            };
            self.end_call_that_never_ran(batch, slot_idx, outcome)
                .await?;
            return Ok(None);
        }

        let slot = batch.slot(slot_idx)?;
        let effect_id = slot.effect_id;
        let logical_call_id = slot.spec.logical_call_id;
        let tool_name = slot.spec.tool_name.clone();
        let arguments = slot.spec.arguments_json.clone();

        // Optional deterministic test hook right before broker pre-I/O revalidation!
        if let Some(hook) = &self.pre_tool_io_hook {
            hook(logical_call_id);
        }

        let authorized = slot.authorized.as_ref().ok_or_else(missing_batch_slot)?;
        let rejection = self.revalidate_before_io(authorized, &arguments).err();
        let invocation = ToolInvocation {
            logical_call_id,
            tool_id: tool_name.clone(),
            arguments_json: arguments,
            session_id: self.session_id,
            branch_id: self.branch_id,
            turn_id: batch.turn_id,
            binding: Some(authorized.binding.clone()),
            granted_capabilities: authorized.call.capabilities.clone(),
        };
        let registered = authorized.registered.clone();

        if let Some(rejection) = rejection {
            // Authoritative pre-I/O rejection: `DispatchCommitted -> Denied` (`ProvenNotStarted`)!
            batch.broker_stale_epoch_rejections += usize::from(rejection.stale_epoch);
            batch.approval_invalidations += usize::from(rejection.invalidated_approval);
            batch.kernel.reject_post_commit_call(
                slot_idx,
                NonExecutionProof::ProvenNotStarted,
                non_empty_error_payload(409, "broker_pre_io_rejected", &rejection.reason),
            )?;
            let outcome = ToolOutcome::Denied {
                reason: rejection.reason,
                hard_denial: false,
            };
            self.end_call_that_never_ran(batch, slot_idx, outcome)
                .await?;
            return Ok(None);
        }

        // Transition `DispatchCommitted -> Dispatched` and record in SQLite BEFORE spawning I/O.
        batch.kernel.begin_dispatch_call(slot_idx)?;
        let entry = self.make_journal_entry(
            batch.turn_id,
            Some(effect_id),
            Some(logical_call_id),
            EffectLifecycleState::Dispatched,
            json!({
                "kind": "tool_dispatched",
                "batch_id": batch.batch_id.as_u64(),
                "tool_name": tool_name,
            }),
        )?;
        self.append_to_journal(entry).await?;
        self.emit_tool_status(
            batch.turn_id,
            logical_call_id,
            &tool_name,
            EffectLifecycleState::Dispatched,
        );
        self.crash_at(CrashFaultPoint::AfterToolDispatchedBeforeOutcome)?;
        Ok(Some((registered, invocation)))
    }

    /// Broker Pre-I/O Revalidation (`B3`, `R13`, Scenario 10): read the grant store again, then
    /// revalidate live `(lease_epoch, policy_epoch, capability_epoch)` AND
    /// `oms_kernel::ApprovalBinding::revalidate` BEFORE any external I/O!
    fn revalidate_before_io(
        &self,
        authorized: &AuthorizedCall,
        arguments: &Value,
    ) -> Result<(), PreIoRejection> {
        let grant_check = self.check_grants(&authorized.registered);
        let live = self.epochs.current();
        let live_binding = AuthorizationBinding {
            finalized_op_digest: canonical_op_content_digest(
                &authorized.binding.tool_id,
                arguments,
            ),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
            ..authorized.binding.clone()
        };
        let epoch_check = self.epochs.validate(
            self.writer_lease_epoch,
            authorized.binding.policy_epoch,
            authorized.binding.capability_epoch,
        );
        let binding_check = authorized
            .approval
            .revalidate(&approval_context_from_binding(
                &live_binding,
                authorized.call.path.as_deref(),
            ));

        let reason = match (&grant_check, &epoch_check, &binding_check) {
            (Err(refusal), _, _) => {
                format!(
                    "broker pre-I/O check of the grant failed: {}",
                    refusal.reason
                )
            }
            (_, Err(error), _) => format!("broker pre-I/O rejected stale epoch: {error}"),
            (_, _, Err(error)) => {
                format!("broker pre-I/O approval revalidation failed: {error:?}")
            }
            (Ok(()), Ok(()), Ok(())) => return Ok(()),
        };
        Err(PreIoRejection {
            reason,
            stale_epoch: epoch_check.is_err(),
            invalidated_approval: binding_check.is_err(),
        })
    }

    /// `Dispatched -> Completed | Failed | Cancelled | OutcomeUnknown`. `result` is `None` if the
    /// task of the tool panicked.
    async fn end_dispatched_call(
        &mut self,
        batch: &mut ToolBatch,
        slot_idx: usize,
        result: Option<Result<ToolOutput, CallError>>,
    ) -> Result<(), RuntimeError> {
        let failed = match result {
            Some(Ok(mut output)) => {
                output.content_blocks = self.redact_content_blocks(output.content_blocks);
                output.details_json = self.redact_json_value(output.details_json);
                let digest = content_digest_from_json(&json!({
                    "content_blocks": output.content_blocks,
                    "details_json": output.details_json,
                    "is_error": output.is_error,
                }));
                batch
                    .kernel
                    .complete_call(slot_idx, digest256_from_content_digest(&digest))?;
                return self
                    .end_call_that_ran(batch, slot_idx, ToolOutcome::Completed { output })
                    .await;
            }
            Some(Err(CallError::NotSent(error))) => failure_before_send(error),
            Some(Err(CallError::Sent(error))) => {
                batch.broker_stale_epoch_rejections +=
                    usize::from(matches!(error, SdkError::StaleEpoch(_)));
                failure_after_send(error)
            }
            None => FailedCall::Unknown {
                status: 500,
                code: "tool_panicked",
                reason: "the tool stopped with a panic, so its outcome is unknown".to_owned(),
                cancelled: false,
            },
        };

        match failed {
            FailedCall::NeverStarted { reason } => {
                batch.kernel.resolve_cancel_ack_call(
                    slot_idx,
                    NonExecutionProof::ProvenNotStarted,
                    non_empty_error_payload(499, "cancelled_before_io", &reason),
                )?;
                let outcome = ToolOutcome::Cancelled {
                    reason,
                    non_execution_proven: true,
                };
                self.end_call_that_never_ran(batch, slot_idx, outcome).await
            }
            FailedCall::Unknown {
                status,
                code,
                mut reason,
                cancelled,
            } => {
                if let Some(output) = module_error_output(batch, slot_idx).await {
                    reason.push_str("\nLast error output of the module:\n");
                    reason.push_str(&output);
                }
                let error = non_empty_error_payload(status, code, &reason);
                if cancelled {
                    // The tool may have run before it saw the cancellation, and nothing proves
                    // that it did not (`B1`), so the call ends as `OutcomeUnknown`.
                    batch.kernel.resolve_cancel_ack_call(
                        slot_idx,
                        NonExecutionProof::NoNonExecutionProof,
                        error,
                    )?;
                } else {
                    batch.kernel.recover_uncertain_call(slot_idx, error)?;
                }
                let outcome = ToolOutcome::OutcomeUnknown {
                    reason,
                    last_observed_state: EffectLifecycleState::Dispatched,
                };
                self.end_call_that_ran(batch, slot_idx, outcome).await
            }
            FailedCall::Failed {
                status,
                code,
                reason,
            } => {
                batch.kernel.fail_dispatched_call(
                    slot_idx,
                    non_empty_error_payload(status, code, &reason),
                )?;
                let outcome = ToolOutcome::Failed {
                    error_code: code.to_owned(),
                    message: reason,
                    retryable: false,
                };
                self.end_call_that_ran(batch, slot_idx, outcome).await
            }
        }
    }
}

/// Classify an error of a call that the tool never got.
fn failure_before_send(error: SdkError) -> FailedCall {
    match error {
        SdkError::Cancelled(reason) => FailedCall::NeverStarted { reason },
        error => FailedCall::Failed {
            status: 500,
            code: "tool_execution_failed",
            reason: error.to_string(),
        },
    }
}

/// Classify an error of a call that the tool may have started. Only an answer of the tool itself
/// is a definite failure. Everything that ended the connection or the wait leaves the outcome
/// unknown (RFC-0001 §2.2 rule 3). Every error is named here, so that a new one is not taken for
/// a definite failure.
fn failure_after_send(error: SdkError) -> FailedCall {
    let unknown = |status, code, reason| FailedCall::Unknown {
        status,
        code,
        reason,
        cancelled: false,
    };
    let failed = |status, code, reason| FailedCall::Failed {
        status,
        code,
        reason,
    };
    match error {
        // The tool was still running when its time was up.
        SdkError::TimedOut(reason) => unknown(504, "tool_execution_timed_out", reason),
        SdkError::Cancelled(reason) => FailedCall::Unknown {
            status: 499,
            code: "cancelled_outcome_unknown",
            reason,
            cancelled: true,
        },
        // Mid-flight crash/disconnect/deadline/forced-teardown (Scenario 3/8)!
        SdkError::ConnectionLost(error) => {
            unknown(503, "plugin_outcome_unknown", error.to_string())
        }
        // The module reports that the tool ran, but it has no result to send.
        SdkError::Wire(
            error @ WireError::RemoteFault {
                code: WireFaultCode::OutcomeUnknown | WireFaultCode::FrameTooLarge,
                ..
            },
        ) => unknown(503, "plugin_outcome_unknown", error.to_string()),
        SdkError::Wire(error @ WireError::RemoteFault { .. }) => {
            failed(500, "tool_execution_failed", error.to_string())
        }
        SdkError::Wire(error) => unknown(503, "plugin_outcome_unknown", error.to_string()),
        SdkError::CapabilityDenied(reason) => failed(403, "capability_denied", reason),
        SdkError::StaleEpoch(reason) => failed(409, "stale_epoch", reason),
        error @ (SdkError::NotFound(_)
        | SdkError::InvalidArgument(_)
        | SdkError::FenceConflict(_)
        | SdkError::MemoryDeleted(_)
        | SdkError::Contract(_)
        | SdkError::ProviderRejected { .. }
        | SdkError::Internal(_)) => failed(500, "tool_execution_failed", error.to_string()),
    }
}

/// Run one tool to its end, outside the serialized reducer.
async fn run_tool(
    registered: RegisteredTool,
    invocation: ToolInvocation,
    environment: CallEnvironment,
) -> FinishedCall {
    let logical_call_id = invocation.logical_call_id;
    let progress = Arc::new(ProgressPublisher::new(
        Some(environment.event_tx),
        environment.redactor,
    ));
    let result = match registered.backend {
        ToolBackend::ConfinedRpc(handle) => {
            handle
                .run_call(
                    invocation,
                    &progress,
                    environment.cancel,
                    environment.late_replies.clone(),
                )
                .await
        }
        ToolBackend::TrustedStatic(tool) => {
            let context = in_process_context(
                logical_call_id,
                environment.host_caps,
                &progress,
                environment.cancel,
                environment.earlier_settled,
            );
            tool.execute(invocation, context)
                .await
                .map_err(CallError::Sent)
        }
        ToolBackend::ConfinedWasm(tool) => {
            let host_caps: Arc<dyn HostCapProxy> = match registered.grant {
                Some(grant) => Arc::new(GrantedHostCaps::new(
                    environment.host_caps,
                    environment.epochs,
                    grant,
                )),
                None => environment.host_caps,
            };
            let context = in_process_context(
                logical_call_id,
                host_caps,
                &progress,
                environment.cancel,
                environment.earlier_settled,
            );
            tool.execute(invocation, context)
                .await
                .map_err(CallError::Sent)
        }
    };
    progress.finish(logical_call_id);
    FinishedCall::new(logical_call_id, result, environment.late_replies)
}

fn in_process_context(
    logical_call_id: LogicalCallId,
    host_caps: Arc<dyn HostCapProxy>,
    progress: &Arc<ProgressPublisher>,
    cancel: CancelSignal,
    earlier_settled: EarlierSettled,
) -> ToolExecutionContext {
    let sink = Arc::clone(progress);
    ToolExecutionContext {
        host_caps,
        progress: ProgressReporter::new(logical_call_id, sink),
        cancel,
        earlier_settled,
    }
}

fn queued_slot(batch: &ToolBatch, op_idx: usize) -> Result<usize, RuntimeError> {
    batch
        .queue
        .get(op_idx)
        .copied()
        .ok_or_else(missing_batch_slot)
}

/// Position of the first call that this session runs and that has not ended.
fn first_open_call(batch: &ToolBatch) -> usize {
    batch
        .slots
        .iter()
        .position(|slot| {
            slot.outcome.is_none() && slot.spec.execution_owner == ExecutionOwner::Host
        })
        .unwrap_or(batch.slots.len())
}

/// Move ended calls to `Recorded` in the kernel, strictly in call order. Public
/// `EngineEvent::ToolCallFinished` events follow only after the exchange was committed.
fn publish_ready_outcomes(batch: &mut ToolBatch) {
    let _published = batch.kernel.flush_canonical_publications();
}

/// The last error output of the module behind a call, if it runs in its own process and wrote any.
async fn module_error_output(batch: &ToolBatch, slot_idx: usize) -> Option<String> {
    let authorized = batch.slots.get(slot_idx)?.authorized.as_ref()?;
    let ToolBackend::ConfinedRpc(handle) = &authorized.registered.backend else {
        return None;
    };
    Some(handle.last_stderr().await).filter(|output| !output.is_empty())
}

/// Whether an earlier call that has not ended has a footprint that conflicts with the one of this
/// call. Waits only ever point to earlier calls, so the first unfinished call can always run.
fn waits_for_conflict(batch: &ToolBatch, op_idx: usize) -> bool {
    let footprint = |slot_idx: usize| batch.slots.get(slot_idx)?.footprint.as_ref();
    let Some(own) = batch.queue.get(op_idx).copied().and_then(footprint) else {
        return false;
    };
    batch
        .queue
        .iter()
        .take(op_idx)
        .copied()
        .filter(|slot_idx| {
            batch
                .slots
                .get(*slot_idx)
                .is_some_and(|slot| slot.outcome.is_none())
        })
        .filter_map(footprint)
        .any(|earlier| footprints_conflict(earlier, own))
}

fn footprints_conflict(left: &ConflictFootprint, right: &ConflictFootprint) -> bool {
    let writes_what_the_other_uses = |writer: &ConflictFootprint, other: &ConflictFootprint| {
        writer.write_resources.iter().any(|resource| {
            other.read_resources.contains(resource) || other.write_resources.contains(resource)
        })
    };
    writes_what_the_other_uses(left, right)
        || writes_what_the_other_uses(right, left)
        || left
            .exclusive_lock_keys
            .iter()
            .any(|key| right.exclusive_lock_keys.contains(key))
}

#[cfg(test)]
mod tests {
    use oms_contracts::ResourceHandleId;

    use super::*;

    fn is_unknown(error: SdkError) -> bool {
        matches!(failure_after_send(error), FailedCall::Unknown { .. })
    }

    #[test]
    fn a_lost_connection_leaves_the_outcome_unknown_whatever_ended_it() {
        for error in [
            WireError::ProtocolViolation("bad frame".to_owned()),
            WireError::Decode("bad protobuf".to_owned()),
            WireError::MissingBody,
            WireError::FrameTooLarge {
                frame_bytes: 2,
                max_frame_bytes: 1,
            },
            WireError::EpochMismatch {
                expected: 2,
                got: 1,
            },
            WireError::UnexpectedEof,
            WireError::RemoteFault {
                code: WireFaultCode::ProtocolViolation,
                message: "the peer closed the connection".to_owned(),
            },
        ] {
            assert!(is_unknown(SdkError::ConnectionLost(error)));
        }
        for code in [WireFaultCode::OutcomeUnknown, WireFaultCode::FrameTooLarge] {
            assert!(is_unknown(SdkError::Wire(WireError::RemoteFault {
                code,
                message: "no result".to_owned(),
            })));
        }
        assert!(is_unknown(SdkError::Wire(WireError::PayloadConversion(
            "bad result".to_owned()
        ))));
        assert!(is_unknown(SdkError::TimedOut("late".to_owned())));
        assert!(is_unknown(SdkError::Cancelled("stopped".to_owned())));
    }

    #[test]
    fn an_answer_of_the_tool_and_a_call_that_was_not_sent_are_definite() {
        for error in [
            SdkError::Wire(WireError::RemoteFault {
                code: WireFaultCode::InternalError,
                message: "failed".to_owned(),
            }),
            SdkError::InvalidArgument("no".to_owned()),
            SdkError::CapabilityDenied("no".to_owned()),
        ] {
            assert!(!is_unknown(error));
        }
        let not_sent = SdkError::Wire(WireError::ConnectionClosed("closed".to_owned()));
        assert!(matches!(
            failure_before_send(not_sent),
            FailedCall::Failed { .. }
        ));
        assert!(matches!(
            failure_before_send(SdkError::Cancelled("early".to_owned())),
            FailedCall::NeverStarted { .. }
        ));
    }

    #[test]
    fn footprints_conflict_on_shared_locks_and_written_resources() {
        let resource = |name: &str| ResourceHandleId::new(name).unwrap();
        let footprint = |reads: &[&str], writes: &[&str], locks: &[&str]| ConflictFootprint {
            read_resources: reads.iter().map(|name| resource(name)).collect(),
            write_resources: writes.iter().map(|name| resource(name)).collect(),
            exclusive_lock_keys: locks.iter().map(|key| (*key).to_owned()).collect(),
        };
        let reader = footprint(&["db"], &[], &[]);
        let writer = footprint(&[], &["db"], &[]);
        let builder = footprint(&["src"], &[], &["build"]);
        assert!(footprints_conflict(&reader, &writer));
        assert!(footprints_conflict(&writer, &reader));
        assert!(footprints_conflict(&writer, &writer));
        assert!(footprints_conflict(&builder, &builder));
        assert!(!footprints_conflict(&reader, &reader));
        assert!(!footprints_conflict(&builder, &writer));
    }
}
