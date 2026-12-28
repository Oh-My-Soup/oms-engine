//! Reopens a stored session after a crash or on another engine.

use std::collections::BTreeSet;

use oms_contracts::{
    AuthorizationDomain, BranchId, CanonicalMessage, ContentBlock, EffectId, EffectLifecycleState,
    EngineEvent, ExecutionContextScope, LeaseEpoch, LogicalCallId, MessageRole, SessionId,
};
use oms_kernel::KernelError;
use oms_memory_local::{PromptPlanner, ReplayResult};
use oms_sdk::SessionStore;
use oms_storage_sqlite::SessionIdCounters;
use serde_json::Value;

use super::{
    builder::SessionCoordinatorBuilder, daemon_lease::DaemonSessionLease, events::publish_event,
    session::SessionCoordinator,
};
use crate::error::RuntimeError;

/// Provenance recorded when resuming a session carrying a durable stale-move marker forced an
/// automatic fork into a new active session instead of mutating the moved lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleMoveForkOrigin {
    pub original_session_id: SessionId,
    pub destination_label: String,
    pub marked_at_unix_ms: u64,
    pub marked_revision: u64,
}

/// Summary of one incomplete journaled effect conservatively reconciled during startup recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredEffect {
    pub effect_id: Option<EffectId>,
    pub logical_call_id: Option<LogicalCallId>,
    pub tool_name: Option<String>,
    pub previous_state: EffectLifecycleState,
    pub final_state: EffectLifecycleState,
}

/// Result returned by [`SessionCoordinatorBuilder::recover_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub lease_epoch: LeaseEpoch,
    pub revision: u64,
    pub recovered_effects: Vec<RecoveredEffect>,
    pub recovered_provider_outcomes: usize,
    pub recovered_unknown_receipts: Vec<String>,
    pub replayed_contributions: ReplayResult,
    pub pending_retention_count: usize,
}

impl SessionCoordinatorBuilder {
    /// Reopen an existing session from SQLite WAL. A provider response that was journaled but not
    /// adopted becomes part of the transcript, with one terminal outcome for each of its tool
    /// calls. Every other pending `MayHaveDispatched` (`DispatchCommitted` / `Dispatched`) entry
    /// becomes `OutcomeUnknown` (with ZERO automatic re-execution). The frozen adopted
    /// [`InjectionReceipt`]s are replayed via `PromptPlanner::replay_from_frozen_receipts` WITHOUT
    /// calling `MemorySystem::retrieve_contributions` (RFC-0001 Scenarios 4 & 11).
    ///
    /// [`InjectionReceipt`]: oms_contracts::InjectionReceipt
    ///
    /// If `take_over_lease` is `true` (or if `engine_id` differs from the stored lease holder),
    /// atomically replaces the session lease at a strictly greater `LeaseEpoch` and advances
    /// the shared [`LiveEpochFence`].
    ///
    /// [`LiveEpochFence`]: oms_security_runtime::LiveEpochFence
    pub async fn recover_session(
        mut self,
        take_over_lease: bool,
    ) -> Result<(SessionCoordinator, RecoveryReport), RuntimeError> {
        let forced_fork_origin = if self
            .store
            .load_stale_move_marker(self.config.session_id)?
            .is_some()
        {
            // Verify daemon reachability and lease parameters BEFORE persisting a forked session
            // so unreachable daemons leave zero orphaned sessions in `sessions.sqlite`.
            if let Some(sock) = &self.daemon_socket {
                DaemonSessionLease::preflight(
                    sock,
                    self.daemon_lease_data_dir.as_deref(),
                    self.config.session_id,
                    self.daemon_lease_ttl_ms,
                )
                .await?;
            }
            let initial_epoch = self.epochs.current().lease_epoch;
            let (marker, forked_header) = self.store.fork_moved_session(
                self.config.session_id,
                None,
                self.config.engine_id,
                initial_epoch,
            )?;
            let old_default_domain = format!(
                "session:{}:branch:{}",
                self.config.session_id.as_u64(),
                self.config.branch_id.as_u64()
            );
            self.config.session_id = forked_header.session_id;
            self.config.branch_id = forked_header.active_branch_id;
            if matches!(
                self.config.context_scope,
                ExecutionContextScope::Session { .. }
            ) {
                self.config.context_scope = forked_header.context_scope;
            }
            if self.config.authorization_domain.as_str() == old_default_domain {
                if let Ok(new_domain) = AuthorizationDomain::new(format!(
                    "session:{}:branch:{}",
                    forked_header.session_id.as_u64(),
                    forked_header.active_branch_id.as_u64()
                )) {
                    self.config.authorization_domain = new_domain;
                }
            }
            Some(StaleMoveForkOrigin {
                original_session_id: marker.session_id,
                destination_label: marker.destination_label,
                marked_at_unix_ms: marker.marked_at_unix_ms,
                marked_revision: marker.marked_revision,
            })
        } else {
            None
        };
        let forked_session_id = forced_fork_origin.as_ref().map(|_| self.config.session_id);

        let daemon_lease = if let Some(sock) = &self.daemon_socket {
            let lease = match DaemonSessionLease::acquire(
                sock,
                self.daemon_lease_data_dir.as_deref(),
                self.config.session_id,
                self.config.engine_id,
                self.daemon_lease_ttl_ms,
                take_over_lease,
            )
            .await
            {
                Ok(lease) => lease,
                Err(error) => {
                    if let Some(forked_id) = forked_session_id {
                        let _cleaned = self.store.delete_session(&forked_id);
                    }
                    return Err(error);
                }
            };
            self.epochs.advance_lease(lease.lease_epoch());
            Some(lease)
        } else {
            None
        };
        let daemon_lease_epoch = daemon_lease.as_ref().map(DaemonSessionLease::lease_epoch);
        let cleanup_store = self.store.clone();

        match Box::pin(self.recover_session_after_daemon_lease(take_over_lease, daemon_lease_epoch))
            .await
        {
            Ok((mut coordinator, report)) => {
                coordinator.daemon_lease = daemon_lease;
                coordinator.forced_fork_origin = forced_fork_origin;
                publish_event(
                    &coordinator.event_tx,
                    EngineEvent::SessionReady {
                        session_id: coordinator.session_id,
                        branch_id: coordinator.branch_id,
                        lease_epoch: coordinator.writer_lease_epoch,
                    },
                );
                coordinator.start_background_storage_work();
                Ok((coordinator, report))
            }
            Err(error) => {
                if let Some(lease) = daemon_lease {
                    let _released = lease.release().await;
                }
                if let Some(forked_id) = forked_session_id {
                    let _cleaned = cleanup_store.delete_session(&forked_id);
                }
                Err(error)
            }
        }
    }

    async fn recover_session_after_daemon_lease(
        self,
        take_over_lease: bool,
        daemon_lease_epoch: Option<LeaseEpoch>,
    ) -> Result<(SessionCoordinator, RecoveryReport), RuntimeError> {
        let mut header = self
            .store
            .load_header(self.config.session_id)
            .await?
            .ok_or(RuntimeError::SessionNotFound(self.config.session_id))?;

        let needs_store_epoch_advance =
            daemon_lease_epoch.is_some_and(|epoch| epoch > header.lease_epoch);
        if take_over_lease
            || header.lease_holder != self.config.engine_id
            || needs_store_epoch_advance
        {
            let live_epoch = self.epochs.current().lease_epoch;
            let next_epoch = if live_epoch > header.lease_epoch {
                live_epoch
            } else {
                header.lease_epoch.max(live_epoch).checked_next()?
            };
            header = SessionCoordinator::take_over_lease(
                &self.store,
                self.config.session_id,
                self.config.engine_id,
                next_epoch,
                &self.epochs,
            )?;
        } else {
            self.epochs.advance_lease(header.lease_epoch);
        }

        let transcript = self
            .store
            .load_transcript(self.config.session_id, self.config.branch_id)
            .await?;
        let journal = self.store.load_journal(self.config.session_id).await?;
        let mut id_counters = self
            .store
            .load_session_id_counters(self.config.session_id)?;
        raise_above_transcript(&mut id_counters, &transcript)?;

        let max_entry_id = transcript.iter().map(|msg| msg.entry_id).max().unwrap_or(0);
        let max_journal_seq = journal
            .iter()
            .map(|entry| entry.journal_seq)
            .max()
            .unwrap_or(0);

        let retrieve_memory_every_run = self.config.retrieve_memory_on_resume;
        let mut coordinator = self.into_coordinator(&header, &id_counters, None);
        coordinator.retrieve_memory_every_run = retrieve_memory_every_run;
        // Switching live middleware (e.g. `ModeGateMiddleware` Plan -> Normal) must never replay
        // obsolete middleware instructions on recovery.
        coordinator.historical_middleware_injection_ids = journal
            .iter()
            .filter_map(|entry| entry.payload_json.get("middleware_injection_ids"))
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(|id| id.as_str().map(ToOwned::to_owned))
            .collect();
        coordinator.next_entry_id = max_entry_id
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        coordinator.last_entry_id = transcript.last().map(|msg| msg.entry_id);
        coordinator.next_journal_seq = max_journal_seq
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;

        // Imported sessions, and sessions from before a secret was registered, can still hold it.
        // The projection sent to the provider must not.
        coordinator.transcript = transcript
            .into_iter()
            .map(|mut message| {
                message.content = coordinator.redact_content_blocks(message.content);
                message
            })
            .collect();
        coordinator.replay_attachments = coordinator
            .store
            .load_replay_attachments(coordinator.session_id, coordinator.branch_id)?;

        // Exchanges of the interrupted run still belong to the old scope of the session.
        let reconciled = coordinator.reconcile_pending_work().await?;
        coordinator.store_context_scope().await?;
        coordinator.context_reset_after_entry_id = coordinator
            .store
            .latest_reset_boundary(&coordinator.session_id, &coordinator.branch_id)?
            .map_or(0, |boundary| boundary.after_entry_id);
        coordinator.restore_compaction_epoch(&journal, coordinator.context_reset_after_entry_id);

        // Replay frozen `CanonicallyAdopted` memory receipts WITHOUT calling
        // `MemorySystem::retrieve_contributions`. Middleware adds its instructions anew in every
        // run, and recall belonged to one turn, so neither is replayed.
        let adopted_receipts = coordinator.repeated_memory_receipts(&BTreeSet::new())?;
        let session_id = coordinator.session_id;
        let store = &coordinator.store;
        let replayed = coordinator.planner.replay_from_frozen_receipts(
            &adopted_receipts,
            &coordinator.revoked_scopes,
            |receipt| store.load_receipt_content(&receipt.injection_id, session_id),
        )?;

        // Session memory that no exchange has adopted is sent again by the next run.
        let has_answer = coordinator
            .transcript
            .iter()
            .any(|message| message.role == MessageRole::Assistant);
        coordinator.session_start_memory_retrieved = !adopted_receipts.is_empty()
            || (has_answer && coordinator.undelivered_session_memory()?.is_empty());
        if replayed.cache_invalidated {
            let mut cfg = coordinator.planner.config().clone();
            cfg.cache_epoch = replayed.cache_epoch;
            coordinator.planner = PromptPlanner::new(cfg);
        }

        // Per RFC-0001 v5 §3.2 & Scenario 11, provider `Continuation` (`previous_response_id`) is
        // strictly ephemeral within a live process and MUST NOT be restored across `recover_session`,
        // ensuring resumed sessions always project canonical truth + replayed frozen adopted receipts.
        coordinator.continuation = None;

        let pending_retention_count = coordinator
            .store
            .load_pending_retention(coordinator.session_id)?
            .len();

        let report = RecoveryReport {
            session_id: coordinator.session_id,
            branch_id: coordinator.branch_id,
            lease_epoch: coordinator.writer_lease_epoch,
            revision: coordinator.observed_rev,
            recovered_effects: reconciled.unknown_effects,
            recovered_provider_outcomes: reconciled.provider_outcomes,
            recovered_unknown_receipts: reconciled.unknown_receipts,
            replayed_contributions: replayed,
            pending_retention_count,
        };

        Ok((coordinator, report))
    }
}

impl SessionCoordinator {
    /// Give the stored session the scope that this coordinator was opened with.
    async fn store_context_scope(&mut self) -> Result<(), RuntimeError> {
        let mut header = self
            .store
            .load_header(self.session_id)
            .await?
            .ok_or(RuntimeError::SessionNotFound(self.session_id))?;
        if header.context_scope != self.context_scope {
            header.context_scope = self.context_scope.clone();
            header.revision = self.observed_rev;
            self.store.upsert_header(header).await?;
            self.observed_rev = self
                .observed_rev
                .checked_add(1)
                .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        }
        Ok(())
    }
}

/// Move the counters above the IDs in the transcript. An imported transcript can hold IDs that no
/// journal entry of this session names.
fn raise_above_transcript(
    counters: &mut SessionIdCounters,
    transcript: &[CanonicalMessage],
) -> Result<(), RuntimeError> {
    let above = |used: u64| {
        used.checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))
    };
    for message in transcript {
        counters.next_turn_id = counters.next_turn_id.max(above(message.turn_id.as_u64())?);
        for block in &message.content {
            let logical_call_id = match block {
                ContentBlock::ToolCall(spec) => spec.logical_call_id,
                ContentBlock::ToolResult(result) => result.logical_call_id,
                _ => continue,
            };
            counters.next_logical_call_id = counters
                .next_logical_call_id
                .max(above(logical_call_id.as_u64())?);
        }
    }
    Ok(())
}
