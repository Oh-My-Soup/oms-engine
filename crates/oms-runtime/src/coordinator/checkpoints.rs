//! Durable session checkpoints, non-destructive branch rewind (`rewind_to_checkpoint` /
//! `rewind_to_entry`), and in-place context clear (`/clear`) (`[P0-09]`).

use oms_contracts::{
    BranchId, EffectLifecycleState, EngineEvent, ExecutionContextScope, SessionId,
};
use oms_kernel::KernelError;
use oms_memory_local::PromptPlanner;
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::ResetBoundary;
use serde_json::json;

use super::{
    events::publish_event,
    session::{SessionCoordinator, now_unix_ms},
};
use crate::error::RuntimeError;

const CHECKPOINT_LABEL_PREFIX: &str = "checkpoint:";
const MAX_CHECKPOINT_NAME_BYTES: usize = 128;

/// Durable named checkpoint anchored at a canonical transcript `entry_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRecord {
    pub name: String,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub entry_id: u64,
    pub created_at_unix_ms: u64,
}

/// Summary returned by [`SessionCoordinator::rewind_to_entry`] and
/// [`SessionCoordinator::rewind_to_checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewindResult {
    pub previous_branch_id: BranchId,
    pub new_branch_id: BranchId,
    pub rewound_to_entry_id: u64,
    pub checkpoint_name: Option<String>,
    pub retained_messages: usize,
}

impl SessionCoordinator {
    /// Create a named durable checkpoint at the current active branch tip entry without mutating
    /// canonical transcript history.
    pub async fn create_checkpoint(
        &mut self,
        name: &str,
    ) -> Result<CheckpointRecord, RuntimeError> {
        self.reconcile_interrupted_run().await?;
        let entry_id = self.last_entry_id.ok_or_else(|| {
            RuntimeError::InvalidArgument(
                "cannot create checkpoint on a branch with zero canonical transcript entries"
                    .to_owned(),
            )
        })?;
        self.create_checkpoint_at_entry(name, entry_id).await
    }

    /// Create a named durable checkpoint anchored at any existing historical `entry_id` on the
    /// active branch.
    pub async fn create_checkpoint_at_entry(
        &mut self,
        name: &str,
        entry_id: u64,
    ) -> Result<CheckpointRecord, RuntimeError> {
        self.reconcile_interrupted_run().await?;
        let redacted_name = self.redact_str(name);
        let validated = validate_checkpoint_name(&redacted_name)?;
        if !self.transcript.iter().any(|msg| msg.entry_id == entry_id) {
            return Err(RuntimeError::Sdk(SdkError::NotFound(format!(
                "transcript entry {entry_id} not found on branch {}",
                self.branch_id.as_u64()
            ))));
        }

        let turn_id = self
            .transcript
            .iter()
            .find(|msg| msg.entry_id == entry_id)
            .map_or(self.next_turn_id, |msg| msg.turn_id);
        let journal_entry = self.make_journal_entry(
            turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "checkpoint_created",
                "checkpoint_name": validated,
                "entry_id": entry_id,
            }),
        )?;

        let label_text = format!("{CHECKPOINT_LABEL_PREFIX}{validated}");
        let session_id = self.session_id;
        let branch_id = self.branch_id;
        let fence = self.storage_fence();
        let store = self.store.clone();
        self.needs_reconciliation = true;
        let (entry_label, new_rev) = match tokio::task::spawn_blocking(move || {
            store.set_entry_label_with_journal(&fence, entry_id, &label_text, journal_entry)
        })
        .await
        .map_err(|err| RuntimeError::Internal(format!("checkpoint label task failed: {err}")))
        {
            Ok(Ok(res)) => res,
            Ok(Err(sdk_err)) => {
                if !matches!(sdk_err, SdkError::Internal(_)) {
                    self.needs_reconciliation = false;
                }
                return Err(RuntimeError::from(sdk_err));
            }
            Err(err) => return Err(err),
        };
        self.observed_rev = new_rev;
        self.needs_reconciliation = false;

        Ok(CheckpointRecord {
            name: validated,
            session_id,
            branch_id,
            entry_id,
            created_at_unix_ms: entry_label.updated_at_unix_ms,
        })
    }

    /// List durable checkpoints recorded on the current active branch.
    pub async fn list_checkpoints(&self) -> Result<Vec<CheckpointRecord>, RuntimeError> {
        let session_id = self.session_id;
        let branch_id = self.branch_id;
        let store = self.store.clone();
        let labels =
            tokio::task::spawn_blocking(move || store.list_entry_labels(&session_id, &branch_id))
                .await
                .map_err(|err| {
                    RuntimeError::Internal(format!("checkpoint list task failed: {err}"))
                })??;

        let mut checkpoints = Vec::new();
        for label in labels {
            if let Some(name) = label.label.strip_prefix(CHECKPOINT_LABEL_PREFIX) {
                checkpoints.push(CheckpointRecord {
                    name: name.to_owned(),
                    session_id: label.session_id,
                    branch_id: label.branch_id,
                    entry_id: label.entry_id,
                    created_at_unix_ms: label.updated_at_unix_ms,
                });
            }
        }
        Ok(checkpoints)
    }

    /// Rewind cleanly to a previously named checkpoint by creating and activating a new rewind
    /// branch from the checkpoint's `entry_id` — preserving original canonical history intact.
    pub async fn rewind_to_checkpoint(&mut self, name: &str) -> Result<RewindResult, RuntimeError> {
        let redacted_name = self.redact_str(name);
        let validated = validate_checkpoint_name(&redacted_name)?;
        let checkpoints = self.list_checkpoints().await?;
        let target = checkpoints
            .into_iter()
            .rfind(|cp| cp.name == validated)
            .ok_or_else(|| {
                RuntimeError::Sdk(SdkError::NotFound(format!(
                    "checkpoint `{validated}` not found on branch {}",
                    self.branch_id.as_u64()
                )))
            })?;
        let mut result = self
            .rewind_to_entry(target.entry_id, Some(&format!("checkpoint:{validated}")))
            .await?;
        result.checkpoint_name = Some(validated);
        Ok(result)
    }

    /// Rewind the active session cleanly to any historical `entry_id` on the current branch by
    /// creating a new branch at `entry_id` and activating it — NEVER mutating or deleting
    /// canonical rows on the prior branch.
    pub async fn rewind_to_entry(
        &mut self,
        entry_id: u64,
        reason: Option<&str>,
    ) -> Result<RewindResult, RuntimeError> {
        self.reconcile_interrupted_run().await?;
        let previous_branch_id = self.branch_id;
        let trigger = reason.map_or_else(|| "rewind".to_owned(), |raw| self.redact_str(raw));

        let store = self.store.clone();
        let fence = self.storage_fence();
        self.needs_reconciliation = true;
        let (new_branch_id, rev_after_branch) = match tokio::task::spawn_blocking(move || {
            store.branch_from_entry(&fence, entry_id, Some(&trigger))
        })
        .await
        .map_err(|err| RuntimeError::Internal(format!("rewind branch task failed: {err}")))
        {
            Ok(Ok(res)) => res,
            Ok(Err(sdk_err)) => {
                if !matches!(sdk_err, SdkError::Internal(_)) {
                    self.needs_reconciliation = false;
                }
                return Err(RuntimeError::from(sdk_err));
            }
            Err(err) => return Err(err),
        };
        self.observed_rev = rev_after_branch;

        let mut activate_fence = self.storage_fence();
        activate_fence.branch_id = new_branch_id;
        let store = self.store.clone();
        let rev_after_activate =
            tokio::task::spawn_blocking(move || store.activate_branch(&activate_fence))
                .await
                .map_err(|err| {
                    RuntimeError::Internal(format!("rewind activate task failed: {err}"))
                })??;
        self.observed_rev = rev_after_activate;
        self.needs_reconciliation = false;

        // Switch coordinator state cleanly onto `new_branch_id` and reload its canonical prefix.
        self.branch_id = new_branch_id;
        if let ExecutionContextScope::Session {
            session_id,
            branch_id: _,
        } = self.context_scope
        {
            self.context_scope = ExecutionContextScope::Session {
                session_id,
                branch_id: new_branch_id,
            };
        }

        let reloaded_transcript = self
            .store
            .load_transcript(self.session_id, new_branch_id)
            .await?;
        let journal = self.store.load_journal(self.session_id).await?;
        let max_journal_seq = journal
            .iter()
            .map(|entry| entry.journal_seq)
            .max()
            .unwrap_or(0);
        self.next_journal_seq = self.next_journal_seq.max(max_journal_seq.saturating_add(1));

        self.transcript = reloaded_transcript
            .into_iter()
            .map(|mut msg| {
                msg.content = self.redact_content_blocks(msg.content);
                msg
            })
            .collect();
        self.last_entry_id = self.transcript.last().map(|msg| msg.entry_id);
        self.next_entry_id = self
            .last_entry_id
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.replay_attachments = self
            .store
            .load_replay_attachments(self.session_id, new_branch_id)?;
        self.continuation = None;
        self.active_compacted_transcript = None;
        self.context_reset_after_entry_id = self
            .store
            .latest_reset_boundary(&self.session_id, &new_branch_id)?
            .map_or(0, |boundary| boundary.after_entry_id);
        self.restore_compaction_epoch(&journal, self.context_reset_after_entry_id);

        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);

        publish_event(
            &self.event_tx,
            EngineEvent::SessionReady {
                session_id: self.session_id,
                branch_id: new_branch_id,
                lease_epoch: self.writer_lease_epoch,
            },
        );

        Ok(RewindResult {
            previous_branch_id,
            new_branch_id,
            rewound_to_entry_id: entry_id,
            checkpoint_name: None,
            retained_messages: self.transcript.len(),
        })
    }

    /// Insert a durable in-place context-reset boundary (`/clear`) on the active branch without
    /// destroying prior canonical audit rows, clearing the active provider context window.
    pub async fn clear_context(&mut self, reason: &str) -> Result<ResetBoundary, RuntimeError> {
        self.reconcile_interrupted_run().await?;
        let redacted_reason = self.redact_str(reason);
        let fence = self.storage_fence();
        let store = self.store.clone();
        self.needs_reconciliation = true;
        let (boundary, new_rev) = match tokio::task::spawn_blocking(move || {
            store.insert_reset_boundary(&fence, &redacted_reason)
        })
        .await
        .map_err(|err| RuntimeError::Internal(format!("clear_context task failed: {err}")))
        {
            Ok(Ok(res)) => res,
            Ok(Err(sdk_err)) => {
                if !matches!(sdk_err, SdkError::Internal(_)) {
                    self.needs_reconciliation = false;
                }
                return Err(RuntimeError::from(sdk_err));
            }
            Err(err) => return Err(err),
        };
        self.observed_rev = new_rev;
        self.needs_reconciliation = false;

        self.context_reset_after_entry_id = boundary.after_entry_id;
        self.active_compacted_transcript = None;
        self.continuation = None;

        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);

        // Emit a lightweight audit warning/notification without fabricating transcript rows.
        publish_event(
            &self.event_tx,
            EngineEvent::Warning {
                code: "CONTEXT_RESET_BOUNDARY".to_owned(),
                message: format!(
                    "context reset after entry {} at {} ({})",
                    boundary.after_entry_id,
                    now_unix_ms(),
                    boundary.reason
                ),
            },
        );
        Ok(boundary)
    }
}

fn validate_checkpoint_name(raw: &str) -> Result<String, RuntimeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::InvalidArgument(
            "checkpoint name must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_CHECKPOINT_NAME_BYTES {
        return Err(RuntimeError::InvalidArgument(format!(
            "checkpoint name exceeds max length of {MAX_CHECKPOINT_NAME_BYTES} bytes"
        )));
    }
    if trimmed.bytes().any(|byte| byte == 0) {
        return Err(RuntimeError::InvalidArgument(
            "checkpoint name must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}
