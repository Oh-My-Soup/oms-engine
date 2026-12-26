//! Deletion of a memory scope from the session database and the memory backends
//! (RFC-0001 §4.4 Slot 2, deletion overrides cache).

use std::sync::Arc;

use oms_contracts::{EffectLifecycleState, ExecutionContextScope, StorageFence};
use oms_kernel::KernelError;
use oms_memory_local::PromptPlanner;
use oms_sdk::{MemorySystem, SdkError};
use oms_storage_sqlite::{GroupedExchangeCommit, MemoryErasure, SqliteSessionStore};
use serde_json::json;

use super::session::SessionCoordinator;
use crate::error::RuntimeError;

/// Delete everything that OMS remembers in `scope`, without a running session.
///
/// The session database is first, in one transaction: once it is done, no pending record of the
/// scope can reach a backend any more. Then every backend in `backends` deletes the scope, also if
/// another one fails. On an error, call it again: every step can be repeated. Conversations stay in
/// their sessions.
///
/// Another open session of the scope loses its lease, so its next write fails and it has to be
/// resumed. In a running session, use [`SessionCoordinator::erase_memory_scope`].
pub async fn erase_memory_scope(
    store: &SqliteSessionStore,
    backends: &[Arc<dyn MemorySystem>],
    scope: &ExecutionContextScope,
) -> Result<MemoryErasure, RuntimeError> {
    let erasure = erase_stored_memory(store, scope, None).await?;
    let mut first_error: Option<SdkError> = None;
    for backend in backends {
        if let Err(error) = backend.delete_scope(scope).await {
            first_error.get_or_insert(error);
        }
    }
    match first_error {
        Some(error) => Err(error.into()),
        None => Ok(erasure),
    }
}

async fn erase_stored_memory(
    store: &SqliteSessionStore,
    scope: &ExecutionContextScope,
    fence: Option<StorageFence>,
) -> Result<MemoryErasure, RuntimeError> {
    let store = store.clone();
    let scope = scope.clone();
    let erased =
        tokio::task::spawn_blocking(move || store.erase_memory_scope(&scope, fence.as_ref()))
            .await
            .map_err(|error| {
                RuntimeError::Internal(format!("memory erasure task failed: {error}"))
            })?;
    Ok(erased?)
}

impl SessionCoordinator {
    /// Honor a user deletion override for `scope`: erases frozen receipt blobs, retention records
    /// and replay payloads in SQLite under the session fence, deletes from the memory backend,
    /// drops the continuation and the replay attachments, and bumps the prompt cache epoch
    /// (RFC-0001 §4.4 Slot 2). Returns the IDs of the erased receipts.
    ///
    /// On an error, or if the returned future is dropped, call it again. Until it succeeds, this
    /// session can still use memory of the scope.
    pub async fn erase_memory_scope(
        &mut self,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<String>, RuntimeError> {
        self.reconcile_interrupted_run().await?;
        let pass_lock = self.retention.pass_lock();
        let _no_delivery = pass_lock.lock().await;

        // Everything in this process that can quote the memory goes first, because the storage
        // also finishes if nobody waits for its answer.
        if !self.revoked_scopes.contains(scope) {
            self.revoked_scopes.push(scope.clone());
        }
        self.continuation = None;
        self.replay_attachments.clear();
        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);

        // Set while an answer of the storage is missing, so that the next run catches up with it.
        self.needs_reconciliation = true;
        let erasure = erase_stored_memory(&self.store, scope, Some(self.storage_fence())).await?;
        if let Some(revision) = erasure.revision {
            self.observed_rev = revision;
        }

        let erase_journal = self.make_journal_entry(
            self.next_turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "memory_scope_erased",
                "erased_count": erasure.erased_receipts.len(),
            }),
        )?;
        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![erase_journal],
            canonical_messages: Vec::new(),
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            continuation_update: Some(None),
            id_counters: Some(self.current_id_counters()),
            replay_attachments: Vec::new(),
        };
        // Best effort: the erasure itself is committed.
        if let Ok(new_rev) = self.commit_grouped_exchange_atomic_async(commit).await {
            self.observed_rev = new_rev;
            self.needs_reconciliation = false;
        }

        let backend_erased_at_ms = if let Some(local_memory) = &self.local_memory {
            let mem = Arc::clone(local_memory);
            let scope_owned = scope.clone();
            let erased_at = tokio::task::spawn_blocking(move || {
                mem.delete_scope_returning_timestamp(&scope_owned)
            })
            .await
            .map_err(|error| {
                RuntimeError::Internal(format!("local memory deletion task failed: {error}"))
            })??;
            Some(erased_at)
        } else if let Some(memory) = &self.memory {
            memory.delete_scope(scope).await?;
            None
        } else {
            None
        };
        // Advance the coordinator's post-erasure timestamp floor strictly above `now`, any
        // future-clamped erasure timestamp persisted by the memory backend, and any future-dated
        // SQLite outbox/receipt row erased above so subsequent exchanges are never rejected by a
        // clock-rollback erasure tombstone.
        let floor_base = super::session::now_unix_ms()
            .max(backend_erased_at_ms.unwrap_or(0))
            .max(erasure.max_erased_timestamp_ms.unwrap_or(0));
        self.post_erasure_timestamp_floor_ms = self
            .post_erasure_timestamp_floor_ms
            .max(floor_base.saturating_add(1));
        Ok(erasure.erased_receipts)
    }
}
