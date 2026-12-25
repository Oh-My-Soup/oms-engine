//! Changes of the stored session that are not part of a run: its title and its branches.

use oms_contracts::{BranchId, StorageFence};
use oms_sdk::SdkError;
use oms_storage_sqlite::SqliteSessionStore;

use super::session::SessionCoordinator;
use crate::error::RuntimeError;

impl SessionCoordinator {
    /// Name the session. The title is redacted like the transcript. Returns the title as it was
    /// stored.
    pub async fn set_title(&mut self, title: &str) -> Result<String, RuntimeError> {
        let title = self.redact_str(title);
        let stored = title.clone();
        self.change_session(move |store, fence| Ok(((), store.update_title(fence, stored)?)))
            .await?;
        Ok(title)
    }

    /// Copy the branch of this coordinator into a new branch of the same session. This coordinator
    /// stays on its branch. To use the new one, recover the session with its ID.
    pub async fn create_branch(&mut self) -> Result<BranchId, RuntimeError> {
        let branch_id = self
            .change_session(SqliteSessionStore::create_branch)
            .await?;
        // The copy of a compaction epoch has taken a number of the journal, so the next run must
        // read it again.
        self.needs_reconciliation = true;
        Ok(branch_id)
    }

    /// Make the branch of this coordinator the one that a later resume of the session opens.
    pub async fn activate_branch(&mut self) -> Result<(), RuntimeError> {
        self.change_session(|store, fence| Ok(((), store.activate_branch(fence)?)))
            .await
    }

    /// Run a change that returns the new revision of the session.
    pub(super) async fn change_session<T: Send + 'static>(
        &mut self,
        change: impl FnOnce(&SqliteSessionStore, &StorageFence) -> Result<(T, u64), SdkError>
        + Send
        + 'static,
    ) -> Result<T, RuntimeError> {
        self.reconcile_interrupted_run().await?;
        let store = self.store.clone();
        let fence = self.storage_fence();
        // If the caller drops this future now, the next run catches up with the change.
        self.needs_reconciliation = true;
        let changed = tokio::task::spawn_blocking(move || change(&store, &fence))
            .await
            .map_err(|error| {
                RuntimeError::Internal(format!("storage change task failed: {error}"))
            })?;
        let (value, revision) = changed?;
        self.observed_rev = revision;
        self.needs_reconciliation = false;
        Ok(value)
    }
}
