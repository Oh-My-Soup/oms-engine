//! Branches inside of one session.

use oms_contracts::{BranchId, ContractError, SessionHeader, StorageFence};
use oms_sdk::SdkError;
use rusqlite::{Transaction, TransactionBehavior, params};

use super::{
    SqliteSessionStore, branch_copy::copy_branch_tx, fork::has_branch_rows,
    lease::check_and_bump_fence_tx, pending_work::ensure_no_open_work,
};
use crate::schema::{i64_to_u64, sqlite_err, u64_to_i64};

impl SqliteSessionStore {
    /// Copy the branch of the fence into a new branch of the same session. Returns the new branch
    /// and the new revision of the session.
    ///
    /// The new branch goes on where the old one is now, and both change on their own from then on.
    /// Its receipts get IDs of their own, like those of [`Self::fork_session`]. The active branch
    /// of the session stays the same.
    ///
    /// Fails with [`SdkError::InvalidArgument`] if the branch has open work: a dispatch without a
    /// final result, or a provider or tool outcome that was not adopted. Recovery of the session
    /// ends that work.
    pub fn create_branch(&self, fence: &StorageFence) -> Result<(BranchId, u64), SdkError> {
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let revision = check_and_bump_fence_tx(&tx, fence, true)?;
        let message_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM canonical_transcript WHERE session_id = ?1 AND branch_id = ?2",
                params![
                    session_id_i64,
                    u64_to_i64(fence.branch_id.as_u64(), "branch_id")?
                ],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        // A branch without rows would not exist.
        if message_count == 0 {
            return Err(SdkError::NotFound(format!(
                "branch {} of session {} has no messages to copy",
                fence.branch_id.as_u64(),
                fence.session_id.as_u64()
            )));
        }
        ensure_no_open_work(&tx, fence.session_id, fence.branch_id)?;

        let header = load_header_tx(&tx, session_id_i64)?;
        let branch_id = next_branch_id_tx(&tx, session_id_i64, header.active_branch_id)?;
        copy_branch_tx(
            &tx,
            (fence.session_id, fence.branch_id),
            &header.context_scope,
            (fence.session_id, branch_id),
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok((branch_id, revision))
    }

    /// Make the branch of the fence the one that a later resume of the session opens. Returns the
    /// new revision of the session.
    pub fn activate_branch(&self, fence: &StorageFence) -> Result<u64, SdkError> {
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let revision = check_and_bump_fence_tx(&tx, fence, true)?;
        let mut header = load_header_tx(&tx, session_id_i64)?;
        if header.active_branch_id != fence.branch_id
            && !has_branch_rows(&tx, fence.session_id, fence.branch_id)?
        {
            return Err(SdkError::NotFound(format!(
                "session {} has no branch {}",
                fence.session_id.as_u64(),
                fence.branch_id.as_u64()
            )));
        }
        header.active_branch_id = fence.branch_id;
        let header_json = serde_json::to_string(&header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;
        tx.execute(
            "UPDATE sessions SET header_json = ?1 WHERE session_id = ?2",
            params![header_json, session_id_i64],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(revision)
    }
}

/// Read the header as the fence check left it.
fn load_header_tx(tx: &Transaction<'_>, session_id_i64: i64) -> Result<SessionHeader, SdkError> {
    let header_json: String = tx
        .query_row(
            "SELECT header_json FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))
}

/// A branch ID above all that the session has or had.
fn next_branch_id_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    active_branch_id: BranchId,
) -> Result<BranchId, SdkError> {
    let highest_stored: i64 = tx
        .query_row(
            "SELECT MAX(
                 COALESCE((SELECT MAX(branch_id) FROM canonical_transcript WHERE session_id = ?1), 0),
                 COALESCE((SELECT MAX(branch_id) FROM execution_journal WHERE session_id = ?1), 0),
                 COALESCE((SELECT MAX(branch_id) FROM injection_receipts WHERE session_id = ?1), 0)
             )",
            params![session_id_i64],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    i64_to_u64(highest_stored, "branch_id")?
        .max(active_branch_id.as_u64())
        .checked_add(1)
        .map(BranchId::new)
        .ok_or(SdkError::Contract(ContractError::IdOverflow("branch_id")))
}
