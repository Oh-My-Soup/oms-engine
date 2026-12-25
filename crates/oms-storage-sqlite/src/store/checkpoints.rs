//! Durable named session checkpoints anchored at canonical transcript entries.

use oms_contracts::{BranchId, JournalEntry, SessionId, StorageFence};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSessionStore, journal::insert_journal_entry_tx, lease::check_and_bump_fence_tx,
    session_management::validate_bounded_text,
};
use crate::schema::{i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64};

/// Durable named checkpoint anchored at a canonical transcript entry on a branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCheckpoint {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub name: String,
    pub entry_id: u64,
    pub created_at_unix_ms: u64,
}

impl SqliteSessionStore {
    /// Create a durable named checkpoint at `entry_id` on `(fence.session_id, fence.branch_id)`
    /// under atomic fenced CAS, returning `(checkpoint, new_revision)`.
    ///
    /// Fails closed with [`SdkError::FenceConflict`] if a checkpoint with the same `name` already
    /// exists on `(fence.session_id, fence.branch_id)`. Multiple distinct checkpoint names may
    /// sit at the same `entry_id`, and checkpoints never modify `entry_labels`.
    pub fn create_checkpoint(
        &self,
        fence: &StorageFence,
        name: &str,
        entry_id: u64,
    ) -> Result<(StoredCheckpoint, u64), SdkError> {
        self.create_checkpoint_inner(fence, name, entry_id, None)
    }

    /// Atomically create a durable named checkpoint at `entry_id` AND append `journal_entry`
    /// under a single fenced CAS transaction, returning `(checkpoint, new_revision)`.
    ///
    /// Fails closed with [`SdkError::FenceConflict`] if a checkpoint with the same `name` already
    /// exists on `(fence.session_id, fence.branch_id)`.
    pub fn create_checkpoint_with_journal(
        &self,
        fence: &StorageFence,
        name: &str,
        entry_id: u64,
        journal_entry: JournalEntry,
    ) -> Result<(StoredCheckpoint, u64), SdkError> {
        if journal_entry.session_id != fence.session_id
            || journal_entry.branch_id != fence.branch_id
        {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                journal_entry.session_id,
                journal_entry.branch_id,
                fence.session_id,
                fence.branch_id
            )));
        }
        self.create_checkpoint_inner(fence, name, entry_id, Some(journal_entry))
    }

    fn create_checkpoint_inner(
        &self,
        fence: &StorageFence,
        name: &str,
        entry_id: u64,
        journal_entry: Option<JournalEntry>,
    ) -> Result<(StoredCheckpoint, u64), SdkError> {
        if entry_id == 0 {
            return Err(SdkError::InvalidArgument(
                "entry_id must be >= 1".to_owned(),
            ));
        }
        let validated_name = validate_bounded_text("checkpoint name", name)?;
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let entry_i64 = u64_to_i64(entry_id, "entry_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let entry_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                params![sid_i64, bid_i64, entry_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if entry_exists.is_none() {
            return Err(SdkError::NotFound(format!(
                "entry {entry_id} not found on branch {} of session {}",
                fence.branch_id, fence.session_id
            )));
        }

        let created_at = now_unix_ms();
        tx.execute(
            "INSERT INTO session_checkpoints
                (session_id, branch_id, name, entry_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                sid_i64,
                bid_i64,
                &validated_name,
                entry_i64,
                u64_to_i64(created_at, "created_at")?
            ],
        )
        .map_err(|err| match &err {
            rusqlite::Error::SqliteFailure(code, _)
                if code.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                SdkError::FenceConflict(format!(
                    "checkpoint `{validated_name}` already exists on branch {} of session {}",
                    fence.branch_id, fence.session_id
                ))
            }
            _ => sqlite_err(err),
        })?;

        if let Some(entry) = journal_entry {
            insert_journal_entry_tx(&tx, entry)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok((
            StoredCheckpoint {
                session_id: fence.session_id,
                branch_id: fence.branch_id,
                name: validated_name,
                entry_id,
                created_at_unix_ms: created_at,
            },
            new_rev,
        ))
    }

    /// List all durable checkpoints on `(session_id, branch_id)` ordered by
    /// `entry_id ASC, created_at ASC, name ASC`.
    pub fn list_checkpoints(
        &self,
        session_id: &SessionId,
        branch_id: &BranchId,
    ) -> Result<Vec<StoredCheckpoint>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT name, entry_id, created_at
                 FROM session_checkpoints
                 WHERE session_id = ?1 AND branch_id = ?2
                 ORDER BY entry_id ASC, created_at ASC, name ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sid_i64, bid_i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut checkpoints = Vec::new();
        for row in rows {
            let (name, entry_i64, created_i64) = row.map_err(sqlite_err)?;
            checkpoints.push(StoredCheckpoint {
                session_id: *session_id,
                branch_id: *branch_id,
                name,
                entry_id: i64_to_u64(entry_i64, "entry_id")?,
                created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
            });
        }
        Ok(checkpoints)
    }

    /// Delete a durable named checkpoint on `(fence.session_id, fence.branch_id)` under atomic
    /// fenced CAS, returning `(deleted, new_revision)`.
    pub fn delete_checkpoint(
        &self,
        fence: &StorageFence,
        name: &str,
    ) -> Result<(bool, u64), SdkError> {
        self.delete_checkpoint_inner(fence, name, None)
    }

    /// Atomically delete a durable named checkpoint AND append `journal_entry` under a single
    /// fenced CAS transaction, returning `(deleted, new_revision)`.
    pub fn delete_checkpoint_with_journal(
        &self,
        fence: &StorageFence,
        name: &str,
        journal_entry: JournalEntry,
    ) -> Result<(bool, u64), SdkError> {
        if journal_entry.session_id != fence.session_id
            || journal_entry.branch_id != fence.branch_id
        {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                journal_entry.session_id,
                journal_entry.branch_id,
                fence.session_id,
                fence.branch_id
            )));
        }
        self.delete_checkpoint_inner(fence, name, Some(journal_entry))
    }

    fn delete_checkpoint_inner(
        &self,
        fence: &StorageFence,
        name: &str,
        journal_entry: Option<JournalEntry>,
    ) -> Result<(bool, u64), SdkError> {
        let validated_name = validate_bounded_text("checkpoint name", name)?;
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        let removed = tx
            .execute(
                "DELETE FROM session_checkpoints
                 WHERE session_id = ?1 AND branch_id = ?2 AND name = ?3",
                params![sid_i64, bid_i64, &validated_name],
            )
            .map_err(sqlite_err)?;
        if removed > 0 {
            if let Some(entry) = journal_entry {
                insert_journal_entry_tx(&tx, entry)?;
            }
        }
        tx.commit().map_err(sqlite_err)?;
        Ok((removed > 0, new_rev))
    }

    /// Move an existing named checkpoint on `(fence.session_id, fence.branch_id)` to a new
    /// canonical `entry_id` under atomic fenced CAS, returning `(checkpoint, new_revision)`.
    ///
    /// Fails closed with [`SdkError::NotFound`] if either the checkpoint name or `entry_id` does
    /// not exist on `(fence.session_id, fence.branch_id)`.
    pub fn move_checkpoint(
        &self,
        fence: &StorageFence,
        name: &str,
        entry_id: u64,
    ) -> Result<(StoredCheckpoint, u64), SdkError> {
        self.move_checkpoint_inner(fence, name, entry_id, None)
    }

    /// Atomically move an existing named checkpoint to `entry_id` AND append `journal_entry`
    /// under a single fenced CAS transaction, returning `(checkpoint, new_revision)`.
    pub fn move_checkpoint_with_journal(
        &self,
        fence: &StorageFence,
        name: &str,
        entry_id: u64,
        journal_entry: JournalEntry,
    ) -> Result<(StoredCheckpoint, u64), SdkError> {
        if journal_entry.session_id != fence.session_id
            || journal_entry.branch_id != fence.branch_id
        {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                journal_entry.session_id,
                journal_entry.branch_id,
                fence.session_id,
                fence.branch_id
            )));
        }
        self.move_checkpoint_inner(fence, name, entry_id, Some(journal_entry))
    }

    fn move_checkpoint_inner(
        &self,
        fence: &StorageFence,
        name: &str,
        entry_id: u64,
        journal_entry: Option<JournalEntry>,
    ) -> Result<(StoredCheckpoint, u64), SdkError> {
        if entry_id == 0 {
            return Err(SdkError::InvalidArgument(
                "entry_id must be >= 1".to_owned(),
            ));
        }
        let validated_name = validate_bounded_text("checkpoint name", name)?;
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let entry_i64 = u64_to_i64(entry_id, "entry_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let entry_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                params![sid_i64, bid_i64, entry_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if entry_exists.is_none() {
            return Err(SdkError::NotFound(format!(
                "entry {entry_id} not found on branch {} of session {}",
                fence.branch_id, fence.session_id
            )));
        }

        let created_at = now_unix_ms();
        let updated = tx
            .execute(
                "UPDATE session_checkpoints
                 SET entry_id = ?4, created_at = ?5
                 WHERE session_id = ?1 AND branch_id = ?2 AND name = ?3",
                params![
                    sid_i64,
                    bid_i64,
                    &validated_name,
                    entry_i64,
                    u64_to_i64(created_at, "created_at")?
                ],
            )
            .map_err(sqlite_err)?;
        if updated == 0 {
            return Err(SdkError::NotFound(format!(
                "checkpoint `{validated_name}` not found on branch {} of session {}",
                fence.branch_id, fence.session_id
            )));
        }

        if let Some(entry) = journal_entry {
            insert_journal_entry_tx(&tx, entry)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok((
            StoredCheckpoint {
                session_id: fence.session_id,
                branch_id: fence.branch_id,
                name: validated_name,
                entry_id,
                created_at_unix_ms: created_at,
            },
            new_rev,
        ))
    }
}
