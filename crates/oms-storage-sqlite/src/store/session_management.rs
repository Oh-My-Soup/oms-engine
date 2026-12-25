//! Session lifecycle deletion, pinning, UUID helpers, durable in-place context-reset
//! boundaries (`/clear`), and entry bookmark labels.

use oms_contracts::{BranchId, CanonicalMessage, JournalEntry, SessionId, StorageFence};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSessionStore, journal::insert_journal_entry_tx, lease::check_and_bump_fence_tx,
    store_counters::advance_session_id_counter_tx,
};
use crate::schema::{
    MoveState, deterministic_session_uuid, i64_to_u64, now_unix_ms, session_blob_scope, sqlite_err,
    u64_to_i64, validate_session_uuid,
};

/// Maximum length in bytes for a context-reset reason or entry bookmark label (`CS-37`).
pub const MAX_SESSION_LABEL_BYTES: usize = 256;

/// Summary returned by [`SqliteSessionStore::delete_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedSessionReport {
    pub session_id: SessionId,
    pub removed_blobs: usize,
    pub freed_bytes: u64,
}

/// Durable in-place context-reset boundary inserted by `/clear` without destroying prior audit rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetBoundary {
    pub seq: u64,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub after_entry_id: u64,
    pub reason: String,
    pub created_at_unix_ms: u64,
}

/// Named bookmark label attached to a canonical transcript entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryLabel {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub entry_id: u64,
    pub label: String,
    pub updated_at_unix_ms: u64,
}

impl SqliteSessionStore {
    /// Cleanly delete an `Active` or `MovedOut` session, all its dependent rows, and any scoped
    /// blobs that are no longer referenced by any other session scope in a single atomic
    /// `BEGIN IMMEDIATE` transaction.
    ///
    /// Refuses fail-closed to delete any session whose [`MoveState`] is in an in-flight or
    /// non-deletable 2PC state (`Frozen`, `PreparingMove`, `PreparedInbound`, `AbortedInbound`).
    /// Records a `deleted_sessions` tombstone (`was_moved_out = 1` for `MovedOut` stubs so a
    /// newer return move remains permitted while local ID reuse stays blocked), advances the
    /// monotonic session ID counter, and preserves `session_move_tx_history` for 2PC replay
    /// protection. Shared blobs still authorized for another session/fork are preserved.
    pub fn delete_session(&self, session_id: &SessionId) -> Result<DeletedSessionReport, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let sess_scope = session_blob_scope(*session_id);
        let branch_scope_pattern = format!("scope:session:{}:branch:%", session_id.as_u64());

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let session_meta_opt: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT move_state, session_uuid FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?;
        let Some((move_state_str, session_uuid_opt)) = session_meta_opt else {
            return Err(SdkError::NotFound(format!(
                "session {session_id} not found"
            )));
        };
        let move_state = MoveState::from_db_str(&move_state_str)?;
        if matches!(
            move_state,
            MoveState::Frozen
                | MoveState::PreparingMove
                | MoveState::PreparedInbound
                | MoveState::AbortedInbound
        ) {
            return Err(SdkError::FenceConflict(format!(
                "cannot delete session {session_id} while move_state is {}",
                move_state.as_str()
            )));
        }

        let candidate_blobs: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT DISTINCT blob_ref FROM blob_scopes
                     WHERE session_scope = ?1 OR session_scope LIKE ?2",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![&sess_scope, &branch_scope_pattern], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(sqlite_err)?
        };

        // Deleting from `sessions` cascades across transcript, journal, receipts, retention,
        // replay attachments, branch_metadata, entry_labels, session_checkpoints, session_notes,
        // and context_reset_boundaries. Keep `session_move_tx_history` intact so delayed 2PC
        // prepares for already-ended moves are still rejected.
        tx.execute(
            "DELETE FROM sessions WHERE session_id = ?1",
            params![sid_i64],
        )
        .map_err(sqlite_err)?;
        tx.execute(
            "DELETE FROM session_move_node_state WHERE session_id = ?1",
            params![sid_i64],
        )
        .map_err(sqlite_err)?;

        let tombstone_uuid =
            session_uuid_opt.unwrap_or_else(|| deterministic_session_uuid(*session_id));
        let was_moved_out = i64::from(move_state == MoveState::MovedOut);
        tx.execute(
            "INSERT OR REPLACE INTO deleted_sessions (session_id, session_uuid, deleted_at, was_moved_out)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                sid_i64,
                tombstone_uuid,
                u64_to_i64(now_unix_ms(), "deleted_at")?,
                was_moved_out
            ],
        )
        .map_err(sqlite_err)?;
        advance_session_id_counter_tx(&tx, *session_id)?;

        tx.execute(
            "DELETE FROM blob_scopes
             WHERE session_scope = ?1 OR session_scope LIKE ?2",
            params![&sess_scope, &branch_scope_pattern],
        )
        .map_err(sqlite_err)?;

        let mut removed_blobs: usize = 0;
        let mut freed_bytes: u64 = 0;
        for blob_ref in candidate_blobs {
            let freed: Option<i64> = tx
                .query_row(
                    "DELETE FROM blobs
                     WHERE blob_ref = ?1
                       AND NOT EXISTS (SELECT 1 FROM blob_scopes WHERE blob_ref = ?1)
                     RETURNING LENGTH(bytes)",
                    params![blob_ref],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            if let Some(len_i64) = freed {
                removed_blobs = removed_blobs.saturating_add(1);
                freed_bytes = freed_bytes.saturating_add(i64_to_u64(len_i64, "LENGTH(bytes)")?);
            }
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(DeletedSessionReport {
            session_id: *session_id,
            removed_blobs,
            freed_bytes,
        })
    }

    /// Pin or unpin a session so pinned sessions are surfaced prominently in summaries and lists.
    pub fn set_session_pin(&self, session_id: &SessionId, pinned: bool) -> Result<(), SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        ensure_session_mutable_tx(&tx, *session_id)?;
        tx.execute(
            "UPDATE sessions SET pinned = ?1 WHERE session_id = ?2",
            params![i64::from(pinned), sid_i64],
        )
        .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Return whether `session_id` is currently pinned.
    pub fn is_session_pinned(&self, session_id: &SessionId) -> Result<bool, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<i64> = conn
            .query_row(
                "SELECT pinned FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        let pinned_int =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        Ok(pinned_int != 0)
    }

    /// Assign an explicit canonical UUID (`8-4-4-4-12` hex) to an existing session.
    pub fn set_session_uuid(&self, session_id: &SessionId, uuid: &str) -> Result<String, SdkError> {
        let normalized = validate_session_uuid(uuid)?;
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        ensure_session_mutable_tx(&tx, *session_id)?;
        tx.execute(
            "UPDATE sessions SET session_uuid = ?1 WHERE session_id = ?2",
            params![&normalized, sid_i64],
        )
        .map_err(|err| match &err {
            rusqlite::Error::SqliteFailure(code, _)
                if code.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                SdkError::FenceConflict(format!(
                    "session UUID `{normalized}` is already assigned to another session"
                ))
            }
            _ => sqlite_err(err),
        })?;
        tx.commit().map_err(sqlite_err)?;
        Ok(normalized)
    }

    /// Read the stable canonical UUID of `session_id` (deriving the deterministic UUID if a
    /// legacy row had `NULL`).
    pub fn session_uuid(&self, session_id: &SessionId) -> Result<String, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT session_uuid FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        let opt =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        Ok(opt.unwrap_or_else(|| deterministic_session_uuid(*session_id)))
    }

    /// Insert a durable in-place context-reset boundary (`/clear`) after the current tip entry of
    /// `(fence.session_id, fence.branch_id)` under atomic fenced CAS without deleting or mutating
    /// any prior canonical transcript or execution journal audit rows.
    ///
    /// Also invalidates any persisted ephemeral provider continuation (`continuation_json = NULL`)
    /// and returns `(boundary, new_revision)`.
    pub fn insert_reset_boundary(
        &self,
        fence: &StorageFence,
        reason: &str,
    ) -> Result<(ResetBoundary, u64), SdkError> {
        let validated_reason = validate_bounded_text("reset reason", reason)?;
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let after_entry_i64: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(entry_id), 0)
                 FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2",
                params![sid_i64, bid_i64],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        let created_at = now_unix_ms();

        tx.execute(
            "INSERT INTO context_reset_boundaries
                (session_id, branch_id, after_entry_id, reason, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                sid_i64,
                bid_i64,
                after_entry_i64,
                validated_reason,
                u64_to_i64(created_at, "created_at")?
            ],
        )
        .map_err(sqlite_err)?;
        let seq_i64 = tx.last_insert_rowid();

        tx.execute(
            "UPDATE sessions SET continuation_json = NULL WHERE session_id = ?1",
            params![sid_i64],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok((
            ResetBoundary {
                seq: i64_to_u64(seq_i64, "seq")?,
                session_id: fence.session_id,
                branch_id: fence.branch_id,
                after_entry_id: i64_to_u64(after_entry_i64, "after_entry_id")?,
                reason: validated_reason,
                created_at_unix_ms: created_at,
            },
            new_rev,
        ))
    }

    /// Load all durable context-reset boundaries recorded on `(session_id, branch_id)` in order.
    pub fn load_reset_boundaries(
        &self,
        session_id: &SessionId,
        branch_id: &BranchId,
    ) -> Result<Vec<ResetBoundary>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, after_entry_id, reason, created_at
                 FROM context_reset_boundaries
                 WHERE session_id = ?1 AND branch_id = ?2
                 ORDER BY seq ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sid_i64, bid_i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (seq_i64, after_i64, reason, created_i64) = row.map_err(sqlite_err)?;
            out.push(ResetBoundary {
                seq: i64_to_u64(seq_i64, "seq")?,
                session_id: *session_id,
                branch_id: *branch_id,
                after_entry_id: i64_to_u64(after_i64, "after_entry_id")?,
                reason,
                created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
            });
        }
        Ok(out)
    }

    /// Return the most recent durable context-reset boundary on `(session_id, branch_id)`, if any.
    pub fn latest_reset_boundary(
        &self,
        session_id: &SessionId,
        branch_id: &BranchId,
    ) -> Result<Option<ResetBoundary>, SdkError> {
        Ok(self.load_reset_boundaries(session_id, branch_id)?.pop())
    }

    /// Load canonical messages on `(session_id, branch_id)` strictly after the most recent
    /// context-reset boundary (or the entire branch transcript when no reset boundary exists).
    pub fn load_active_transcript_since_reset(
        &self,
        session_id: &SessionId,
        branch_id: &BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let conn = self.lock_conn()?;
        // One statement, so that no other connection can add a boundary between two reads.
        let mut stmt = conn
            .prepare(
                "SELECT message_json FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2 AND entry_id > COALESCE(
                     (SELECT after_entry_id FROM context_reset_boundaries
                      WHERE session_id = ?1 AND branch_id = ?2
                      ORDER BY seq DESC LIMIT 1),
                     0)
                 ORDER BY entry_id ASC, seq ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sid_i64, bid_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        let mut messages = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let message: CanonicalMessage = serde_json::from_str(&json)
                .map_err(|err| SdkError::Internal(format!("corrupt message_json: {err}")))?;
            messages.push(message);
        }
        Ok(messages)
    }

    /// Attach or replace a bookmark label on `(fence.session_id, fence.branch_id, entry_id)`
    /// under atomic fenced CAS, returning `(entry_label, new_revision)`.
    pub fn set_entry_label(
        &self,
        fence: &StorageFence,
        entry_id: u64,
        label: &str,
    ) -> Result<(EntryLabel, u64), SdkError> {
        self.set_entry_label_inner(fence, entry_id, label, None)
    }

    /// Atomically attach or replace a bookmark label on `(fence.session_id, fence.branch_id,
    /// entry_id)` AND append `journal_entry` under a single fenced CAS transaction, returning
    /// `(entry_label, new_revision)`.
    pub fn set_entry_label_with_journal(
        &self,
        fence: &StorageFence,
        entry_id: u64,
        label: &str,
        journal_entry: JournalEntry,
    ) -> Result<(EntryLabel, u64), SdkError> {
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
        self.set_entry_label_inner(fence, entry_id, label, Some(journal_entry))
    }

    fn set_entry_label_inner(
        &self,
        fence: &StorageFence,
        entry_id: u64,
        label: &str,
        journal_entry: Option<JournalEntry>,
    ) -> Result<(EntryLabel, u64), SdkError> {
        if entry_id == 0 {
            return Err(SdkError::InvalidArgument(
                "entry_id must be >= 1".to_owned(),
            ));
        }
        let validated_label = validate_bounded_text("entry label", label)?;
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let entry_i64 = u64_to_i64(entry_id, "entry_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                params![sid_i64, bid_i64, entry_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if exists.is_none() {
            return Err(SdkError::NotFound(format!(
                "entry {entry_id} not found on branch {} of session {}",
                fence.branch_id, fence.session_id
            )));
        }

        let updated_at = now_unix_ms();
        tx.execute(
            "INSERT INTO entry_labels (session_id, branch_id, entry_id, label, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (session_id, branch_id, entry_id)
             DO UPDATE SET label = excluded.label, updated_at = excluded.updated_at",
            params![
                sid_i64,
                bid_i64,
                entry_i64,
                validated_label,
                u64_to_i64(updated_at, "updated_at")?
            ],
        )
        .map_err(sqlite_err)?;

        if let Some(entry) = journal_entry {
            insert_journal_entry_tx(&tx, entry)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok((
            EntryLabel {
                session_id: fence.session_id,
                branch_id: fence.branch_id,
                entry_id,
                label: validated_label,
                updated_at_unix_ms: updated_at,
            },
            new_rev,
        ))
    }

    /// List all entry bookmark labels on `(session_id, branch_id)` ordered by `entry_id ASC`.
    pub fn list_entry_labels(
        &self,
        session_id: &SessionId,
        branch_id: &BranchId,
    ) -> Result<Vec<EntryLabel>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT entry_id, label, updated_at
                 FROM entry_labels
                 WHERE session_id = ?1 AND branch_id = ?2
                 ORDER BY entry_id ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sid_i64, bid_i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut labels = Vec::new();
        for row in rows {
            let (entry_i64, label, updated_i64) = row.map_err(sqlite_err)?;
            labels.push(EntryLabel {
                session_id: *session_id,
                branch_id: *branch_id,
                entry_id: i64_to_u64(entry_i64, "entry_id")?,
                label,
                updated_at_unix_ms: i64_to_u64(updated_i64, "updated_at")?,
            });
        }
        Ok(labels)
    }

    /// Remove any bookmark label on `(fence.session_id, fence.branch_id, entry_id)` under atomic
    /// fenced CAS. Returns `(existed, new_revision)`.
    pub fn clear_entry_label(
        &self,
        fence: &StorageFence,
        entry_id: u64,
    ) -> Result<(bool, u64), SdkError> {
        if entry_id == 0 {
            return Err(SdkError::InvalidArgument(
                "entry_id must be >= 1".to_owned(),
            ));
        }
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let entry_i64 = u64_to_i64(entry_id, "entry_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        let deleted = tx
            .execute(
                "DELETE FROM entry_labels
                 WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                params![sid_i64, bid_i64, entry_i64],
            )
            .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok((deleted > 0, new_rev))
    }
}

/// Refuse to change a session whose state is part of a move. Its metadata is in the digest of the
/// move, so a destination could not finish a move that is already decided.
fn ensure_session_mutable_tx(tx: &Transaction<'_>, session_id: SessionId) -> Result<(), SdkError> {
    let move_state: String = tx
        .query_row(
            "SELECT move_state FROM sessions WHERE session_id = ?1",
            params![u64_to_i64(session_id.as_u64(), "session_id")?],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?
        .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
    if !MoveState::from_db_str(&move_state)?.permits_mutation() {
        return Err(SdkError::FenceConflict(format!(
            "cannot change session {session_id} while its move_state is {move_state}"
        )));
    }
    Ok(())
}

/// Fail closed if `session_id` was previously deleted and recorded in `deleted_sessions`.
pub(crate) fn ensure_session_not_deleted_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let deleted: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM deleted_sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if deleted.is_some() {
        return Err(SdkError::FenceConflict(format!(
            "session {session_id} was previously deleted and its ID cannot be reused"
        )));
    }
    Ok(())
}

/// Fail closed for an inbound 2PC move if `session_id` was locally deleted while NOT in
/// `MovedOut`. If the deleted row had `was_moved_out == 1`, a newer move returning the session
/// back to this node is permitted (delayed prepares of the older move are already blocked by
/// `session_move_tx_history`).
pub(crate) fn ensure_session_not_deleted_for_move_in_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let was_moved_out: Option<i64> = tx
        .query_row(
            "SELECT was_moved_out FROM deleted_sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if was_moved_out == Some(0) {
        return Err(SdkError::FenceConflict(format!(
            "session {session_id} was previously deleted and its ID cannot be reused"
        )));
    }
    Ok(())
}

/// Check a label, checkpoint name or reset reason that another store has written. The calls that
/// create these texts trim them first, so padding is refused too, or it would get around the limit.
pub(crate) fn validate_stored_text(field: &str, text: &str) -> Result<(), SdkError> {
    if validate_bounded_text(field, text)? != text {
        return Err(SdkError::InvalidArgument(format!(
            "{field} must not start or end with whitespace"
        )));
    }
    Ok(())
}

pub(super) fn validate_bounded_text(field: &str, raw: &str) -> Result<String, SdkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SdkError::InvalidArgument(format!(
            "{field} must not be empty"
        )));
    }
    if trimmed.len() > MAX_SESSION_LABEL_BYTES {
        return Err(SdkError::InvalidArgument(format!(
            "{field} exceeds maximum length of {MAX_SESSION_LABEL_BYTES} bytes"
        )));
    }
    if trimmed.bytes().any(|byte| byte == 0) {
        return Err(SdkError::InvalidArgument(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    Ok(trimmed.to_owned())
}
