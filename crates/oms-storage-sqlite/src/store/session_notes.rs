//! Durable compaction-surviving `session_notes` persistence (`SessionNote`).
//!
//! All mutating CRUD operations execute under atomic [`StorageFence`] write-lease + `MoveState`
//! CAS fencing (`R13`/`R14`) so prompt-injected notes cannot be modified by stale writers or
//! during 2PC session moves.

use oms_contracts::{
    ContractError, MAX_SESSION_NOTES, SessionId, SessionNote, SessionNoteId, StorageFence,
};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::{SqliteSessionStore, lease::check_and_bump_fence_tx};
use crate::schema::{i64_to_u64, sqlite_err, u64_to_i64};

impl SqliteSessionStore {
    /// Insert or replace a validated [`SessionNote`] attached to `fence.session_id` under atomic
    /// fenced write-lease + `MoveState::Active` CAS (`R13`/`R14`).
    ///
    /// Notes live in `session_notes`, separate from `canonical_transcript`, so they survive
    /// transcript compaction and context resets. Fails closed if adding a new note would exceed
    /// [`MAX_SESSION_NOTES`] (`CS-37`). Returns `(note, new_revision)`.
    pub fn add_session_note(
        &self,
        fence: &StorageFence,
        note: &SessionNote,
    ) -> Result<(SessionNote, u64), SdkError> {
        note.validate()?;
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let created_i64 = u64_to_i64(note.created_at_unix_ms, "created_at_unix_ms")?;
        let pinned_i64 = i64::from(note.pinned);

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let already_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM session_notes WHERE session_id = ?1 AND note_id = ?2",
                params![sid_i64, note.id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        if already_exists.is_none() {
            let existing_count_i64: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM session_notes WHERE session_id = ?1",
                    params![sid_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let existing_count = usize::try_from(existing_count_i64).unwrap_or(usize::MAX);
            if existing_count >= MAX_SESSION_NOTES {
                return Err(SdkError::Contract(ContractError::SchemaLimitExceeded {
                    field: "session_notes",
                    max: MAX_SESSION_NOTES,
                    actual: existing_count.saturating_add(1),
                }));
            }
        }

        tx.execute(
            "INSERT INTO session_notes (session_id, note_id, body, created_at_unix_ms, pinned)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(session_id, note_id) DO UPDATE SET
                 body = excluded.body,
                 created_at_unix_ms = excluded.created_at_unix_ms,
                 pinned = excluded.pinned",
            params![
                sid_i64,
                note.id.as_str(),
                note.body,
                created_i64,
                pinned_i64
            ],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok((note.clone(), new_rev))
    }

    /// List all notes persisted for `session_id`, ordered deterministically with pinned notes
    /// first (`pinned DESC, created_at_unix_ms ASC, note_id ASC`).
    pub fn list_session_notes(&self, session_id: SessionId) -> Result<Vec<SessionNote>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        load_session_notes_conn(&conn, sid_i64)
    }

    /// Remove a single session note by `note_id` under atomic fenced CAS (`R13`/`R14`).
    /// Returns `(removed, new_revision)`.
    pub fn remove_session_note(
        &self,
        fence: &StorageFence,
        note_id: &SessionNoteId,
    ) -> Result<(bool, u64), SdkError> {
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        let deleted = tx
            .execute(
                "DELETE FROM session_notes WHERE session_id = ?1 AND note_id = ?2",
                params![sid_i64, note_id.as_str()],
            )
            .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok((deleted > 0, new_rev))
    }

    /// Clear all notes attached to `fence.session_id` under atomic fenced CAS (`R13`/`R14`).
    /// Returns `(removed_count, new_revision)`.
    pub fn clear_session_notes(&self, fence: &StorageFence) -> Result<(usize, u64), SdkError> {
        let sid_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        let deleted = tx
            .execute(
                "DELETE FROM session_notes WHERE session_id = ?1",
                params![sid_i64],
            )
            .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok((deleted, new_rev))
    }
}

/// Load all compaction-surviving [`SessionNote`] rows for `session_id_i64` in deterministic
/// `(pinned DESC, created_at_unix_ms ASC, note_id ASC)` order.
pub(crate) fn load_session_notes_conn(
    conn: &Connection,
    session_id_i64: i64,
) -> Result<Vec<SessionNote>, SdkError> {
    let mut stmt = conn
        .prepare(
            "SELECT note_id, body, created_at_unix_ms, pinned
             FROM session_notes
             WHERE session_id = ?1
             ORDER BY pinned DESC, created_at_unix_ms ASC, note_id ASC",
        )
        .map_err(sqlite_err)?;

    let rows = stmt
        .query_map(params![session_id_i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut notes = Vec::new();
    for row in rows {
        let (raw_id, body, created_i64, pinned_i64) = row.map_err(sqlite_err)?;
        let note_id = SessionNoteId::new(raw_id)?;
        let created_at_unix_ms = i64_to_u64(created_i64, "created_at_unix_ms")?;
        let note = SessionNote::new(note_id, body, created_at_unix_ms, pinned_i64 != 0)?;
        notes.push(note);
    }
    Ok(notes)
}

/// Validate and strictly insert one [`SessionNote`] into `session_notes` (failing on duplicate
/// `(session_id, note_id)`).
pub(crate) fn insert_session_note_strict_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    note: &SessionNote,
) -> Result<(), SdkError> {
    note.validate()?;
    let created_i64 = u64_to_i64(note.created_at_unix_ms, "created_at_unix_ms")?;
    let pinned_i64 = i64::from(note.pinned);
    tx.execute(
        "INSERT INTO session_notes (session_id, note_id, body, created_at_unix_ms, pinned)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            session_id_i64,
            note.id.as_str(),
            note.body,
            created_i64,
            pinned_i64
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}
