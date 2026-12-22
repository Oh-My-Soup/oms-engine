//! The execution journal.

use oms_contracts::{ContractError, JournalEntry, SessionId, StorageFence};
use oms_sdk::SdkError;
use rusqlite::{Transaction, TransactionBehavior, params};

use super::{SqliteSessionStore, lease::check_and_bump_fence_tx};
use crate::schema::{i64_to_u64, lifecycle_state_to_db, sqlite_err, u64_to_i64};

impl SqliteSessionStore {
    pub(super) fn load_journal_sync(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<JournalEntry>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT entry_json FROM execution_journal
                 WHERE session_id = ?1
                 ORDER BY seq ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let entry: JournalEntry = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;
            out.push(entry);
        }
        Ok(out)
    }

    pub(super) fn append_journal_entry_sync(
        &self,
        fence: &StorageFence,
        entry: JournalEntry,
    ) -> Result<u64, SdkError> {
        if entry.session_id != fence.session_id || entry.branch_id != fence.branch_id {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                entry.session_id, entry.branch_id, fence.session_id, fence.branch_id
            )));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        insert_journal_entry_tx(&tx, entry)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }
}

pub(super) fn insert_journal_entry_tx(
    tx: &Transaction<'_>,
    mut entry: JournalEntry,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(entry.session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(entry.branch_id.as_u64(), "branch_id")?;

    let max_seq: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(journal_seq), 0) FROM execution_journal WHERE session_id = ?1",
            params![session_id_i64],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;

    let assigned_seq = if entry.journal_seq == 0 {
        let next = i64_to_u64(max_seq, "journal_seq")?
            .checked_add(1)
            .ok_or(SdkError::Contract(ContractError::IdOverflow("journal_seq")))?;
        entry.journal_seq = next;
        u64_to_i64(next, "journal_seq")?
    } else {
        let requested = u64_to_i64(entry.journal_seq, "journal_seq")?;
        if requested <= max_seq {
            return Err(SdkError::FenceConflict(format!(
                "journal_seq {} must be strictly greater than existing max {} for session {}",
                requested, max_seq, entry.session_id
            )));
        }
        requested
    };

    let effect_id_i64 = match entry.effect_id {
        Some(eid) => Some(u64_to_i64(eid.as_u64(), "effect_id")?),
        None => None,
    };
    let logical_call_id_i64 = match entry.logical_call_id {
        Some(lcid) => Some(u64_to_i64(lcid.as_u64(), "logical_call_id")?),
        None => None,
    };
    let created_at_i64 = u64_to_i64(entry.recorded_at_unix_ms, "recorded_at_unix_ms")?;
    let entry_json = serde_json::to_string(&entry).map_err(|error| {
        SdkError::Internal(format!("failed to serialize JournalEntry: {error}"))
    })?;

    tx.execute(
        "INSERT INTO execution_journal
            (session_id, branch_id, journal_seq, entry_json, effect_id, logical_call_id, lifecycle_state, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            session_id_i64,
            branch_id_i64,
            assigned_seq,
            entry_json,
            effect_id_i64,
            logical_call_id_i64,
            lifecycle_state_to_db(entry.state),
            created_at_i64
        ],
    )
    .map_err(sqlite_err)?;

    Ok(())
}
