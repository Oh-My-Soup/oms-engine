//! Compaction epochs that a fork or branch takes over from its parent.

use oms_contracts::{BranchId, JournalEntry, SessionId};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, params};

use super::journal::insert_journal_entry_tx;
use crate::schema::{sqlite_err, u64_to_i64};

/// Copy the latest compaction epoch of the `parent` branch into the journal of the `child` branch.
///
/// When `max_entry_id` is `Some(cutoff)`, only a compaction epoch whose `epoch_entry_id <= cutoff`
/// is carried over so branching at an earlier historical entry never imports a compaction that
/// happened after the branch point.
pub(super) fn copy_latest_compaction_epoch_tx(
    tx: &Transaction<'_>,
    parent: (SessionId, BranchId),
    child: (SessionId, BranchId),
    max_entry_id: Option<u64>,
) -> Result<(), SdkError> {
    let (parent_session, parent_branch) = parent;
    let latest: Option<String> = match max_entry_id {
        None => tx
            .query_row(
                "SELECT entry_json FROM execution_journal
                 WHERE session_id = ?1
                   AND branch_id = ?2
                   AND json_extract(entry_json, '$.payload_json.kind') = 'compaction_epoch'
                 ORDER BY journal_seq DESC
                 LIMIT 1",
                params![
                    u64_to_i64(parent_session.as_u64(), "session_id")?,
                    u64_to_i64(parent_branch.as_u64(), "branch_id")?
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?,
        Some(cutoff) => tx
            .query_row(
                "SELECT entry_json FROM execution_journal
                 WHERE session_id = ?1
                   AND branch_id = ?2
                   AND json_extract(entry_json, '$.payload_json.kind') = 'compaction_epoch'
                   AND COALESCE(json_extract(entry_json, '$.payload_json.epoch_entry_id'), 0) <= ?3
                 ORDER BY journal_seq DESC
                 LIMIT 1",
                params![
                    u64_to_i64(parent_session.as_u64(), "session_id")?,
                    u64_to_i64(parent_branch.as_u64(), "branch_id")?,
                    u64_to_i64(cutoff, "max_entry_id")?
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?,
    };
    let Some(json) = latest else {
        return Ok(());
    };
    let entry: JournalEntry = serde_json::from_str(&json)
        .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;
    let (session_id, branch_id) = child;
    insert_journal_entry_tx(
        tx,
        JournalEntry {
            // 0 asks for the next free sequence number.
            journal_seq: 0,
            session_id,
            branch_id,
            ..entry
        },
    )
}
