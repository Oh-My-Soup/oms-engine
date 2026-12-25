//! Branches inside of one session, including entry-level branching and summary branches.

use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, ContractError, MessageRole, SessionHeader, SessionId,
    StorageFence,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSessionStore,
    branch_copy::{copy_branch_tx, copy_branch_up_to_tx},
    exchange_cut::ensure_valid_exchange_cut_tx,
    fork::has_branch_rows,
    lease::check_and_bump_fence_tx,
    pending_work::ensure_no_open_work,
};
use crate::schema::{i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64};

/// Provenance metadata recorded for a branch created from a historical entry or summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchMetadata {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub parent_branch_id: Option<BranchId>,
    pub branch_of_entry_id: Option<u64>,
    pub fork_trigger: Option<String>,
    pub summary_text: Option<String>,
    pub created_at_unix_ms: u64,
}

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

    /// Create a new branch starting from any historical transcript `entry_id` on
    /// `(fence.session_id, fence.branch_id)`, recording `branch_of_entry_id` and `fork_trigger`
    /// provenance in `branch_metadata`.
    ///
    /// Copies canonical entries `<= entry_id`, their adopted receipts, replay attachments
    /// `<= entry_id`, and any compaction epoch `<= entry_id`. Original branch history is never
    /// modified.
    pub fn branch_from_entry(
        &self,
        fence: &StorageFence,
        entry_id: u64,
        fork_trigger: Option<&str>,
    ) -> Result<(BranchId, u64), SdkError> {
        self.branch_from_entry_inner(fence, entry_id, None, fork_trigger)
    }

    /// Create a new branch from any historical transcript `entry_id` and immediately append a
    /// synthetic `Developer` summary entry (`entry_id + 1`) carrying `summary_text`, recording
    /// `branch_of_entry_id`, `fork_trigger`, and `summary_text` in `branch_metadata`.
    pub fn branch_with_summary(
        &self,
        fence: &StorageFence,
        entry_id: u64,
        summary_text: &str,
        fork_trigger: Option<&str>,
    ) -> Result<(BranchId, u64), SdkError> {
        if summary_text.trim().is_empty() {
            return Err(SdkError::InvalidArgument(
                "branch summary_text must not be empty".to_owned(),
            ));
        }
        self.branch_from_entry_inner(fence, entry_id, Some(summary_text), fork_trigger)
    }

    fn branch_from_entry_inner(
        &self,
        fence: &StorageFence,
        entry_id: u64,
        summary_text: Option<&str>,
        fork_trigger: Option<&str>,
    ) -> Result<(BranchId, u64), SdkError> {
        if entry_id == 0 {
            return Err(SdkError::InvalidArgument(
                "entry_id must be >= 1".to_owned(),
            ));
        }
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let source_branch_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let entry_id_i64 = u64_to_i64(entry_id, "entry_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let revision = check_and_bump_fence_tx(&tx, fence, true)?;
        let target_msg_json: Option<String> = tx
            .query_row(
                "SELECT message_json FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                params![session_id_i64, source_branch_i64, entry_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        let target_msg_json = target_msg_json.ok_or_else(|| {
            SdkError::NotFound(format!(
                "entry {entry_id} not found on branch {} of session {}",
                fence.branch_id.as_u64(),
                fence.session_id.as_u64()
            ))
        })?;
        ensure_no_open_work(&tx, fence.session_id, fence.branch_id)?;
        ensure_valid_exchange_cut_tx(&tx, fence.session_id, fence.branch_id, entry_id)?;

        let header = load_header_tx(&tx, session_id_i64)?;
        let new_branch_id = next_branch_id_tx(&tx, session_id_i64, header.active_branch_id)?;
        copy_branch_up_to_tx(
            &tx,
            (fence.session_id, fence.branch_id),
            &header.context_scope,
            (fence.session_id, new_branch_id),
            Some(entry_id),
        )?;

        let now = now_unix_ms();
        let new_branch_i64 = u64_to_i64(new_branch_id.as_u64(), "branch_id")?;

        if let Some(summary) = summary_text {
            let target_msg: CanonicalMessage = serde_json::from_str(&target_msg_json)
                .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;
            let summary_entry_id = entry_id
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow("entry_id")))?;
            let parent_seq: i64 = tx
                .query_row(
                    "SELECT seq FROM canonical_transcript
                     WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                    params![session_id_i64, new_branch_i64, entry_id_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let summary_msg = CanonicalMessage {
                entry_id: summary_entry_id,
                parent_entry_id: Some(entry_id),
                turn_id: target_msg.turn_id,
                role: MessageRole::Developer,
                content: vec![ContentBlock::Text {
                    text: summary.to_owned(),
                }],
                created_at_unix_ms: now,
                injection_receipts: Vec::new(),
            };
            let summary_json = serde_json::to_string(&summary_msg).map_err(|error| {
                SdkError::Internal(format!("failed to serialize summary message: {error}"))
            })?;
            tx.execute(
                "INSERT INTO canonical_transcript
                    (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    session_id_i64,
                    new_branch_i64,
                    u64_to_i64(summary_entry_id, "entry_id")?,
                    parent_seq,
                    entry_id_i64,
                    summary_json,
                    u64_to_i64(now, "created_at")?
                ],
            )
            .map_err(sqlite_err)?;
        }

        insert_branch_metadata_tx(
            &tx,
            &BranchMetadata {
                session_id: fence.session_id,
                branch_id: new_branch_id,
                parent_branch_id: Some(fence.branch_id),
                branch_of_entry_id: Some(entry_id),
                fork_trigger: fork_trigger.map(str::to_owned),
                summary_text: summary_text.map(str::to_owned),
                created_at_unix_ms: now,
            },
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok((new_branch_id, revision))
    }

    /// Load optional provenance metadata recorded for `(session_id, branch_id)`.
    pub fn load_branch_metadata(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Option<BranchMetadata>, SdkError> {
        type RawBranchMetaRow = (
            Option<i64>,
            Option<i64>,
            Option<String>,
            Option<String>,
            i64,
        );
        let conn = self.lock_conn()?;
        let row: Option<RawBranchMetaRow> = conn
            .query_row(
                "SELECT parent_branch_id, branch_of_entry_id, fork_trigger, summary_text, created_at
                 FROM branch_metadata
                 WHERE session_id = ?1 AND branch_id = ?2",
                params![
                    u64_to_i64(session_id.as_u64(), "session_id")?,
                    u64_to_i64(branch_id.as_u64(), "branch_id")?
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let Some((parent_opt, entry_opt, fork_trigger, summary_text, created_i64)) = row else {
            return Ok(None);
        };
        Ok(Some(BranchMetadata {
            session_id,
            branch_id,
            parent_branch_id: parent_opt
                .map(|val| i64_to_u64(val, "parent_branch_id").map(BranchId::new))
                .transpose()?,
            branch_of_entry_id: entry_opt
                .map(|val| i64_to_u64(val, "branch_of_entry_id"))
                .transpose()?,
            fork_trigger,
            summary_text,
            created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
        }))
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

pub(super) fn insert_branch_metadata_tx(
    tx: &Transaction<'_>,
    meta: &BranchMetadata,
) -> Result<(), SdkError> {
    let parent_i64 = meta
        .parent_branch_id
        .map(|branch| u64_to_i64(branch.as_u64(), "parent_branch_id"))
        .transpose()?;
    let entry_i64 = meta
        .branch_of_entry_id
        .map(|entry| u64_to_i64(entry, "branch_of_entry_id"))
        .transpose()?;
    tx.execute(
        "INSERT OR REPLACE INTO branch_metadata
            (session_id, branch_id, parent_branch_id, branch_of_entry_id, fork_trigger, summary_text, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            u64_to_i64(meta.session_id.as_u64(), "session_id")?,
            u64_to_i64(meta.branch_id.as_u64(), "branch_id")?,
            parent_i64,
            entry_i64,
            meta.fork_trigger.as_deref(),
            meta.summary_text.as_deref(),
            u64_to_i64(meta.created_at_unix_ms, "created_at")?
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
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
                 COALESCE((SELECT MAX(branch_id) FROM injection_receipts WHERE session_id = ?1), 0),
                 COALESCE((SELECT MAX(branch_id) FROM branch_metadata WHERE session_id = ?1), 0),
                 COALESCE((SELECT MAX(branch_id) FROM entry_labels WHERE session_id = ?1), 0),
                 COALESCE((SELECT MAX(branch_id) FROM session_checkpoints WHERE session_id = ?1), 0),
                 COALESCE((SELECT MAX(branch_id) FROM context_reset_boundaries WHERE session_id = ?1), 0)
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
