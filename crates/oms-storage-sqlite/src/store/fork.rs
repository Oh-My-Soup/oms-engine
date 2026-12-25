//! Forks of a session branch (from tip or any historical entry) into a new session.

use oms_contracts::{
    BranchId, ContractError, ExecutionContextScope, LeaseEpoch, SessionHeader, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSessionStore,
    branch_copy::copy_branch_up_to_tx,
    branches::{BranchMetadata, insert_branch_metadata_tx},
    exchange_cut::ensure_valid_exchange_cut_tx,
    pending_work::ensure_no_open_work,
    session_management::ensure_session_not_deleted_tx,
};
use crate::schema::{
    MoveState, deterministic_session_uuid, i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64,
};

/// Parent fork lineage metadata recorded on a session created via
/// [`SqliteSessionStore::fork_session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkLineage {
    pub parent_session_id: SessionId,
    pub from_branch_id: BranchId,
    pub label: Option<String>,
}

/// Extended parent fork provenance including historical `from_entry_id` and `fork_trigger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkDetails {
    pub parent_session_id: SessionId,
    pub from_branch_id: BranchId,
    pub from_entry_id: Option<u64>,
    pub label: Option<String>,
    pub fork_trigger: Option<String>,
}

impl SqliteSessionStore {
    /// Fork an existing session/branch into a brand-new independent `new_session_id` inside a
    /// single `BEGIN IMMEDIATE` transaction.
    ///
    /// Copies canonical messages from `(parent_session_id, from_branch_id)` in order into
    /// `(new_session_id, BranchId::initial())`, authorizes all referenced scoped blobs for the
    /// child session, copies all compaction-surviving `session_notes`, and copies
    /// `CanonicallyAdopted` injection receipts with fresh child-scoped `injection_id`s so primary
    /// key collisions are impossible. Replay attachments of the branch are copied with their
    /// payloads.
    ///
    /// Fails with [`SdkError::InvalidArgument`] if the branch has open work, like
    /// [`Self::create_branch`]. See [`Self::fork_session_during_turn`] for a turn that runs.
    pub fn fork_session(
        &self,
        parent_session_id: SessionId,
        from_branch_id: BranchId,
        new_session_id: SessionId,
        label: Option<&str>,
    ) -> Result<SessionHeader, SdkError> {
        self.fork_branch(
            parent_session_id,
            from_branch_id,
            None,
            new_session_id,
            label,
            None,
            false,
        )
    }

    /// Fork an existing session/branch from **any** historical transcript `from_entry_id` into
    /// a brand-new independent `new_session_id`, recording `fork_from_entry_id` and
    /// `fork_trigger` provenance on both the child session and its initial `branch_metadata`.
    pub fn fork_from_entry(
        &self,
        parent_session_id: SessionId,
        from_branch_id: BranchId,
        from_entry_id: u64,
        new_session_id: SessionId,
        label: Option<&str>,
        fork_trigger: Option<&str>,
    ) -> Result<SessionHeader, SdkError> {
        if from_entry_id == 0 {
            return Err(SdkError::InvalidArgument(
                "from_entry_id must be >= 1".to_owned(),
            ));
        }
        self.fork_branch(
            parent_session_id,
            from_branch_id,
            Some(from_entry_id),
            new_session_id,
            label,
            fork_trigger,
            false,
        )
    }

    /// [`Self::fork_session`] for a caller that owns the turn that runs on the branch now.
    ///
    /// The child gets what the turn has adopted so far, and its open work stays with the parent,
    /// where the caller ends it. Without such a turn the open work comes from a crash, and the
    /// child would hide it.
    pub fn fork_session_during_turn(
        &self,
        parent_session_id: SessionId,
        from_branch_id: BranchId,
        new_session_id: SessionId,
        label: Option<&str>,
    ) -> Result<SessionHeader, SdkError> {
        self.fork_branch(
            parent_session_id,
            from_branch_id,
            None,
            new_session_id,
            label,
            None,
            true,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal fork helper sharing one transactional implementation across tip, entry, and mid-turn forks"
    )]
    fn fork_branch(
        &self,
        parent_session_id: SessionId,
        from_branch_id: BranchId,
        from_entry_id: Option<u64>,
        new_session_id: SessionId,
        label: Option<&str>,
        fork_trigger: Option<&str>,
        owns_running_turn: bool,
    ) -> Result<SessionHeader, SdkError> {
        if parent_session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "parent_session_id",
            )));
        }
        if from_branch_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "from_branch_id",
            )));
        }
        if new_session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "new_session_id",
            )));
        }

        let parent_sid_i64 = u64_to_i64(parent_session_id.as_u64(), "parent_session_id")?;
        let from_bid_i64 = u64_to_i64(from_branch_id.as_u64(), "from_branch_id")?;
        let new_sid_i64 = u64_to_i64(new_session_id.as_u64(), "new_session_id")?;
        let from_entry_i64 = from_entry_id
            .map(|entry| u64_to_i64(entry, "from_entry_id"))
            .transpose()?;
        let child_branch = BranchId::initial();

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Verify parent_session_id exists and is Active (`move_state.permits_mutation()`).
        //    Refuse fail-closed for non-Active states (`Frozen`, `PreparingMove`, `MovedOut`,
        //    `PreparedInbound`, `AbortedInbound`) so uncommitted or moved-out snapshots cannot be
        //    activated as a fresh `Active` child session.
        let parent_row: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT header_json, title, move_state FROM sessions WHERE session_id = ?1",
                params![parent_sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;
        let (parent_header_json, parent_title, parent_move_state_str) =
            parent_row.ok_or_else(|| {
                SdkError::NotFound(format!("parent session {parent_session_id} not found"))
            })?;
        let parent_move_state = MoveState::from_db_str(&parent_move_state_str)?;
        if !parent_move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot fork parent session {parent_session_id} while move_state is {}",
                parent_move_state.as_str()
            )));
        }
        let parent_header: SessionHeader = serde_json::from_str(&parent_header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;

        // 2. Verify from_branch_id (and optional from_entry_id) exists on parent_session_id.
        let branch_exists = parent_header.active_branch_id == from_branch_id
            || has_branch_rows(&tx, parent_session_id, from_branch_id)?;
        if !branch_exists {
            return Err(SdkError::NotFound(format!(
                "branch {from_branch_id} not found in parent session {parent_session_id}"
            )));
        }
        if let Some(entry_i64) = from_entry_i64 {
            let entry_exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM canonical_transcript
                     WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                    params![parent_sid_i64, from_bid_i64, entry_i64],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            if entry_exists.is_none() {
                return Err(SdkError::NotFound(format!(
                    "entry {} not found in parent session {parent_session_id} branch {from_branch_id}",
                    from_entry_id.unwrap_or_default()
                )));
            }
        }
        if !owns_running_turn {
            ensure_no_open_work(&tx, parent_session_id, from_branch_id)?;
        }
        if let Some(entry_id) = from_entry_id {
            ensure_valid_exchange_cut_tx(&tx, parent_session_id, from_branch_id, entry_id)?;
        }

        // 3. Ensure new_session_id does not already exist and was never previously deleted.
        let child_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![new_sid_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if child_exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "session {new_session_id} already exists"
            )));
        }
        ensure_session_not_deleted_tx(&tx, new_session_id)?;

        // 4. Create independent child session header & row.
        let now = now_unix_ms();
        let child_context_scope = match &parent_header.context_scope {
            ExecutionContextScope::Session { .. } => ExecutionContextScope::Session {
                session_id: new_session_id,
                branch_id: child_branch,
            },
            other => other.clone(),
        };
        let child_header = SessionHeader {
            session_id: new_session_id,
            active_branch_id: child_branch,
            revision: 0,
            lease_holder: parent_header.lease_holder,
            lease_epoch: LeaseEpoch::initial(),
            context_scope: child_context_scope,
            schema_version: parent_header.schema_version.clone(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        };
        let child_header_json = serde_json::to_string(&child_header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;
        let child_title = label.map(str::to_owned).or(parent_title);
        let child_uuid = deterministic_session_uuid(new_session_id);

        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid,
                 move_state, parent_session_id, fork_from_branch_id, fork_label,
                 session_uuid, fork_from_entry_id, fork_trigger)
             VALUES (?1, ?2, ?3, 0, ?4, 1, 1, 'Active', ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                new_sid_i64,
                child_header_json,
                child_title.as_deref(),
                u64_to_i64(child_header.lease_holder.as_u64(), "lease_holder")?,
                parent_sid_i64,
                from_bid_i64,
                label,
                child_uuid,
                from_entry_i64,
                fork_trigger
            ],
        )
        .map_err(sqlite_err)?;

        copy_branch_up_to_tx(
            &tx,
            (parent_session_id, from_branch_id),
            &parent_header.context_scope,
            (new_session_id, child_branch),
            from_entry_id,
        )?;

        tx.execute(
            "INSERT INTO session_notes (session_id, note_id, body, created_at_unix_ms, pinned)
             SELECT ?1, note_id, body, created_at_unix_ms, pinned
             FROM session_notes
             WHERE session_id = ?2
             ORDER BY pinned DESC, created_at_unix_ms ASC, note_id ASC",
            params![new_sid_i64, parent_sid_i64],
        )
        .map_err(sqlite_err)?;

        if from_entry_id.is_some() || fork_trigger.is_some() {
            insert_branch_metadata_tx(
                &tx,
                &BranchMetadata {
                    session_id: new_session_id,
                    branch_id: child_branch,
                    parent_branch_id: Some(from_branch_id),
                    branch_of_entry_id: from_entry_id,
                    fork_trigger: fork_trigger.map(str::to_owned),
                    summary_text: None,
                    created_at_unix_ms: now,
                },
            )?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(child_header)
    }

    /// Read the optional parent fork lineage metadata for `session_id`.
    pub fn load_session_fork_lineage(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionForkLineage>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<(Option<i64>, Option<i64>, Option<String>)> = conn
            .query_row(
                "SELECT parent_session_id, fork_from_branch_id, fork_label
                 FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (parent_opt, branch_opt, label) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        fork_lineage_from_row(parent_opt, branch_opt, label)
    }

    /// Read extended parent fork provenance (`from_entry_id` and `fork_trigger`) for `session_id`.
    pub fn load_session_fork_details(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionForkDetails>, SdkError> {
        type RawForkDetailsRow = (
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            Option<String>,
        );
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<RawForkDetailsRow> = conn
            .query_row(
                "SELECT parent_session_id, fork_from_branch_id, fork_from_entry_id, fork_label, fork_trigger
                 FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (parent_opt, branch_opt, entry_opt, label, fork_trigger) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        let (Some(parent), Some(branch)) = (parent_opt, branch_opt) else {
            return Ok(None);
        };
        Ok(Some(SessionForkDetails {
            parent_session_id: SessionId::new(i64_to_u64(parent, "parent_session_id")?),
            from_branch_id: BranchId::new(i64_to_u64(branch, "fork_from_branch_id")?),
            from_entry_id: entry_opt
                .map(|val| i64_to_u64(val, "fork_from_entry_id"))
                .transpose()?,
            label,
            fork_trigger,
        }))
    }
}

/// Build the lineage from the columns `parent_session_id`, `fork_from_branch_id` and `fork_label`.
/// `None` if the session was not forked.
pub(super) fn fork_lineage_from_row(
    parent_session_id: Option<i64>,
    from_branch_id: Option<i64>,
    label: Option<String>,
) -> Result<Option<SessionForkLineage>, SdkError> {
    let (Some(parent), Some(branch)) = (parent_session_id, from_branch_id) else {
        return Ok(None);
    };
    Ok(Some(SessionForkLineage {
        parent_session_id: SessionId::new(i64_to_u64(parent, "parent_session_id")?),
        from_branch_id: BranchId::new(i64_to_u64(branch, "fork_from_branch_id")?),
        label,
    }))
}

/// Whether anything is stored on a branch. The active branch of a session also exists without rows.
pub(super) fn has_branch_rows(
    conn: &Connection,
    session_id: SessionId,
    branch_id: BranchId,
) -> Result<bool, SdkError> {
    conn.query_row(
        "SELECT EXISTS (
                    SELECT 1 FROM canonical_transcript WHERE session_id = ?1 AND branch_id = ?2
                )
             OR EXISTS (SELECT 1 FROM execution_journal WHERE session_id = ?1 AND branch_id = ?2)
             OR EXISTS (SELECT 1 FROM injection_receipts WHERE session_id = ?1 AND branch_id = ?2)",
        params![
            u64_to_i64(session_id.as_u64(), "session_id")?,
            u64_to_i64(branch_id.as_u64(), "branch_id")?
        ],
        |row| row.get(0),
    )
    .map_err(sqlite_err)
}
