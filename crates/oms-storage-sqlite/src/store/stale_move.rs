//! Durable stale-move markers (`session moved --to <destination_label>`) and forced-fork
//! resume semantics so resuming a session moved elsewhere never mutates the moved lineage.

use oms_contracts::{
    BranchId, ContractError, EngineId, ExecutionContextScope, LeaseEpoch, SessionHeader, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSessionStore,
    branch_copy::copy_branch_up_to_tx,
    branches::{BranchMetadata, insert_branch_metadata_tx},
    session_management::ensure_session_not_deleted_tx,
    store_counters::{advance_session_id_counter_tx, allocate_session_id_tx},
};
use crate::schema::{
    MoveState, deterministic_session_uuid, i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64,
};

/// Maximum UTF-8 byte length of a stale-move destination label (`CS-37`).
pub const MAX_STALE_MOVE_LABEL_BYTES: usize = 256;

/// Fork trigger stored on sessions automatically forked when resuming a moved lineage.
pub const STALE_MOVE_FORK_TRIGGER: &str = "stale_move";

/// Durable marker recording that a local session was moved to another destination and must
/// not be mutated in place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleMoveMarker {
    pub session_id: SessionId,
    pub destination_label: String,
    pub marked_at_unix_ms: u64,
    pub marked_revision: u64,
}

/// Result of inspecting or resuming a session that may have a durable [`StaleMoveMarker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StaleMoveResumeOutcome {
    /// Session had no stale-move marker and remains resumable in place.
    Active(SessionHeader),
    /// Session carried a stale-move marker and was automatically forked into a fresh lineage
    /// without mutating the original moved session.
    Forked {
        original_session_id: SessionId,
        marker: StaleMoveMarker,
        forked_header: SessionHeader,
    },
}

impl SqliteSessionStore {
    /// Persist a durable [`StaleMoveMarker`] for `session_id`, fencing out any live writer by
    /// advancing `lease_epoch` monotonically so subsequent in-place mutations fail closed and
    /// resuming the session forces an automatic fork.
    pub fn mark_session_moved(
        &self,
        session_id: SessionId,
        destination_label: &str,
    ) -> Result<StaleMoveMarker, SdkError> {
        if session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "session_id",
            )));
        }
        let validated_label = validate_destination_label(destination_label)?;
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let row: Option<(String, i64, i64, String)> = tx
            .query_row(
                "SELECT header_json, revision, lease_epoch, move_state
                 FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (header_json, rev_i64, epoch_i64, move_state_str) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        let move_state = MoveState::from_db_str(&move_state_str)?;
        if !move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot mark session {session_id} moved while move_state is {}",
                move_state.as_str()
            )));
        }

        let revision = i64_to_u64(rev_i64, "revision")?;
        let current_epoch = LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?);
        let fenced_epoch = current_epoch.checked_next()?;
        let fenced_epoch_i64 = u64_to_i64(fenced_epoch.as_u64(), "lease_epoch")?;
        let marked_at_unix_ms = now_unix_ms();

        let mut header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        header.lease_epoch = fenced_epoch;
        let updated_header_json = serde_json::to_string(&header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        tx.execute(
            "UPDATE sessions
             SET header_json = ?1, lease_epoch = ?2, lease_valid = 0
             WHERE session_id = ?3",
            params![updated_header_json, fenced_epoch_i64, sid_i64],
        )
        .map_err(sqlite_err)?;

        tx.execute(
            "INSERT INTO session_stale_move_markers
                (session_id, destination_label, marked_at_unix_ms, marked_revision)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (session_id) DO UPDATE SET
                destination_label = excluded.destination_label,
                marked_at_unix_ms = excluded.marked_at_unix_ms,
                marked_revision = excluded.marked_revision",
            params![
                sid_i64,
                &validated_label,
                u64_to_i64(marked_at_unix_ms, "marked_at_unix_ms")?,
                rev_i64,
            ],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(StaleMoveMarker {
            session_id,
            destination_label: validated_label,
            marked_at_unix_ms,
            marked_revision: revision,
        })
    }

    /// Read the durable [`StaleMoveMarker`] for `session_id`, if any.
    pub fn load_stale_move_marker(
        &self,
        session_id: SessionId,
    ) -> Result<Option<StaleMoveMarker>, SdkError> {
        let conn = self.lock_conn()?;
        load_stale_move_marker_conn(&conn, session_id)
    }

    /// Fork a session marked with a [`StaleMoveMarker`] into a fresh active child session
    /// without mutating the moved parent lineage.
    ///
    /// When `explicit_new_session_id` is `None`, allocates the next monotonic [`SessionId`].
    /// Fails with [`SdkError::InvalidArgument`] if `moved_session_id` does not carry a stale-move
    /// marker.
    pub fn fork_moved_session(
        &self,
        moved_session_id: SessionId,
        explicit_new_session_id: Option<SessionId>,
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<(StaleMoveMarker, SessionHeader), SdkError> {
        if moved_session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "moved_session_id",
            )));
        }
        if lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let Some(marker) = load_stale_move_marker_tx(&tx, moved_session_id)? else {
            return Err(SdkError::InvalidArgument(format!(
                "session {moved_session_id} does not have a stale move marker"
            )));
        };

        let forked_header = fork_stale_moved_session_tx(
            &tx,
            &marker,
            explicit_new_session_id,
            writer_id,
            lease_epoch,
        )?;
        tx.commit().map_err(sqlite_err)?;
        Ok((marker, forked_header))
    }

    /// Check `session_id` on resume: if it carries a durable [`StaleMoveMarker`], automatically
    /// fork it into a brand-new active session without mutating the moved lineage; otherwise
    /// return [`StaleMoveResumeOutcome::Active`] with the existing header untouched.
    pub fn resume_or_fork_moved_session(
        &self,
        session_id: SessionId,
        explicit_new_session_id: Option<SessionId>,
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<StaleMoveResumeOutcome, SdkError> {
        if session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "session_id",
            )));
        }
        if lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        if let Some(marker) = load_stale_move_marker_tx(&tx, session_id)? {
            let forked_header = fork_stale_moved_session_tx(
                &tx,
                &marker,
                explicit_new_session_id,
                writer_id,
                lease_epoch,
            )?;
            tx.commit().map_err(sqlite_err)?;
            return Ok(StaleMoveResumeOutcome::Forked {
                original_session_id: session_id,
                marker,
                forked_header,
            });
        }

        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let header_json: Option<String> = tx
            .query_row(
                "SELECT header_json FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        let header_json = header_json
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        let header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        tx.commit().map_err(sqlite_err)?;
        Ok(StaleMoveResumeOutcome::Active(header))
    }
}

/// Reject in-place mutation of any session carrying a durable [`StaleMoveMarker`].
pub(super) fn ensure_not_stale_moved_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<(), SdkError> {
    if let Some(marker) = load_stale_move_marker_tx(tx, session_id)? {
        return Err(SdkError::FenceConflict(format!(
            "session {session_id} was marked moved to `{}`; resume must fork instead of mutating the moved lineage",
            marker.destination_label
        )));
    }
    Ok(())
}

fn load_stale_move_marker_conn(
    conn: &rusqlite::Connection,
    session_id: SessionId,
) -> Result<Option<StaleMoveMarker>, SdkError> {
    let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let row: Option<(String, i64, i64)> = conn
        .query_row(
            "SELECT destination_label, marked_at_unix_ms, marked_revision
             FROM session_stale_move_markers WHERE session_id = ?1",
            params![sid_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    row.map(|(destination_label, marked_at_i64, marked_rev_i64)| {
        Ok(StaleMoveMarker {
            session_id,
            destination_label,
            marked_at_unix_ms: i64_to_u64(marked_at_i64, "marked_at_unix_ms")?,
            marked_revision: i64_to_u64(marked_rev_i64, "marked_revision")?,
        })
    })
    .transpose()
}

fn load_stale_move_marker_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<Option<StaleMoveMarker>, SdkError> {
    load_stale_move_marker_conn(tx, session_id)
}

fn fork_stale_moved_session_tx(
    tx: &Transaction<'_>,
    marker: &StaleMoveMarker,
    explicit_new_session_id: Option<SessionId>,
    writer_id: EngineId,
    lease_epoch: LeaseEpoch,
) -> Result<SessionHeader, SdkError> {
    let parent_session_id = marker.session_id;
    let parent_sid_i64 = u64_to_i64(parent_session_id.as_u64(), "parent_session_id")?;

    let parent_row: Option<(String, Option<String>, String)> = tx
        .query_row(
            "SELECT header_json, title, move_state FROM sessions WHERE session_id = ?1",
            params![parent_sid_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let (parent_header_json, parent_title, parent_move_state_str) = parent_row
        .ok_or_else(|| SdkError::NotFound(format!("session {parent_session_id} not found")))?;
    let parent_move_state = MoveState::from_db_str(&parent_move_state_str)?;
    if !parent_move_state.permits_mutation() {
        return Err(SdkError::FenceConflict(format!(
            "cannot fork moved session {parent_session_id} while move_state is {}",
            parent_move_state.as_str()
        )));
    }
    let parent_header: SessionHeader = serde_json::from_str(&parent_header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    let from_branch_id = parent_header.active_branch_id;
    let from_bid_i64 = u64_to_i64(from_branch_id.as_u64(), "fork_from_branch_id")?;

    let new_session_id = match explicit_new_session_id {
        Some(explicit) => {
            if explicit.as_u64() == 0 {
                return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                    "new_session_id",
                )));
            }
            let new_sid_i64 = u64_to_i64(explicit.as_u64(), "new_session_id")?;
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM sessions WHERE session_id = ?1",
                    params![new_sid_i64],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            if exists.is_some() {
                return Err(SdkError::FenceConflict(format!(
                    "session {explicit} already exists"
                )));
            }
            ensure_session_not_deleted_tx(tx, explicit)?;
            advance_session_id_counter_tx(tx, explicit)?;
            explicit
        }
        None => allocate_session_id_tx(tx)?,
    };
    let new_sid_i64 = u64_to_i64(new_session_id.as_u64(), "new_session_id")?;
    let child_branch = BranchId::initial();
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
        lease_holder: writer_id,
        lease_epoch,
        context_scope: child_context_scope,
        schema_version: parent_header.schema_version,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
    };
    let child_header_json = serde_json::to_string(&child_header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;
    let fork_label = build_fork_label(&marker.destination_label);
    let child_title = parent_title.or_else(|| Some(fork_label.clone()));
    let child_uuid = deterministic_session_uuid(new_session_id);

    tx.execute(
        "INSERT INTO sessions
            (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid,
             move_state, parent_session_id, fork_from_branch_id, fork_label,
             session_uuid, fork_from_entry_id, fork_trigger)
         VALUES (?1, ?2, ?3, 0, ?4, ?5, 1, 'Active', ?6, ?7, ?8, ?9, NULL, ?10)",
        params![
            new_sid_i64,
            child_header_json,
            child_title.as_deref(),
            u64_to_i64(writer_id.as_u64(), "lease_holder")?,
            u64_to_i64(lease_epoch.as_u64(), "lease_epoch")?,
            parent_sid_i64,
            from_bid_i64,
            fork_label,
            child_uuid,
            STALE_MOVE_FORK_TRIGGER,
        ],
    )
    .map_err(sqlite_err)?;

    copy_branch_up_to_tx(
        tx,
        (parent_session_id, from_branch_id),
        &parent_header.context_scope,
        (new_session_id, child_branch),
        None,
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

    insert_branch_metadata_tx(
        tx,
        &BranchMetadata {
            session_id: new_session_id,
            branch_id: child_branch,
            parent_branch_id: Some(from_branch_id),
            branch_of_entry_id: None,
            fork_trigger: Some(STALE_MOVE_FORK_TRIGGER.to_owned()),
            summary_text: None,
            created_at_unix_ms: now,
        },
    )?;

    Ok(child_header)
}

fn validate_destination_label(raw: &str) -> Result<String, SdkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SdkError::InvalidArgument(
            "move destination label must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_STALE_MOVE_LABEL_BYTES {
        return Err(SdkError::InvalidArgument(format!(
            "move destination label exceeds maximum length of {MAX_STALE_MOVE_LABEL_BYTES} bytes"
        )));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return Err(SdkError::InvalidArgument(
            "move destination label must not contain control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn build_fork_label(destination_label: &str) -> String {
    let full = format!("forked after move to {destination_label}");
    if full.len() <= MAX_STALE_MOVE_LABEL_BYTES {
        return full;
    }
    let mut end = MAX_STALE_MOVE_LABEL_BYTES;
    while end > 0 && !full.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    full.get(..end).unwrap_or("forked after move").to_owned()
}
