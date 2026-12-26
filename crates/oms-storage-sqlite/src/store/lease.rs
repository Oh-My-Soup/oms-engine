//! Session creation, write leases, and the fence check of every mutation.

use oms_contracts::{ContractError, EngineId, LeaseEpoch, SessionHeader, SessionId, StorageFence};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    SqliteSessionStore, session_management::ensure_session_not_deleted_tx,
    stale_move::ensure_not_stale_moved_tx,
};
use crate::schema::{
    MoveState, deterministic_session_uuid, i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64,
};

impl SqliteSessionStore {
    /// Create a new session with an initial active write lease.
    ///
    /// Fails with [`SdkError::FenceConflict`] if `header.session_id` already exists.
    pub fn create_session(
        &self,
        mut header: SessionHeader,
        initial_writer_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<SessionHeader, SdkError> {
        if lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        header.lease_holder = initial_writer_id;
        header.lease_epoch = lease_epoch;

        let session_id_i64 = u64_to_i64(header.session_id.as_u64(), "session_id")?;
        let revision_i64 = u64_to_i64(header.revision, "revision")?;
        let lease_holder_i64 = u64_to_i64(initial_writer_id.as_u64(), "lease_holder")?;
        let lease_epoch_i64 = u64_to_i64(lease_epoch.as_u64(), "lease_epoch")?;
        let header_json = serde_json::to_string(&header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        if exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "session {} already exists",
                header.session_id
            )));
        }
        ensure_session_not_deleted_tx(&tx, header.session_id)?;

        let session_uuid = deterministic_session_uuid(header.session_id);
        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state, session_uuid)
             VALUES (?1, ?2, NULL, ?3, ?4, ?5, 1, 'Active', ?6)",
            params![
                session_id_i64,
                header_json,
                revision_i64,
                lease_holder_i64,
                lease_epoch_i64,
                session_uuid
            ],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(header)
    }

    /// Atomically replace the active session write lease, immediately invalidating any prior writer.
    ///
    /// Enforces strictly increasing `new_lease_epoch > current_lease_epoch` and `move_state == Active`.
    pub fn replace_lease(
        &self,
        session_id: SessionId,
        new_writer_id: EngineId,
        new_lease_epoch: LeaseEpoch,
    ) -> Result<SessionHeader, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let new_writer_i64 = u64_to_i64(new_writer_id.as_u64(), "lease_holder")?;
        let new_epoch_i64 = u64_to_i64(new_lease_epoch.as_u64(), "lease_epoch")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let row: Option<(String, i64, i64, String)> = tx
            .query_row(
                "SELECT header_json, revision, lease_epoch, move_state
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (header_json, revision_i64, current_epoch_i64, move_state_str) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        let move_state = MoveState::from_db_str(&move_state_str)?;
        if !move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot replace lease for session {session_id}: move_state is {}",
                move_state.as_str()
            )));
        }
        ensure_not_stale_moved_tx(&tx, session_id)?;

        let current_epoch = i64_to_u64(current_epoch_i64, "lease_epoch")?;
        if new_lease_epoch.as_u64() <= current_epoch {
            return Err(SdkError::StaleEpoch(format!(
                "replace_lease requires strictly greater lease_epoch: requested {}, current {}",
                new_lease_epoch.as_u64(),
                current_epoch
            )));
        }

        let mut header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        header.lease_holder = new_writer_id;
        header.lease_epoch = new_lease_epoch;
        header.revision = i64_to_u64(revision_i64, "revision")?;
        header.updated_at_unix_ms = now_unix_ms();

        let updated_json = serde_json::to_string(&header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        let changed = tx
            .execute(
                "UPDATE sessions
                 SET header_json = ?1, lease_holder = ?2, lease_epoch = ?3, lease_valid = 1
                 WHERE session_id = ?4 AND lease_epoch = ?5 AND move_state = 'Active'",
                params![
                    updated_json,
                    new_writer_i64,
                    new_epoch_i64,
                    session_id_i64,
                    current_epoch_i64
                ],
            )
            .map_err(sqlite_err)?;

        if changed != 1 {
            return Err(SdkError::FenceConflict(format!(
                "concurrent lease modification on session {session_id}"
            )));
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(header)
    }

    /// Explicitly mark a session's current lease invalid (`lease_valid = 0`), blocking all writes
    /// until [`Self::replace_lease`] establishes a new epoch.
    pub fn invalidate_lease(&self, session_id: SessionId) -> Result<(), SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let changed = tx
            .execute(
                "UPDATE sessions SET lease_valid = 0 WHERE session_id = ?1",
                params![session_id_i64],
            )
            .map_err(sqlite_err)?;

        if changed == 0 {
            return Err(SdkError::NotFound(format!(
                "session {session_id} not found"
            )));
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Transition session `move_state` between `Active` and `Frozen` under an atomic fenced CAS.
    ///
    /// When `frozen = true`, subsequent fenced mutations are rejected with
    /// [`SdkError::FenceConflict`] until unfrozen (`frozen = false`).
    pub fn set_move_state(
        &self,
        session_id: SessionId,
        fence: &StorageFence,
        frozen: bool,
    ) -> Result<u64, SdkError> {
        if fence.session_id != session_id {
            return Err(SdkError::InvalidArgument(format!(
                "fence session_id {} does not match target session_id {}",
                fence.session_id, session_id
            )));
        }

        let target_state = if frozen {
            MoveState::Frozen
        } else {
            MoveState::Active
        };

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, false)?;
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        tx.execute(
            "UPDATE sessions SET move_state = ?1 WHERE session_id = ?2",
            params![target_state.as_str(), session_id_i64],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Read the current [`MoveState`] for a session.
    pub fn move_state(&self, session_id: SessionId) -> Result<MoveState, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let state_str: Option<String> = conn
            .query_row(
                "SELECT move_state FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        match state_str {
            Some(stored) => MoveState::from_db_str(&stored),
            None => Err(SdkError::NotFound(format!(
                "session {session_id} not found"
            ))),
        }
    }

    /// Fenced mutation updating the human-readable session title.
    pub fn update_title(
        &self,
        fence: &StorageFence,
        title: impl Into<String>,
    ) -> Result<u64, SdkError> {
        let title = title.into();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        tx.execute(
            "UPDATE sessions SET title = ?1 WHERE session_id = ?2",
            params![title, session_id_i64],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Read the current optional title of a session.
    pub fn get_title(&self, session_id: SessionId) -> Result<Option<String>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT title FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))
    }

    /// Validate that `fence` currently holds a live active write lease at the expected revision
    /// without mutating storage or advancing the revision (used for pre-I/O fencing before
    /// non-journaled auxiliary provider calls such as compaction summarization).
    pub fn validate_fence(&self, fence: &StorageFence) -> Result<(), SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sqlite_err)?;
        validate_fence_readonly_tx(&tx, fence)
    }
}

/// Atomic Fenced CAS inside an active `BEGIN IMMEDIATE` transaction (RFC-0001 §4.4 Slot 4).
///
/// Atomically checks:
/// `lease_valid == 1 && lease_holder == writer_id && lease_epoch == expected_lease_epoch
///  && (!require_active_move_state || move_state == 'Active') && revision == expected_rev`
/// and increments `revision` (checked non-wrapping).
pub(super) fn check_and_bump_fence_tx(
    tx: &Transaction<'_>,
    fence: &StorageFence,
    require_active_move_state: bool,
) -> Result<u64, SdkError> {
    let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;

    let row: Option<(String, i64, i64, i64, i64, String)> = tx
        .query_row(
            "SELECT header_json, revision, lease_holder, lease_epoch, lease_valid, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let (header_json, rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str) =
        row.ok_or_else(|| SdkError::NotFound(format!("session {} not found", fence.session_id)))?;

    let observed_rev = i64_to_u64(rev_i64, "revision")?;
    let observed_holder = EngineId::new(i64_to_u64(holder_i64, "lease_holder")?);
    let observed_epoch = LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?);
    let move_state = MoveState::from_db_str(&move_state_str)?;

    if require_active_move_state {
        ensure_not_stale_moved_tx(tx, fence.session_id)?;
    }

    if !require_active_move_state && !matches!(move_state, MoveState::Active | MoveState::Frozen) {
        return Err(SdkError::FenceConflict(format!(
            "fence rejected for session {}: cannot toggle 2PC move_state `{}` via set_move_state",
            fence.session_id,
            move_state.as_str()
        )));
    }

    let effective_kernel_mode = if require_active_move_state {
        move_state.to_kernel_node_mode()
    } else {
        oms_move_kernel::NodeMoveMode::Active
    };

    let kernel_res = oms_move_kernel::validate_fenced_write_on_node(
        effective_kernel_mode,
        oms_move_kernel::SessionRev::new(observed_rev),
        oms_move_kernel::WriterId::new(observed_holder.as_u64()),
        oms_move_kernel::LeaseEpoch::new(observed_epoch.as_u64()),
        lease_valid == 1,
        oms_move_kernel::SessionRev::new(fence.expected_rev),
        oms_move_kernel::WriterId::new(fence.writer_id.as_u64()),
        oms_move_kernel::LeaseEpoch::new(fence.expected_lease_epoch.as_u64()),
    );

    // Check lease validity & epoch fencing FIRST so replaced-lease writers receive StaleEpoch,
    // while driving admission strictly through `oms_move_kernel::validate_fenced_write_on_node`.
    if lease_valid != 1 {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease is invalidated",
            fence.session_id
        )));
    }
    if observed_epoch != fence.expected_lease_epoch {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: stale lease_epoch (expected {}, active {})",
            fence.session_id,
            fence.expected_lease_epoch.as_u64(),
            observed_epoch.as_u64()
        )));
    }
    if observed_holder != fence.writer_id {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease_holder mismatch (writer {}, active holder {})",
            fence.session_id, fence.writer_id, observed_holder
        )));
    }

    let new_rev = match kernel_res {
        Ok(next_rev) => next_rev.as_u64(),
        Err(oms_move_kernel::MoveKernelError::SplitBrainBlocked) => {
            return Err(SdkError::FenceConflict(format!(
                "fence rejected for session {}: move_state is {}",
                fence.session_id,
                move_state.as_str()
            )));
        }
        Err(oms_move_kernel::MoveKernelError::RevisionMismatch) => {
            return Err(SdkError::FenceConflict(format!(
                "fence rejected for session {}: revision CAS mismatch (expected {}, observed {})",
                fence.session_id, fence.expected_rev, observed_rev
            )));
        }
        Err(oms_move_kernel::MoveKernelError::CounterOverflow) => {
            return Err(SdkError::Contract(ContractError::IdOverflow("revision")));
        }
        Err(other) => {
            return Err(SdkError::StaleEpoch(format!(
                "fence rejected for session {} by verified move kernel: {other:?}",
                fence.session_id
            )));
        }
    };
    let new_rev_i64 = u64_to_i64(new_rev, "revision")?;

    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = new_rev;
    header.updated_at_unix_ms = now_unix_ms();
    let updated_header_json = serde_json::to_string(&header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;

    let updated = if require_active_move_state {
        tx.execute(
            "UPDATE sessions
             SET revision = ?1, header_json = ?2
             WHERE session_id = ?3
               AND revision = ?4
               AND lease_holder = ?5
               AND lease_epoch = ?6
               AND lease_valid = 1
               AND move_state = 'Active'",
            params![
                new_rev_i64,
                updated_header_json,
                session_id_i64,
                rev_i64,
                holder_i64,
                epoch_i64
            ],
        )
        .map_err(sqlite_err)?
    } else {
        tx.execute(
            "UPDATE sessions
             SET revision = ?1, header_json = ?2
             WHERE session_id = ?3
               AND revision = ?4
               AND lease_holder = ?5
               AND lease_epoch = ?6
               AND lease_valid = 1
               AND move_state IN ('Active', 'Frozen')",
            params![
                new_rev_i64,
                updated_header_json,
                session_id_i64,
                rev_i64,
                holder_i64,
                epoch_i64
            ],
        )
        .map_err(sqlite_err)?
    };

    if updated != 1 {
        return Err(SdkError::FenceConflict(format!(
            "atomic fence CAS update failed for session {}",
            fence.session_id
        )));
    }

    Ok(new_rev)
}

/// Check that the writer in `fence` holds the lease, at whatever revision the session is now.
pub(super) fn validate_lease_tx(
    tx: &Transaction<'_>,
    fence: &StorageFence,
) -> Result<(), SdkError> {
    let revision: i64 = tx
        .query_row(
            "SELECT revision FROM sessions WHERE session_id = ?1",
            params![u64_to_i64(fence.session_id.as_u64(), "session_id")?],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?
        .ok_or_else(|| SdkError::NotFound(format!("session {} not found", fence.session_id)))?;
    validate_fence_readonly_tx(
        tx,
        &StorageFence {
            expected_rev: i64_to_u64(revision, "revision")?,
            ..fence.clone()
        },
    )
}

pub(super) fn validate_fence_readonly_tx(
    tx: &Transaction<'_>,
    fence: &StorageFence,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
    let row: Option<(i64, i64, i64, i64, String)> = tx
        .query_row(
            "SELECT revision, lease_holder, lease_epoch, lease_valid, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let (rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str) =
        row.ok_or_else(|| SdkError::NotFound(format!("session {} not found", fence.session_id)))?;

    let observed_rev = i64_to_u64(rev_i64, "revision")?;
    let observed_holder = EngineId::new(i64_to_u64(holder_i64, "lease_holder")?);
    let observed_epoch = LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?);
    let move_state = MoveState::from_db_str(&move_state_str)?;
    ensure_not_stale_moved_tx(tx, fence.session_id)?;

    if lease_valid != 1 {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease is invalidated",
            fence.session_id
        )));
    }
    if observed_epoch != fence.expected_lease_epoch {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: stale lease_epoch (expected {}, active {})",
            fence.session_id,
            fence.expected_lease_epoch.as_u64(),
            observed_epoch.as_u64()
        )));
    }
    if observed_holder != fence.writer_id {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease_holder mismatch (writer {}, active holder {})",
            fence.session_id, fence.writer_id, observed_holder
        )));
    }

    match oms_move_kernel::validate_fenced_write_on_node(
        move_state.to_kernel_node_mode(),
        oms_move_kernel::SessionRev::new(observed_rev),
        oms_move_kernel::WriterId::new(observed_holder.as_u64()),
        oms_move_kernel::LeaseEpoch::new(observed_epoch.as_u64()),
        lease_valid == 1,
        oms_move_kernel::SessionRev::new(fence.expected_rev),
        oms_move_kernel::WriterId::new(fence.writer_id.as_u64()),
        oms_move_kernel::LeaseEpoch::new(fence.expected_lease_epoch.as_u64()),
    ) {
        Ok(_) => Ok(()),
        Err(oms_move_kernel::MoveKernelError::SplitBrainBlocked) => {
            Err(SdkError::FenceConflict(format!(
                "fence rejected for session {}: move_state is {}",
                fence.session_id,
                move_state.as_str()
            )))
        }
        Err(oms_move_kernel::MoveKernelError::RevisionMismatch) => {
            Err(SdkError::FenceConflict(format!(
                "fence rejected for session {}: revision CAS mismatch (expected {}, observed {})",
                fence.session_id, fence.expected_rev, observed_rev
            )))
        }
        Err(oms_move_kernel::MoveKernelError::CounterOverflow) => {
            Err(SdkError::Contract(ContractError::IdOverflow("revision")))
        }
        Err(other) => Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {} by verified move kernel: {other:?}",
            fence.session_id
        ))),
    }
}
