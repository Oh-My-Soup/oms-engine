//! The retention outbox.

use oms_contracts::{
    BlobRef, ExecutionContextScope, IdempotencyKey, RetentionRecord, RetentionStatus, SessionId,
    StorageFence,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    SqliteSessionStore, blobs::verify_blob_persisted_tx, lease::validate_fence_readonly_tx,
};
use crate::schema::{
    MoveState, UNSCOPED_BLOB_SCOPE, i64_to_u64, now_unix_ms, retention_status_to_db,
    sha256_hex_from_blob_ref, sqlite_err, u64_to_i64,
};

/// A retention record and the scope that its exchange belongs to: the one that the session had
/// when the exchange was committed. The session can have another scope by now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedRetentionRecord {
    pub record: RetentionRecord,
    pub scope: ExecutionContextScope,
}

impl SqliteSessionStore {
    /// Load all unacknowledged (`Requested`) retention outbox records for `session_id`.
    pub fn load_pending_retention(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<RetentionRecord>, SdkError> {
        let pending = self.load_pending_retention_with_scopes(session_id)?;
        Ok(pending.into_iter().map(|scoped| scoped.record).collect())
    }

    /// Variant of [`Self::load_pending_retention`] that also returns the scope of each record.
    pub fn load_pending_retention_with_scopes(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<ScopedRetentionRecord>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT outbox.record_json,
                        COALESCE(outbox.scope_json, json_extract(sessions.header_json, '$.context_scope'))
                 FROM retention_outbox outbox
                 JOIN sessions ON sessions.session_id = outbox.session_id
                 WHERE outbox.session_id = ?1 AND outbox.status = 'Requested'
                 ORDER BY outbox.created_at ASC, outbox.idempotency_key ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (record_json, scope_json) = row.map_err(sqlite_err)?;
            out.push(ScopedRetentionRecord {
                record: serde_json::from_str(&record_json)
                    .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?,
                scope: serde_json::from_str(&scope_json)
                    .map_err(|error| SdkError::Internal(format!("corrupt scope_json: {error}")))?,
            });
        }
        Ok(out)
    }

    /// Load all retention outbox records (any status) for `session_id`.
    pub fn load_all_retention(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<RetentionRecord>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT record_json FROM retention_outbox
                 WHERE session_id = ?1
                 ORDER BY created_at ASC, idempotency_key ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let record: RetentionRecord = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?;
            out.push(record);
        }
        Ok(out)
    }

    /// Idempotently acknowledge a retention outbox record (`Requested -> Acknowledged`).
    ///
    /// Returns `Ok(true)` if transitioned now, `Ok(false)` if already `Acknowledged`,
    /// and [`SdkError::NotFound`] if the key does not exist.
    ///
    /// The caller must hold the lease in `fence`. `fence.expected_rev` is not compared, and the
    /// revision does not advance: deliveries run beside the turns of the session, and the status
    /// of the record itself is what the update depends on.
    pub fn ack_retention(
        &self,
        fence: &StorageFence,
        idempotency_key: &IdempotencyKey,
    ) -> Result<bool, SdkError> {
        self.ack_retention_at(fence, idempotency_key, now_unix_ms())
    }

    /// Deterministic-timestamp variant of [`Self::ack_retention`].
    ///
    /// Enforces Astra `H15`: runs inside `BEGIN IMMEDIATE` and fails closed with
    /// [`SdkError::FenceConflict`] whenever the session's `move_state` is not `Active`
    /// (e.g. `PreparingMove`, `MovedOut`, `Frozen`, `PreparedInbound`, `AbortedInbound`).
    pub fn ack_retention_at(
        &self,
        fence: &StorageFence,
        idempotency_key: &IdempotencyKey,
        acked_at_unix_ms: u64,
    ) -> Result<bool, SdkError> {
        let acked_at_i64 = u64_to_i64(acked_at_unix_ms, "acked_at_unix_ms")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let row: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT session_id, status, record_json FROM retention_outbox WHERE idempotency_key = ?1",
                params![idempotency_key.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (session_id_i64, status, record_json) = row.ok_or_else(|| {
            SdkError::NotFound(format!(
                "retention outbox record `{idempotency_key}` not found"
            ))
        })?;

        if session_id_i64 != u64_to_i64(fence.session_id.as_u64(), "session_id")? {
            return Err(SdkError::InvalidArgument(format!(
                "retention record `{idempotency_key}` does not belong to session {}",
                fence.session_id
            )));
        }

        let (move_state_str, revision_i64): (String, i64) = tx
            .query_row(
                "SELECT move_state, revision FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |columns| Ok((columns.get(0)?, columns.get(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?
            .ok_or_else(|| {
                SdkError::NotFound(format!(
                    "session {session_id_i64} for retention record `{idempotency_key}` not found"
                ))
            })?;
        let move_state = MoveState::from_db_str(&move_state_str)?;
        if !move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot acknowledge retention while session move is in progress or moved out (session {session_id_i64}, move_state={})",
                move_state.as_str()
            )));
        }
        validate_fence_readonly_tx(
            &tx,
            &StorageFence {
                expected_rev: i64_to_u64(revision_i64, "revision")?,
                ..fence.clone()
            },
        )?;

        if status == "Acknowledged" {
            tx.commit().map_err(sqlite_err)?;
            return Ok(false);
        }
        if status == "Deleted" {
            return Err(SdkError::FenceConflict(format!(
                "retention outbox record `{idempotency_key}` was deleted"
            )));
        }

        let mut record: RetentionRecord = serde_json::from_str(&record_json)
            .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?;
        record.status = RetentionStatus::BackendAcknowledged;
        record.acknowledged_at_unix_ms = Some(acked_at_unix_ms);
        let updated_json = serde_json::to_string(&record).map_err(|error| {
            SdkError::Internal(format!("failed to serialize RetentionRecord: {error}"))
        })?;

        let changed = tx
            .execute(
                "UPDATE retention_outbox
                 SET status = 'Acknowledged', acked_at = ?1, record_json = ?2
                 WHERE idempotency_key = ?3
                   AND status = 'Requested'
                   AND EXISTS (
                       SELECT 1 FROM sessions WHERE session_id = ?4 AND move_state = 'Active'
                   )",
                params![
                    acked_at_i64,
                    updated_json,
                    idempotency_key.as_str(),
                    session_id_i64
                ],
            )
            .map_err(sqlite_err)?;
        if changed != 1 {
            return Err(SdkError::FenceConflict(
                "cannot acknowledge retention while session move is in progress or moved out"
                    .to_owned(),
            ));
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(true)
    }
}

pub(super) fn verify_retention_blob_authorized_tx(
    tx: &Transaction<'_>,
    payload_ref: &BlobRef,
    sess_scope: &str,
    ctx_scope: &str,
) -> Result<(), SdkError> {
    let expected_hex = sha256_hex_from_blob_ref(payload_ref)?;
    verify_blob_persisted_tx(tx, payload_ref, &expected_hex)?;

    let authorized: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM blob_scopes
             WHERE blob_ref = ?1 AND session_scope IN (?2, ?3, ?4)
             LIMIT 1",
            params![
                payload_ref.as_str(),
                sess_scope,
                ctx_scope,
                UNSCOPED_BLOB_SCOPE
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    if authorized.is_none() {
        return Err(SdkError::CapabilityDenied(format!(
            "retention payload blob `{payload_ref}` is not authorized for scope `{sess_scope}`"
        )));
    }
    Ok(())
}

/// Insert a new record in the scope that its session has now.
pub(super) fn insert_retention_record_tx(
    tx: &Transaction<'_>,
    record: &RetentionRecord,
) -> Result<(), SdkError> {
    let rec_session_i64 = u64_to_i64(record.session_id.as_u64(), "session_id")?;
    let rec_branch_i64 = u64_to_i64(record.branch_id.as_u64(), "branch_id")?;
    let created_at_i64 = u64_to_i64(record.created_at_unix_ms, "created_at_unix_ms")?;
    let acked_at_i64 = match record.acknowledged_at_unix_ms {
        Some(ts) => Some(u64_to_i64(ts, "acknowledged_at_unix_ms")?),
        None => None,
    };
    let record_json = serde_json::to_string(record).map_err(|error| {
        SdkError::Internal(format!("failed to serialize RetentionRecord: {error}"))
    })?;
    tx.execute(
        "INSERT OR IGNORE INTO retention_outbox
            (idempotency_key, session_id, branch_id, module_id, record_json, status, created_at, acked_at, scope_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
             (SELECT json_extract(header_json, '$.context_scope') FROM sessions WHERE session_id = ?2))",
        params![
            record.idempotency_key.as_str(),
            rec_session_i64,
            rec_branch_i64,
            record.module_id.as_str(),
            record_json,
            retention_status_to_db(record.status),
            created_at_i64,
            acked_at_i64
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}
