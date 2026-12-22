//! Replay attachments of completed exchanges, and their payload blobs (RFC-0001 §4.4 Slot 1).

use oms_contracts::{BlobRef, BranchId, ContentDigest, ReplayAttachment, SessionId};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSessionStore,
    blobs::{persist_verified_blob_tx, verify_blob_persisted_tx},
};
use crate::schema::{
    MoveState, i64_to_u64, session_blob_scope, sha256_hex_from_blob_ref, sqlite_err, u64_to_i64,
    verify_digest_and_blob_ref,
};

/// One stored replay attachment and the assistant message whose response carried it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredReplayAttachment {
    pub branch_id: BranchId,
    pub entry_id: u64,
    pub created_at_unix_ms: u64,
    pub attachment: ReplayAttachment,
}

impl SqliteSessionStore {
    /// Load the replay attachments of a branch in the order in which they were committed.
    ///
    /// Attachments whose payload is gone are left out, because a provider cannot replay them.
    pub fn load_replay_attachments(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<ReplayAttachment>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT ra.attachment_json
                 FROM replay_attachments ra
                 JOIN blob_scopes bs
                     ON bs.blob_ref = ra.payload_ref AND bs.session_scope = ?3
                 WHERE ra.session_id = ?1 AND ra.branch_id = ?2
                 ORDER BY ra.seq ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(
                params![
                    session_id_i64,
                    branch_id_i64,
                    session_blob_scope(session_id)
                ],
                |row| row.get::<_, String>(0),
            )
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(parse_attachment(&row.map_err(sqlite_err)?)?);
        }
        Ok(out)
    }

    /// Store a replay payload in the scope of `session_id`.
    ///
    /// Unlike [`Self::store_blob_scoped`] this fails unless the session is `Active`: the blobs of
    /// a session that is being moved are part of its frozen snapshot.
    pub fn store_replay_payload(
        &self,
        session_id: SessionId,
        digest: &ContentDigest,
        bytes: &[u8],
    ) -> Result<BlobRef, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let (blob_ref, sha256_hex) = verify_digest_and_blob_ref(digest, bytes)?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let move_state: Option<String> = tx
            .query_row(
                "SELECT move_state FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        let move_state = MoveState::from_db_str(
            &move_state
                .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?,
        )?;
        if !move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot store a replay payload for session {session_id}: move_state is {}",
                move_state.as_str()
            )));
        }
        persist_verified_blob_tx(
            &tx,
            &blob_ref,
            &session_blob_scope(session_id),
            bytes,
            &sha256_hex,
        )?;
        tx.commit().map_err(sqlite_err)?;
        Ok(blob_ref)
    }

    /// Return whether `session_id` has the payload of a replay attachment.
    pub fn has_replay_payload(
        &self,
        session_id: SessionId,
        payload_ref: &BlobRef,
    ) -> Result<bool, SdkError> {
        let conn = self.lock_conn()?;
        has_session_blob(&conn, &session_blob_scope(session_id), payload_ref)
    }
}

pub(super) fn has_session_blob(
    conn: &Connection,
    session_scope: &str,
    blob_ref: &BlobRef,
) -> Result<bool, SdkError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2",
            params![blob_ref.as_str(), session_scope],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    Ok(found.is_some())
}

fn parse_attachment(json: &str) -> Result<ReplayAttachment, SdkError> {
    serde_json::from_str(json)
        .map_err(|error| SdkError::Internal(format!("corrupt attachment_json: {error}")))
}

/// Load the attachments of every branch in the order in which they were committed.
pub(crate) fn load_replay_attachment_rows_conn(
    conn: &Connection,
    session_id_i64: i64,
) -> Result<Vec<StoredReplayAttachment>, SdkError> {
    let mut stmt = conn
        .prepare(
            "SELECT branch_id, entry_id, attachment_json, created_at
             FROM replay_attachments
             WHERE session_id = ?1
             ORDER BY seq ASC",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![session_id_i64], |row| {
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
        let (branch_i64, entry_i64, json, created_i64) = row.map_err(sqlite_err)?;
        out.push(StoredReplayAttachment {
            branch_id: BranchId::new(i64_to_u64(branch_i64, "branch_id")?),
            entry_id: i64_to_u64(entry_i64, "entry_id")?,
            created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
            attachment: parse_attachment(&json)?,
        });
    }
    Ok(out)
}

/// Insert an attachment. Its payload must already be stored in the scope of the session.
pub(crate) fn insert_replay_attachment_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    stored: &StoredReplayAttachment,
) -> Result<(), SdkError> {
    let payload_ref = &stored.attachment.payload_ref;
    verify_blob_persisted_tx(tx, payload_ref, &sha256_hex_from_blob_ref(payload_ref)?)?;
    if !has_session_blob(tx, &session_blob_scope(session_id), payload_ref)? {
        return Err(SdkError::CapabilityDenied(format!(
            "session {session_id} is not authorized to use replay payload `{payload_ref}`"
        )));
    }
    let attachment_json = serde_json::to_string(&stored.attachment).map_err(|error| {
        SdkError::Internal(format!("failed to serialize ReplayAttachment: {error}"))
    })?;
    tx.execute(
        "INSERT INTO replay_attachments
            (session_id, branch_id, entry_id, payload_ref, attachment_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            u64_to_i64(session_id.as_u64(), "session_id")?,
            u64_to_i64(stored.branch_id.as_u64(), "branch_id")?,
            u64_to_i64(stored.entry_id, "entry_id")?,
            payload_ref.as_str(),
            attachment_json,
            u64_to_i64(stored.created_at_unix_ms, "created_at_unix_ms")?
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}
