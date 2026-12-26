//! Content-addressed blobs and the scopes that may read them.

use oms_contracts::{BlobRef, ContentDigest, SessionId};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::SqliteSessionStore;
use crate::schema::{MoveState, now_unix_ms, sqlite_err, u64_to_i64, verify_digest_and_blob_ref};

mod collection;

pub use collection::BlobCollection;
pub(super) use collection::{
    COLLECTION_GRACE_MS, referenced_blobs_excluding_journal_replays_tx, referenced_blobs_tx,
    release_blob_scope_tx,
};

impl SqliteSessionStore {
    /// Persist a scoped immutable content blob after verifying `SHA-256(bytes) == digest`.
    ///
    /// Blobs stored under `session_scope` are readable ONLY when an identical `authorized_scope`
    /// is presented to [`Self::load_blob_scoped`]; content digests are NEVER ambient read permission.
    pub fn store_blob_scoped(
        &self,
        session_scope: &str,
        digest: &ContentDigest,
        bytes: &[u8],
    ) -> Result<BlobRef, SdkError> {
        if session_scope.is_empty() {
            return Err(SdkError::InvalidArgument(
                "session_scope must not be empty".to_owned(),
            ));
        }

        let (blob_ref, sha256_hex) = verify_digest_and_blob_ref(digest, bytes)?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        if let Some(session_id) = session_id_from_blob_scope(session_scope) {
            let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
            let move_state_opt: Option<String> = tx
                .query_row(
                    "SELECT move_state FROM sessions WHERE session_id = ?1",
                    params![session_id_i64],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            if let Some(move_state_str) = move_state_opt {
                let move_state = MoveState::from_db_str(&move_state_str)?;
                if !move_state.permits_mutation() {
                    return Err(SdkError::FenceConflict(format!(
                        "cannot store blob in scope `{session_scope}` while session {session_id} move_state is {}",
                        move_state.as_str()
                    )));
                }
            }
        }

        persist_verified_blob_tx(&tx, &blob_ref, session_scope, bytes, &sha256_hex)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(blob_ref)
    }

    /// Load an immutable blob ONLY if `authorized_scope` is authorized for `blob_ref`,
    /// re-verifying its SHA-256 digest on read.
    pub fn load_blob_scoped(
        &self,
        blob_ref: &BlobRef,
        authorized_scope: &str,
    ) -> Result<Vec<u8>, SdkError> {
        if authorized_scope.is_empty() {
            return Err(SdkError::InvalidArgument(
                "authorized_scope must not be empty".to_owned(),
            ));
        }

        let conn = self.lock_conn()?;
        load_blob_scoped_conn(&conn, blob_ref, authorized_scope)
    }
}

pub(crate) fn persist_verified_blob_tx(
    tx: &Transaction<'_>,
    blob_ref: &BlobRef,
    session_scope: &str,
    bytes: &[u8],
    sha256_hex: &str,
) -> Result<(), SdkError> {
    let existing: Option<(String, Vec<u8>)> = tx
        .query_row(
            "SELECT sha256_hex, bytes FROM blobs WHERE blob_ref = ?1",
            params![blob_ref.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    match existing {
        Some((stored_hex, stored_bytes)) => {
            if stored_hex != sha256_hex || stored_bytes != bytes {
                return Err(SdkError::Internal(format!(
                    "blob integrity collision detected for `{blob_ref}`"
                )));
            }
        }
        None => {
            tx.execute(
                "INSERT INTO blobs (blob_ref, session_scope, bytes, sha256_hex)
                 VALUES (?1, ?2, ?3, ?4)",
                params![blob_ref.as_str(), session_scope, bytes, sha256_hex],
            )
            .map_err(sqlite_err)?;
        }
    }

    // Storing a blob again restarts its grace period, because a new record may be about to refer
    // to it.
    tx.execute(
        "INSERT INTO blob_scopes (blob_ref, session_scope, stored_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (blob_ref, session_scope) DO UPDATE SET stored_at = excluded.stored_at",
        params![
            blob_ref.as_str(),
            session_scope,
            u64_to_i64(now_unix_ms(), "stored_at")?
        ],
    )
    .map_err(sqlite_err)?;

    Ok(())
}

pub(crate) fn verify_blob_persisted_tx(
    tx: &Transaction<'_>,
    blob_ref: &BlobRef,
    expected_sha256_hex: &str,
) -> Result<(), SdkError> {
    let stored: Option<(String, Vec<u8>)> = tx
        .query_row(
            "SELECT sha256_hex, bytes FROM blobs WHERE blob_ref = ?1",
            params![blob_ref.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (stored_hex, stored_bytes) = stored.ok_or_else(|| {
        SdkError::NotFound(format!(
            "referenced blob `{blob_ref}` must be persisted and verified before committing"
        ))
    })?;

    if stored_hex != expected_sha256_hex {
        return Err(SdkError::InvalidArgument(format!(
            "persisted blob `{blob_ref}` digest mismatch: expected {expected_sha256_hex}, stored {stored_hex}"
        )));
    }

    let expected_digest = ContentDigest::from_hex(expected_sha256_hex)?;
    verify_digest_and_blob_ref(&expected_digest, &stored_bytes)?;
    Ok(())
}

pub(super) fn load_blob_scoped_conn(
    conn: &Connection,
    blob_ref: &BlobRef,
    authorized_scope: &str,
) -> Result<Vec<u8>, SdkError> {
    let row: Option<(Vec<u8>, String)> = conn
        .query_row(
            "SELECT bytes, sha256_hex FROM blobs WHERE blob_ref = ?1",
            params![blob_ref.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (bytes, sha256_hex) =
        row.ok_or_else(|| SdkError::NotFound(format!("blob `{blob_ref}` not found")))?;

    let scope_authorized: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2",
            params![blob_ref.as_str(), authorized_scope],
            |columns| columns.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    if scope_authorized.is_none() {
        return Err(SdkError::CapabilityDenied(format!(
            "scope `{authorized_scope}` is not authorized to load blob `{blob_ref}`; digest is not ambient permission"
        )));
    }

    let digest = ContentDigest::from_hex(&sha256_hex)?;
    let (canonical_ref, _) = verify_digest_and_blob_ref(&digest, &bytes)?;
    if &canonical_ref != blob_ref {
        return Err(SdkError::Internal(format!(
            "stored blob `{blob_ref}` does not match canonical ref `{canonical_ref}`"
        )));
    }

    Ok(bytes)
}

/// Parse the owning [`SessionId`] from a session-scoped blob scope (`"session:<id>"` or
/// `"scope:session:<id>:branch:<bid>"`).
pub(super) fn session_id_from_blob_scope(scope: &str) -> Option<SessionId> {
    if let Some(id_str) = scope.strip_prefix("session:") {
        return id_str
            .parse::<u64>()
            .ok()
            .filter(|&id| id >= 1)
            .map(SessionId::new);
    }
    if let Some(rest) = scope.strip_prefix("scope:session:") {
        let (id_str, branch_part) = rest.split_once(":branch:")?;
        if !branch_part.is_empty() && branch_part.bytes().all(|byte| byte.is_ascii_digit()) {
            return id_str
                .parse::<u64>()
                .ok()
                .filter(|&id| id >= 1)
                .map(SessionId::new);
        }
    }
    None
}
