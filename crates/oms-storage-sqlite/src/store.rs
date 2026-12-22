//! `SqliteSessionStore` — Fenced transactional SQLite WAL implementation of
//! `oms_sdk::SessionStore` and extended runtime storage APIs (RFC-0001 §2.1, §4.4 Slot 4).

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentDigest, ContractError, JournalEntry, LeaseEpoch,
    RetentionRecord, SessionHeader, SessionId, StorageFence,
};
use oms_sdk::{SdkError, SessionStore};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::schema::{
    MoveState, UNSCOPED_BLOB_SCOPE, configure_pragmas, i64_to_u64, initialize_schema, sqlite_err,
    u64_to_i64,
};

mod blobs;
mod database_file;
mod exchange_commit;
mod fork;
mod id_counters;
mod journal;
mod lease;
mod pending_work;
mod receipts;
mod retention;

pub(crate) use blobs::{persist_verified_blob_tx, verify_blob_persisted_tx};
pub(crate) use database_file::{harden_sqlite_db_files, prepare_private_sqlite_path};
pub use exchange_commit::GroupedExchangeCommit;
pub use fork::SessionForkLineage;
pub use id_counters::SessionIdCounters;
pub use receipts::StoredInjectionReceipt;
pub(crate) use receipts::insert_injection_receipt_for_effect_tx;

/// Paginated session summary returned by [`SqliteSessionStore::list_sessions`] (Astra `L2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListItem {
    pub session_id: SessionId,
    pub active_branch_id: BranchId,
    pub revision: u64,
    pub lease_epoch: LeaseEpoch,
    pub move_state: String,
    pub message_count: u64,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

/// SQLite WAL fenced transactional session, journal, transcript, outbox, receipt, and blob store.
///
/// Cloning `SqliteSessionStore` shares the same underlying guarded SQLite connection handle.
#[derive(Clone)]
pub struct SqliteSessionStore {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for SqliteSessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteSessionStore").finish_non_exhaustive()
    }
}

impl SqliteSessionStore {
    /// Open (or create) a durable file-backed SQLite WAL session store.
    ///
    /// Enforces `0o700` on private parent directories, `0o600` on the database file,
    /// and `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SdkError> {
        let path = path.as_ref();
        prepare_private_sqlite_path(path)?;

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_err)?;

        configure_pragmas(&conn, true)?;
        initialize_schema(&conn)?;
        harden_sqlite_db_files(path)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an isolated in-memory SQLite session store for tests and ephemeral sessions.
    pub fn open_in_memory() -> Result<Self, SdkError> {
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        configure_pragmas(&conn, false)?;
        initialize_schema(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(crate) fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, SdkError> {
        self.conn
            .lock()
            .map_err(|_| SdkError::Internal("sqlite connection mutex poisoned".to_owned()))
    }

    /// Paginated indexed listing of sessions ordered by `session_id ASC` with accurate
    /// aggregated canonical message counts (works for sparse IDs and IDs `> 10_000`) (Astra `L2`).
    pub fn list_sessions(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<SessionListItem>, SdkError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT
                     s.session_id,
                     s.header_json,
                     s.revision,
                     s.lease_epoch,
                     s.move_state,
                     COUNT(ct.seq) AS message_count
                 FROM sessions s
                 LEFT JOIN canonical_transcript ct
                     ON ct.session_id = s.session_id
                 GROUP BY s.session_id
                 ORDER BY s.session_id ASC
                 LIMIT ?1 OFFSET ?2",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![limit_i64, offset_i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (sid_i64, header_json, rev_i64, epoch_i64, move_state, msg_count_i64) =
                row.map_err(sqlite_err)?;
            let header: SessionHeader = serde_json::from_str(&header_json)
                .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
            out.push(SessionListItem {
                session_id: SessionId::new(i64_to_u64(sid_i64, "session_id")?),
                active_branch_id: header.active_branch_id,
                revision: i64_to_u64(rev_i64, "revision")?,
                lease_epoch: LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?),
                move_state,
                message_count: i64_to_u64(msg_count_i64, "message_count")?,
                created_at_unix_ms: header.created_at_unix_ms,
                updated_at_unix_ms: header.updated_at_unix_ms,
            });
        }

        Ok(out)
    }

    // =========================================================================
    // Synchronous internal implementations shared by `SessionStore` async impl
    // =========================================================================

    fn load_header_sync(&self, session_id: SessionId) -> Result<Option<SessionHeader>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<String> = conn
            .query_row(
                "SELECT header_json FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        match row {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}"))),
            None => Ok(None),
        }
    }

    fn upsert_header_sync(&self, header: &SessionHeader) -> Result<(), SdkError> {
        if header.lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        let session_id_i64 = u64_to_i64(header.session_id.as_u64(), "session_id")?;
        let revision_i64 = u64_to_i64(header.revision, "revision")?;
        let lease_holder_i64 = u64_to_i64(header.lease_holder.as_u64(), "lease_holder")?;
        let lease_epoch_i64 = u64_to_i64(header.lease_epoch.as_u64(), "lease_epoch")?;
        let header_json = serde_json::to_string(header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let existing: Option<(i64, i64, i64, i64, String)> = tx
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

        match existing {
            None => {
                tx.execute(
                    "INSERT INTO sessions
                        (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state)
                     VALUES (?1, ?2, NULL, ?3, ?4, ?5, 1, 'Active')",
                    params![
                        session_id_i64,
                        header_json,
                        revision_i64,
                        lease_holder_i64,
                        lease_epoch_i64
                    ],
                )
                .map_err(sqlite_err)?;
            }
            Some((obs_rev, obs_holder, obs_epoch, lease_valid, move_state_str)) => {
                if lease_valid != 1 {
                    return Err(SdkError::StaleEpoch(format!(
                        "session {} lease is invalidated",
                        header.session_id
                    )));
                }
                if obs_holder != lease_holder_i64 || obs_epoch != lease_epoch_i64 {
                    return Err(SdkError::StaleEpoch(format!(
                        "upsert_header rejected for session {}: lease mismatch (holder={}, epoch={})",
                        header.session_id, obs_holder, obs_epoch
                    )));
                }
                let move_state = MoveState::from_db_str(&move_state_str)?;
                if !move_state.permits_mutation() {
                    return Err(SdkError::FenceConflict(format!(
                        "session {} move_state is {}",
                        header.session_id,
                        move_state.as_str()
                    )));
                }
                if revision_i64 < obs_rev {
                    return Err(SdkError::FenceConflict(format!(
                        "upsert_header stale revision for session {}: provided {}, observed {}",
                        header.session_id, revision_i64, obs_rev
                    )));
                }
                tx.execute(
                    "UPDATE sessions
                     SET header_json = ?1, revision = ?2
                     WHERE session_id = ?3
                       AND lease_holder = ?4
                       AND lease_epoch = ?5
                       AND lease_valid = 1
                       AND move_state = 'Active'",
                    params![
                        header_json,
                        revision_i64,
                        session_id_i64,
                        lease_holder_i64,
                        lease_epoch_i64
                    ],
                )
                .map_err(sqlite_err)?;
            }
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    fn load_transcript_sync(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT message_json FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2
                 ORDER BY entry_id ASC, seq ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![session_id_i64, branch_id_i64], |row| {
                row.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let msg: CanonicalMessage = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;
            out.push(msg);
        }
        Ok(out)
    }
}

#[async_trait]
impl SessionStore for SqliteSessionStore {
    async fn load_header(&self, session_id: SessionId) -> Result<Option<SessionHeader>, SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.load_header_sync(session_id))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn upsert_header(&self, header: SessionHeader) -> Result<(), SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.upsert_header_sync(&header))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn load_transcript(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.load_transcript_sync(session_id, branch_id))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn load_journal(&self, session_id: SessionId) -> Result<Vec<JournalEntry>, SdkError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.load_journal_sync(session_id))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn append_journal_entry(
        &self,
        fence: &StorageFence,
        entry: JournalEntry,
    ) -> Result<u64, SdkError> {
        let store = self.clone();
        let fence = fence.clone();
        tokio::task::spawn_blocking(move || store.append_journal_entry_sync(&fence, entry))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn commit_exchange_atomic(
        &self,
        fence: &StorageFence,
        message: CanonicalMessage,
        journal_entry: JournalEntry,
        retention_outbox: Vec<RetentionRecord>,
    ) -> Result<u64, SdkError> {
        let store = self.clone();
        let fence = fence.clone();
        tokio::task::spawn_blocking(move || {
            store.commit_exchange_atomic_sync(&fence, message, journal_entry, retention_outbox)
        })
        .await
        .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn store_blob(&self, digest: &ContentDigest, bytes: &[u8]) -> Result<BlobRef, SdkError> {
        let store = self.clone();
        let digest = digest.clone();
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            store.store_blob_scoped(UNSCOPED_BLOB_SCOPE, &digest, &bytes)
        })
        .await
        .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }

    async fn load_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        let store = self.clone();
        let blob_ref = blob_ref.clone();
        tokio::task::spawn_blocking(move || store.load_blob_scoped(&blob_ref, UNSCOPED_BLOB_SCOPE))
            .await
            .map_err(|error| SdkError::Internal(format!("storage blocking task failed: {error}")))?
    }
}
