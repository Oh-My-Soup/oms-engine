//! Durable private (`0600`) SQLite WAL state store for `oms-daemon`.
//!
//! Persists session leases, monotonic high-water lease epochs, and the cross-session
//! transcript metadata index so state survives daemon restart cleanly without weakening
//! lease fencing (`R14`, `CS-34`, `CS-37`).

use std::{
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use oms_contracts::{LeaseEpoch, SessionId};
use oms_platform_user::private;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::{
    coordination::TranscriptIndexEntry,
    error::DaemonError,
    leases::{LeaseHolder, MoveState, SessionLeaseRecord},
};

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const BUSY_PAUSE: Duration = Duration::from_millis(5);
const META_HIGH_WATER_EPOCH: &str = "high_water_lease_epoch";

/// Serialized process lock guarding private database creation so closing a file descriptor
/// never drops POSIX locks held by a concurrent SQLite handle in the same process.
static CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Durable private (`0600`) SQLite WAL state store backing `oms-daemon`.
pub struct DaemonStateStore {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for DaemonStateStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DaemonStateStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl DaemonStateStore {
    /// Open or create a private `0600` SQLite WAL daemon state database at `path`.
    ///
    /// Rejects symlinks and restricts the database file and WAL/SHM sidecars to the current user.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DaemonError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                private::create_dir_all(parent).map_err(|error| {
                    DaemonError::StorageError(format!(
                        "failed to create private daemon state directory `{}`: {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        prepare_private_sqlite_file(path)?;

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_err)?;

        configure_and_init(&conn, true)?;
        harden_sqlite_sidecars(path)?;

        Ok(Self {
            conn: Mutex::new(conn),
            path: Some(path.to_path_buf()),
        })
    }

    /// Open an isolated in-memory daemon state database for deterministic tests.
    pub fn open_in_memory() -> Result<Self, DaemonError> {
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        configure_and_init(&conn, false)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: None,
        })
    }

    /// Return the file path if this store is disk-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Load the persisted high-water [`LeaseEpoch`] across all sessions, if recorded.
    pub fn load_high_water_epoch(&self) -> Result<Option<LeaseEpoch>, DaemonError> {
        let conn = self.lock_conn();
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM daemon_meta WHERE key = ?1",
                params![META_HIGH_WATER_EPOCH],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        match raw {
            Some(text) => {
                let value = text.parse::<u64>().map_err(|error| {
                    DaemonError::StorageError(format!(
                        "corrupt high_water_lease_epoch `{text}`: {error}"
                    ))
                })?;
                if value == 0 {
                    return Err(DaemonError::StorageError(
                        "corrupt zero high_water_lease_epoch".to_owned(),
                    ));
                }
                Ok(Some(LeaseEpoch::new(value)))
            }
            None => Ok(None),
        }
    }

    /// Load all persisted [`SessionLeaseRecord`] entries in deterministic `session_id ASC` order.
    pub fn load_all_leases(&self) -> Result<Vec<SessionLeaseRecord>, DaemonError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT session_id, lease_key, holder_json, lease_epoch, expires_at_unix_ms, move_state, freeze_tx_id
                 FROM session_leases
                 ORDER BY session_id ASC",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut records = Vec::new();
        for row in rows {
            let (
                raw_session_id,
                lease_key,
                holder_json,
                raw_epoch,
                raw_expires_at,
                move_state_str,
                freeze_tx_id,
            ) = row.map_err(sqlite_err)?;
            let session_num = i64_to_u64(raw_session_id, "session_id")?;
            let epoch_num = i64_to_u64(raw_epoch, "lease_epoch")?;
            if session_num == 0 || epoch_num == 0 {
                return Err(DaemonError::StorageError(
                    "corrupt zero session_id or lease_epoch in session_leases".to_owned(),
                ));
            }
            let expires_at_unix_ms = i64_to_u64(raw_expires_at, "expires_at_unix_ms")?;
            let holder: Option<LeaseHolder> = match holder_json {
                Some(json) => Some(serde_json::from_str(&json).map_err(|error| {
                    DaemonError::StorageError(format!("corrupt lease holder_json: {error}"))
                })?),
                None => None,
            };
            let move_state = move_state_from_db(&move_state_str)?;
            records.push(SessionLeaseRecord {
                lease_key,
                session_id: SessionId::new(session_num),
                holder,
                lease_epoch: LeaseEpoch::new(epoch_num),
                expires_at_unix_ms,
                move_state,
                freeze_tx_id,
            });
        }
        Ok(records)
    }

    /// Atomically persist a [`SessionLeaseRecord`] and advance the durable high-water epoch.
    pub fn save_lease(&self, record: &SessionLeaseRecord) -> Result<(), DaemonError> {
        let sid_i64 = u64_to_i64(record.session_id.as_u64(), "session_id")?;
        let epoch_i64 = u64_to_i64(record.lease_epoch.as_u64(), "lease_epoch")?;
        let expires_i64 = u64_to_i64(record.expires_at_unix_ms, "expires_at_unix_ms")?;
        let holder_json = record
            .holder
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| {
                DaemonError::StorageError(format!("failed to serialize lease holder: {error}"))
            })?;
        let move_state_str = move_state_to_db(record.move_state);

        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        tx.execute(
            "INSERT INTO session_leases
                (session_id, lease_key, holder_json, lease_epoch, expires_at_unix_ms, move_state, freeze_tx_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(session_id) DO UPDATE SET
                 lease_key = excluded.lease_key,
                 holder_json = excluded.holder_json,
                 lease_epoch = excluded.lease_epoch,
                 expires_at_unix_ms = excluded.expires_at_unix_ms,
                 move_state = excluded.move_state,
                 freeze_tx_id = excluded.freeze_tx_id",
            params![
                sid_i64,
                record.lease_key,
                holder_json,
                epoch_i64,
                expires_i64,
                move_state_str,
                record.freeze_tx_id,
            ],
        )
        .map_err(sqlite_err)?;

        let current_hw: Option<String> = tx
            .query_row(
                "SELECT value FROM daemon_meta WHERE key = ?1",
                params![META_HIGH_WATER_EPOCH],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        let current_hw_val = current_hw
            .as_deref()
            .and_then(|text| text.parse::<u64>().ok())
            .unwrap_or(0);
        let next_hw = current_hw_val.max(record.lease_epoch.as_u64());
        tx.execute(
            "INSERT INTO daemon_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_HIGH_WATER_EPOCH, next_hw.to_string()],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Persist a [`TranscriptIndexEntry`] into the daemon metadata index.
    pub fn upsert_transcript_entry(&self, entry: &TranscriptIndexEntry) -> Result<(), DaemonError> {
        let sid_i64 = u64_to_i64(entry.session_id.as_u64(), "session_id")?;
        let msg_count_i64 = u64_to_i64(entry.message_count, "message_count")?;
        let updated_i64 = u64_to_i64(entry.updated_at_unix_ms, "updated_at_unix_ms")?;

        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        tx.execute(
            "INSERT INTO transcript_index
                (session_id, workspace_root, title, message_count, updated_at_unix_ms, digest_hex)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(session_id) DO UPDATE SET
                 workspace_root = excluded.workspace_root,
                 title = excluded.title,
                 message_count = excluded.message_count,
                 updated_at_unix_ms = excluded.updated_at_unix_ms,
                 digest_hex = excluded.digest_hex",
            params![
                sid_i64,
                entry.workspace_root,
                entry.title,
                msg_count_i64,
                updated_i64,
                entry.digest_hex,
            ],
        )
        .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Remove a session from the persisted transcript metadata index.
    pub fn remove_transcript_entry(&self, session_id: SessionId) -> Result<bool, DaemonError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let deleted = tx
            .execute(
                "DELETE FROM transcript_index WHERE session_id = ?1",
                params![sid_i64],
            )
            .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(deleted > 0)
    }

    /// Load all persisted [`TranscriptIndexEntry`] rows ordered by `updated_at_unix_ms DESC, session_id ASC`.
    pub fn load_all_transcripts(&self) -> Result<Vec<TranscriptIndexEntry>, DaemonError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT session_id, workspace_root, title, message_count, updated_at_unix_ms, digest_hex
                 FROM transcript_index
                 ORDER BY updated_at_unix_ms DESC, session_id ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (raw_session_id, workspace_root, title, msg_count_i64, updated_i64, digest_hex) =
                row.map_err(sqlite_err)?;
            let session_num = i64_to_u64(raw_session_id, "session_id")?;
            if session_num == 0 {
                return Err(DaemonError::StorageError(
                    "corrupt zero session_id in transcript_index".to_owned(),
                ));
            }
            out.push(TranscriptIndexEntry {
                session_id: SessionId::new(session_num),
                workspace_root,
                title,
                message_count: i64_to_u64(msg_count_i64, "message_count")?,
                updated_at_unix_ms: i64_to_u64(updated_i64, "updated_at_unix_ms")?,
                digest_hex,
            });
        }
        Ok(out)
    }
}

fn prepare_private_sqlite_file(path: &Path) -> Result<(), DaemonError> {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(DaemonError::StorageError(format!(
            "refusing to open symlinked daemon state database `{}`",
            path.display()
        )));
    }
    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    match private::create_new_file(path).map(drop) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(DaemonError::StorageError(format!(
            "failed to create daemon state database `{}`: {error}",
            path.display()
        ))),
    }
}

fn harden_sqlite_sidecars(path: &Path) -> Result<(), DaemonError> {
    private::restrict_existing(path).map_err(|error| {
        DaemonError::StorageError(format!(
            "failed to enforce 0600 on daemon state database `{}`: {error}",
            path.display()
        ))
    })?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if std::fs::symlink_metadata(sidecar_path).is_ok_and(|meta| meta.is_file()) {
            let _res = private::restrict_existing(sidecar_path);
        }
    }
    Ok(())
}

fn enable_wal(conn: &Connection) -> rusqlite::Result<String> {
    let start = Instant::now();
    loop {
        match conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0)) {
            Err(error) if is_locked(&error) && start.elapsed() < BUSY_TIMEOUT => {
                thread::sleep(BUSY_PAUSE);
            }
            switched => return switched,
        }
    }
}

fn is_locked(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn configure_and_init(conn: &Connection, expect_wal: bool) -> Result<(), DaemonError> {
    let mode = enable_wal(conn).map_err(sqlite_err)?;
    if expect_wal && !mode.eq_ignore_ascii_case("wal") {
        return Err(DaemonError::StorageError(format!(
            "failed to enable WAL mode for daemon state store; got `{mode}`"
        )));
    }
    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA fullfsync = ON;
         PRAGMA checkpoint_fullfsync = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA busy_timeout = 5000;

         BEGIN IMMEDIATE;

         CREATE TABLE IF NOT EXISTS daemon_meta (
             key   TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS session_leases (
             session_id         INTEGER PRIMARY KEY CHECK (session_id >= 1),
             lease_key          TEXT NOT NULL,
             holder_json        TEXT,
             lease_epoch        INTEGER NOT NULL CHECK (lease_epoch >= 1),
             expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms >= 0),
             move_state         TEXT NOT NULL CHECK (move_state IN ('active', 'frozen')),
             freeze_tx_id       TEXT
         );

         CREATE TABLE IF NOT EXISTS transcript_index (
             session_id         INTEGER PRIMARY KEY CHECK (session_id >= 1),
             workspace_root     TEXT NOT NULL,
             title              TEXT,
             message_count      INTEGER NOT NULL DEFAULT 0 CHECK (message_count >= 0),
             updated_at_unix_ms INTEGER NOT NULL CHECK (updated_at_unix_ms >= 0),
             digest_hex         TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_transcript_index_workspace
             ON transcript_index (workspace_root, updated_at_unix_ms DESC);

         COMMIT;",
    )
    .map_err(sqlite_err)?;
    Ok(())
}

const fn move_state_to_db(state: MoveState) -> &'static str {
    match state {
        MoveState::Active => "active",
        MoveState::Frozen => "frozen",
    }
}

fn move_state_from_db(raw: &str) -> Result<MoveState, DaemonError> {
    match raw {
        "active" => Ok(MoveState::Active),
        "frozen" => Ok(MoveState::Frozen),
        other => Err(DaemonError::StorageError(format!(
            "corrupt move_state `{other}` in session_leases"
        ))),
    }
}

fn u64_to_i64(value: u64, field: &str) -> Result<i64, DaemonError> {
    i64::try_from(value).map_err(|_err| {
        DaemonError::InvalidArgument(format!("field `{field}` value {value} exceeds i64::MAX"))
    })
}

fn i64_to_u64(value: i64, field: &str) -> Result<u64, DaemonError> {
    u64::try_from(value).map_err(|_err| {
        DaemonError::StorageError(format!("corrupt negative `{field}` value {value}"))
    })
}

fn sqlite_err<E: std::fmt::Display>(error: E) -> DaemonError {
    DaemonError::StorageError(format!("daemon sqlite error: {error}"))
}
