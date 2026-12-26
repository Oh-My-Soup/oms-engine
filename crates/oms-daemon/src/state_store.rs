//! Durable private (`0600`) SQLite WAL state store for `oms-daemon`.
//!
//! Persists session leases, named mutex leases, monotonic high-water lease epochs, and the
//! cross-session transcript metadata index so state survives daemon restart cleanly without
//! weakening lease fencing (`R14`, `CS-34`, `CS-37`).

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use oms_contracts::{ContentDigest, LeaseEpoch, SessionId};
use oms_platform_user::private;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::{
    coordination::{MutexLeaseRecord, TranscriptIndexEntry},
    error::DaemonError,
    leases::{LeaseHolder, MoveState, SessionLeaseRecord},
    lifecycle::DaemonLockFile,
};

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const BUSY_PAUSE: Duration = Duration::from_millis(5);
const META_HIGH_WATER_EPOCH: &str = "high_water_lease_epoch";
const META_HIGH_WATER_MUTEX_EPOCH: &str = "high_water_mutex_epoch";
const SQLITE_SIDECAR_SUFFIXES: &[&str] = &["-wal", "-shm", "-journal"];

/// Serialized process lock guarding private database creation so closing a file descriptor
/// never drops POSIX locks held by a concurrent SQLite handle in the same process.
static CREATE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy)]
enum EpochWriteCheck {
    RequireAbsent,
    MatchStored(LeaseEpoch),
    Monotonic,
}

/// Durable private (`0600`) SQLite WAL state store backing `oms-daemon`.
///
/// Holds an exclusive [`DaemonLockFile`] (`<db_path>.lock`) for disk-backed databases so two
/// daemons cannot concurrently share the same `--state-db` and hand out colliding lease epochs.
pub struct DaemonStateStore {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
    _lock: Option<DaemonLockFile>,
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
    /// Rejects symlinks and non-regular files on both the database and its `-wal`/`-shm`/`-journal`
    /// sidecars, and enforces private permissions fail-closed.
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
                private::check_owner_only(parent).map_err(|error| {
                    DaemonError::StorageError(format!(
                        "untrusted daemon state directory `{}`: {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        let lock_path = sidecar_path(path, ".lock");
        let lock = DaemonLockFile::acquire(&lock_path)?;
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
            _lock: Some(lock),
        })
    }

    /// Open an isolated in-memory daemon state database for deterministic tests.
    pub fn open_in_memory() -> Result<Self, DaemonError> {
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        configure_and_init(&conn, false)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: None,
            _lock: None,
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
        load_meta_epoch(&conn, META_HIGH_WATER_EPOCH)
    }

    /// Load the persisted high-water [`LeaseEpoch`] across all named mutexes, if recorded.
    pub fn load_high_water_mutex_epoch(&self) -> Result<Option<LeaseEpoch>, DaemonError> {
        let conn = self.lock_conn();
        load_meta_epoch(&conn, META_HIGH_WATER_MUTEX_EPOCH)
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

    /// Atomically persist a [`SessionLeaseRecord`] with compare-and-swap fencing against the
    /// stored row's `lease_epoch` and advance the durable high-water epoch.
    ///
    /// - When `expected_prior_epoch` is `None`, inserts only if no row exists for `session_id`
    ///   (failing closed with [`DaemonError::StaleLeaseEpoch`] if another writer already created
    ///   one).
    /// - When `expected_prior_epoch` is `Some(expected)`, updates only if the persisted row's
    ///   `lease_epoch` equals `expected` AND `record.lease_epoch >= expected` (failing closed
    ///   with [`DaemonError::StaleLeaseEpoch`] on any mismatch or regression).
    /// - Fails closed if `high_water_lease_epoch` metadata is corrupt (`CS-34`).
    pub fn save_lease_cas(
        &self,
        record: &SessionLeaseRecord,
        expected_prior_epoch: Option<LeaseEpoch>,
    ) -> Result<(), DaemonError> {
        let check = match expected_prior_epoch {
            None => EpochWriteCheck::RequireAbsent,
            Some(epoch) => EpochWriteCheck::MatchStored(epoch),
        };
        self.save_lease_inner(record, check)
    }

    /// Atomically persist a [`SessionLeaseRecord`] and advance the durable high-water epoch,
    /// rejecting any epoch regression against the currently persisted row (`CS-34`).
    pub fn save_lease(&self, record: &SessionLeaseRecord) -> Result<(), DaemonError> {
        self.save_lease_inner(record, EpochWriteCheck::Monotonic)
    }

    fn save_lease_inner(
        &self,
        record: &SessionLeaseRecord,
        epoch_check: EpochWriteCheck,
    ) -> Result<(), DaemonError> {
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

        let current_hw_val =
            load_meta_epoch(&tx, META_HIGH_WATER_EPOCH)?.map_or(0, LeaseEpoch::as_u64);
        let stored_epoch_opt: Option<i64> = tx
            .query_row(
                "SELECT lease_epoch FROM session_leases WHERE session_id = ?1",
                params![sid_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        let target_stored_epoch =
            resolve_cas_target_epoch(&record.lease_key, epoch_i64, epoch_check, stored_epoch_opt)?;
        match target_stored_epoch {
            None => {
                tx.execute(
                    "INSERT INTO session_leases
                        (session_id, lease_key, holder_json, lease_epoch, expires_at_unix_ms, move_state, freeze_tx_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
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
            }
            Some(expected_i64) => {
                let updated = tx
                    .execute(
                        "UPDATE session_leases
                         SET lease_key = ?2,
                             holder_json = ?3,
                             lease_epoch = ?4,
                             expires_at_unix_ms = ?5,
                             move_state = ?6,
                             freeze_tx_id = ?7
                         WHERE session_id = ?1 AND lease_epoch = ?8",
                        params![
                            sid_i64,
                            record.lease_key,
                            holder_json,
                            epoch_i64,
                            expires_i64,
                            move_state_str,
                            record.freeze_tx_id,
                            expected_i64,
                        ],
                    )
                    .map_err(sqlite_err)?;
                if updated != 1 {
                    return Err(DaemonError::StaleLeaseEpoch(format!(
                        "{} CAS failed at stored epoch {expected_i64}",
                        record.lease_key
                    )));
                }
            }
        }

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

    /// Load all persisted [`MutexLeaseRecord`] entries ordered by `name ASC`.
    pub fn load_all_mutexes(&self) -> Result<Vec<MutexLeaseRecord>, DaemonError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT name, holder_id, lease_epoch, acquired_at_unix_ms, expires_at_unix_ms
                 FROM named_mutexes
                 ORDER BY name ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (name, holder_id, raw_epoch, raw_acquired, raw_expires) =
                row.map_err(sqlite_err)?;
            let epoch_num = i64_to_u64(raw_epoch, "lease_epoch")?;
            if epoch_num == 0 {
                return Err(DaemonError::StorageError(
                    "corrupt zero lease_epoch in named_mutexes".to_owned(),
                ));
            }
            out.push(MutexLeaseRecord {
                name,
                holder_id,
                lease_epoch: LeaseEpoch::new(epoch_num),
                acquired_at_unix_ms: i64_to_u64(raw_acquired, "acquired_at_unix_ms")?,
                expires_at_unix_ms: i64_to_u64(raw_expires, "expires_at_unix_ms")?,
            });
        }
        Ok(out)
    }

    /// Atomically persist a [`MutexLeaseRecord`] with compare-and-swap fencing against the
    /// stored row's `lease_epoch` and advance the durable mutex high-water epoch.
    pub fn save_mutex_cas(
        &self,
        record: &MutexLeaseRecord,
        expected_prior_epoch: Option<LeaseEpoch>,
        min_high_water_epoch: u64,
    ) -> Result<(), DaemonError> {
        let check = match expected_prior_epoch {
            None => EpochWriteCheck::RequireAbsent,
            Some(epoch) => EpochWriteCheck::MatchStored(epoch),
        };
        self.save_mutex_inner(record, check, min_high_water_epoch)
    }

    /// Atomically persist a [`MutexLeaseRecord`] and advance the durable mutex high-water epoch,
    /// rejecting any epoch regression against the currently persisted row (`CS-34`).
    pub fn save_mutex(
        &self,
        record: &MutexLeaseRecord,
        min_high_water_epoch: u64,
    ) -> Result<(), DaemonError> {
        self.save_mutex_inner(record, EpochWriteCheck::Monotonic, min_high_water_epoch)
    }

    fn save_mutex_inner(
        &self,
        record: &MutexLeaseRecord,
        epoch_check: EpochWriteCheck,
        min_high_water_epoch: u64,
    ) -> Result<(), DaemonError> {
        let epoch_i64 = u64_to_i64(record.lease_epoch.as_u64(), "lease_epoch")?;
        let acquired_i64 = u64_to_i64(record.acquired_at_unix_ms, "acquired_at_unix_ms")?;
        let expires_i64 = u64_to_i64(record.expires_at_unix_ms, "expires_at_unix_ms")?;

        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let current_hw =
            load_meta_epoch(&tx, META_HIGH_WATER_MUTEX_EPOCH)?.map_or(0, LeaseEpoch::as_u64);
        let stored_epoch_opt: Option<i64> = tx
            .query_row(
                "SELECT lease_epoch FROM named_mutexes WHERE name = ?1",
                params![record.name],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        let target_stored_epoch = resolve_cas_target_epoch(
            &format!("mutex `{}`", record.name),
            epoch_i64,
            epoch_check,
            stored_epoch_opt,
        )?;
        match target_stored_epoch {
            None => {
                tx.execute(
                    "INSERT INTO named_mutexes
                        (name, holder_id, lease_epoch, acquired_at_unix_ms, expires_at_unix_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        record.name,
                        record.holder_id,
                        epoch_i64,
                        acquired_i64,
                        expires_i64,
                    ],
                )
                .map_err(sqlite_err)?;
            }
            Some(expected_i64) => {
                let updated = tx
                    .execute(
                        "UPDATE named_mutexes
                         SET holder_id = ?2,
                             lease_epoch = ?3,
                             acquired_at_unix_ms = ?4,
                             expires_at_unix_ms = ?5
                         WHERE name = ?1 AND lease_epoch = ?6",
                        params![
                            record.name,
                            record.holder_id,
                            epoch_i64,
                            acquired_i64,
                            expires_i64,
                            expected_i64,
                        ],
                    )
                    .map_err(sqlite_err)?;
                if updated != 1 {
                    return Err(DaemonError::StaleLeaseEpoch(format!(
                        "mutex `{}` CAS failed at stored epoch {expected_i64}",
                        record.name
                    )));
                }
            }
        }

        let next_hw = current_hw
            .max(min_high_water_epoch)
            .max(record.lease_epoch.as_u64());
        tx.execute(
            "INSERT INTO daemon_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_HIGH_WATER_MUTEX_EPOCH, next_hw.to_string()],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Atomically evict expired mutex rows while preserving `high_water_mutex_epoch`.
    pub fn evict_expired_mutexes(
        &self,
        names: &[String],
        min_high_water_epoch: u64,
    ) -> Result<(), DaemonError> {
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let current_hw =
            load_meta_epoch(&tx, META_HIGH_WATER_MUTEX_EPOCH)?.map_or(0, LeaseEpoch::as_u64);
        let next_hw = current_hw.max(min_high_water_epoch);
        if next_hw > 0 {
            tx.execute(
                "INSERT INTO daemon_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![META_HIGH_WATER_MUTEX_EPOCH, next_hw.to_string()],
            )
            .map_err(sqlite_err)?;
        }
        for name in names {
            tx.execute("DELETE FROM named_mutexes WHERE name = ?1", params![name])
                .map_err(sqlite_err)?;
        }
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
                entry.digest.as_hex(),
            ],
        )
        .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Atomically update a batch of relocated [`TranscriptIndexEntry`] rows in a single SQLite
    /// transaction.
    pub fn relocate_transcript_workspaces(
        &self,
        entries: &[TranscriptIndexEntry],
    ) -> Result<(), DaemonError> {
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        for entry in entries {
            let sid_i64 = u64_to_i64(entry.session_id.as_u64(), "session_id")?;
            let msg_count_i64 = u64_to_i64(entry.message_count, "message_count")?;
            let updated_i64 = u64_to_i64(entry.updated_at_unix_ms, "updated_at_unix_ms")?;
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
                    entry.digest.as_hex(),
                ],
            )
            .map_err(sqlite_err)?;
        }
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
            let (raw_session_id, workspace_root, title, msg_count_i64, updated_i64, raw_digest) =
                row.map_err(sqlite_err)?;
            let session_num = i64_to_u64(raw_session_id, "session_id")?;
            if session_num == 0 {
                return Err(DaemonError::StorageError(
                    "corrupt zero session_id in transcript_index".to_owned(),
                ));
            }
            let digest = ContentDigest::from_hex(&raw_digest).map_err(|error| {
                DaemonError::StorageError(format!(
                    "corrupt transcript digest `{raw_digest}`: {error}"
                ))
            })?;
            out.push(TranscriptIndexEntry {
                session_id: SessionId::new(session_num),
                workspace_root,
                title,
                message_count: i64_to_u64(msg_count_i64, "message_count")?,
                updated_at_unix_ms: i64_to_u64(updated_i64, "updated_at_unix_ms")?,
                digest,
            });
        }
        Ok(out)
    }
}

fn load_meta_epoch(conn: &Connection, key: &str) -> Result<Option<LeaseEpoch>, DaemonError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM daemon_meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    match raw {
        Some(text) => {
            let value = text.parse::<u64>().map_err(|error| {
                DaemonError::StorageError(format!("corrupt {key} `{text}`: {error}"))
            })?;
            if value == 0 {
                return Err(DaemonError::StorageError(format!("corrupt zero {key}")));
            }
            Ok(Some(LeaseEpoch::new(value)))
        }
        None => Ok(None),
    }
}

fn check_optional_regular_sqlite_path(path: &Path, label: &str) -> Result<bool, DaemonError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DaemonError::StorageError(format!(
                    "refusing symlinked {label} `{}`",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(DaemonError::StorageError(format!(
                    "refusing non-regular {label} `{}`",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(DaemonError::StorageError(format!(
            "failed to inspect {label} `{}`: {error}",
            path.display()
        ))),
    }
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn prepare_private_sqlite_file(path: &Path) -> Result<(), DaemonError> {
    let _exists = check_optional_regular_sqlite_path(path, "daemon state database")?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = sidecar_path(path, suffix);
        let _sidecar_exists =
            check_optional_regular_sqlite_path(&sidecar, "daemon state database sidecar")?;
    }

    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    match private::create_new_file(path).map(drop) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let _still_regular = check_optional_regular_sqlite_path(path, "daemon state database")?;
            Ok(())
        }
        Err(error) => Err(DaemonError::StorageError(format!(
            "failed to create daemon state database `{}`: {error}",
            path.display()
        ))),
    }
}

fn harden_sqlite_sidecars(path: &Path) -> Result<(), DaemonError> {
    let _regular = check_optional_regular_sqlite_path(path, "daemon state database")?;
    private::restrict_existing(path).map_err(|error| {
        DaemonError::StorageError(format!(
            "failed to enforce 0600 on daemon state database `{}`: {error}",
            path.display()
        ))
    })?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = sidecar_path(path, suffix);
        if check_optional_regular_sqlite_path(&sidecar, "daemon state database sidecar")? {
            private::restrict_existing(&sidecar).map_err(|error| {
                DaemonError::StorageError(format!(
                    "failed to enforce 0600 on daemon state database sidecar `{}`: {error}",
                    sidecar.display()
                ))
            })?;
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

         CREATE TABLE IF NOT EXISTS named_mutexes (
             name                TEXT PRIMARY KEY,
             holder_id           TEXT,
             lease_epoch         INTEGER NOT NULL CHECK (lease_epoch >= 1),
             acquired_at_unix_ms INTEGER NOT NULL CHECK (acquired_at_unix_ms >= 0),
             expires_at_unix_ms  INTEGER NOT NULL CHECK (expires_at_unix_ms >= 0)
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

fn resolve_cas_target_epoch(
    label: &str,
    new_epoch_i64: i64,
    epoch_check: EpochWriteCheck,
    stored_epoch_opt: Option<i64>,
) -> Result<Option<i64>, DaemonError> {
    match epoch_check {
        EpochWriteCheck::RequireAbsent => match stored_epoch_opt {
            None => Ok(None),
            Some(stored_epoch) => Err(DaemonError::StaleLeaseEpoch(format!(
                "{label} already exists in state store at epoch {stored_epoch}"
            ))),
        },
        EpochWriteCheck::MatchStored(expected) => {
            let expected_i64 = u64_to_i64(expected.as_u64(), "expected_lease_epoch")?;
            if new_epoch_i64 < expected_i64 {
                return Err(DaemonError::StaleLeaseEpoch(format!(
                    "{label} cannot regress epoch from {expected_i64} to {new_epoch_i64}"
                )));
            }
            if stored_epoch_opt != Some(expected_i64) {
                return Err(DaemonError::StaleLeaseEpoch(format!(
                    "{label} CAS failed: expected stored epoch {expected_i64}, found {stored_epoch_opt:?}"
                )));
            }
            Ok(Some(expected_i64))
        }
        EpochWriteCheck::Monotonic => match stored_epoch_opt {
            None => Ok(None),
            Some(stored_epoch) => {
                if new_epoch_i64 < stored_epoch {
                    return Err(DaemonError::StaleLeaseEpoch(format!(
                        "{label} stale write epoch {new_epoch_i64} behind stored epoch {stored_epoch}"
                    )));
                }
                Ok(Some(stored_epoch))
            }
        },
    }
}

fn sqlite_err<E: std::fmt::Display>(error: E) -> DaemonError {
    DaemonError::StorageError(format!("daemon sqlite error: {error}"))
}
