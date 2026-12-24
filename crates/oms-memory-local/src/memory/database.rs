//! Database file permissions, schema and SQLite errors.

use std::{
    path::Path,
    sync::{Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

use oms_platform_user::private;
use oms_sdk::SdkError;
use rusqlite::{Connection, ErrorCode, Transaction, TransactionBehavior};

/// How long to wait for a database that another connection has locked.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause between two attempts to switch a locked database to WAL mode.
const BUSY_PAUSE: Duration = Duration::from_millis(5);

/// Held while [`prepare_private_sqlite_file`] has a database file open. Closing any descriptor of a
/// file drops all POSIX locks that the process holds on it, including those of a SQLite connection
/// that another thread opened in the meantime.
static CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Refuse a symlinked database, and create a missing one for this user alone before SQLite opens
/// it. SQLite itself would create it with the default permissions.
pub(super) fn prepare_private_sqlite_file(path: &Path) -> Result<(), SdkError> {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(SdkError::CapabilityDenied(format!(
            "refusing to open symlinked SQLite database `{}`",
            path.display()
        )));
    }

    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // Close the file here, before the guard is released.
    let created = private::create_new_file(path).map(drop);
    match created {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(SdkError::Internal(format!(
            "failed to create SQLite database `{}`: {error}",
            path.display()
        ))),
    }
}

/// Restrict a database that already existed, and its WAL and SHM files, to this user.
pub(super) fn harden_sqlite_db_files(path: &Path) -> Result<(), SdkError> {
    private::restrict_existing(path).map_err(|error| {
        SdkError::Internal(format!(
            "failed to set 0o600 on SQLite database `{}`: {error}",
            path.display()
        ))
    })?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        match std::fs::symlink_metadata(sidecar_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SdkError::CapabilityDenied(format!(
                    "refusing symlinked SQLite sidecar `{}`",
                    sidecar_path.display()
                )));
            }
            Ok(meta) if meta.is_file() => {
                private::restrict_existing(sidecar_path).map_err(|error| {
                    SdkError::Internal(format!(
                        "failed to restrict SQLite sidecar `{}`: {error}",
                        sidecar_path.display()
                    ))
                })?;
            }
            Ok(_) => {
                return Err(SdkError::CapabilityDenied(format!(
                    "SQLite sidecar `{}` is not a regular file",
                    sidecar_path.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SdkError::Internal(format!(
                    "failed to stat SQLite sidecar `{}`: {error}",
                    sidecar_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Switch the database to WAL mode and return the mode that it has now.
///
/// SQLite does not use its busy timeout for this switch. It fails at once while another connection
/// does the same or closes, so wait here.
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

pub(super) fn configure_and_init(conn: &Connection, expect_wal: bool) -> Result<(), SdkError> {
    let mode = enable_wal(conn).map_err(sqlite_err)?;
    if expect_wal && !mode.eq_ignore_ascii_case("wal") {
        return Err(SdkError::Internal(format!(
            "failed to enable WAL mode for LocalMemorySystem; got `{mode}`"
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

         CREATE TABLE IF NOT EXISTS note_blobs (
             blob_ref    TEXT PRIMARY KEY,
             sha256_hex  TEXT NOT NULL CHECK (length(sha256_hex) = 64),
             bytes       BLOB NOT NULL
         );

         CREATE TABLE IF NOT EXISTS memory_notes (
             scope_key       TEXT NOT NULL,
             note_key        TEXT NOT NULL,
             scope_json      TEXT NOT NULL,
             content         TEXT NOT NULL,
             placement       TEXT NOT NULL,
             priority        INTEGER NOT NULL DEFAULT 0,
             content_digest  TEXT NOT NULL,
             blob_ref        TEXT NOT NULL,
             created_at      INTEGER NOT NULL,
             updated_at      INTEGER NOT NULL,
             PRIMARY KEY (scope_key, note_key),
             FOREIGN KEY (blob_ref) REFERENCES note_blobs(blob_ref)
         );

         CREATE TABLE IF NOT EXISTS retained_exchanges (
             idempotency_key   TEXT PRIMARY KEY,
             session_id        INTEGER NOT NULL,
             branch_id         INTEGER NOT NULL,
             exchange_entry_id INTEGER NOT NULL,
             module_id         TEXT NOT NULL,
             payload_ref       TEXT NOT NULL,
             record_json       TEXT NOT NULL,
             retained_at       INTEGER NOT NULL,
             scope_key         TEXT,
             payload           BLOB
         );

         CREATE TABLE IF NOT EXISTS deleted_scopes (
             scope_key   TEXT PRIMARY KEY,
             scope_json  TEXT NOT NULL,
             deleted_at  INTEGER NOT NULL
         );

         -- Unlike `deleted_scopes`, a row stays when the scope gets new content. It keeps
         -- exchanges from before the deletion out, which can still be on their way.
         CREATE TABLE IF NOT EXISTS scope_erasures (
             scope_key   TEXT PRIMARY KEY,
             erased_at   INTEGER NOT NULL
         );

         -- Phase 1 rollout consolidation outputs tracked per retained exchange idempotency key.
         CREATE TABLE IF NOT EXISTS memory_rollouts (
             rollout_key       TEXT PRIMARY KEY,
             scope_key         TEXT NOT NULL,
             session_id        INTEGER NOT NULL DEFAULT 0,
             branch_id         INTEGER NOT NULL DEFAULT 0,
             source_created_at INTEGER NOT NULL DEFAULT 0,
             summary_text      TEXT NOT NULL,
             created_at        INTEGER NOT NULL,
             consolidated      INTEGER NOT NULL DEFAULT 0 CHECK (consolidated IN (0, 1))
         );
         CREATE INDEX IF NOT EXISTS idx_memory_rollouts_scope
             ON memory_rollouts (scope_key, consolidated, created_at);

         -- Deterministic inverted keyword index over `memory_notes` (rebuilt by `rebuild_index`).
         CREATE TABLE IF NOT EXISTS memory_note_index (
             scope_key TEXT NOT NULL,
             note_key  TEXT NOT NULL,
             token     TEXT NOT NULL,
             PRIMARY KEY (scope_key, note_key, token)
         );
         CREATE INDEX IF NOT EXISTS idx_memory_note_index_token
             ON memory_note_index (scope_key, token);

         COMMIT;",
    )
    .map_err(sqlite_err)?;
    add_retained_content_columns(conn)?;
    add_memory_rollouts_session_columns(conn)
}

/// Migrate older `memory_rollouts` tables to track originating `(session_id, branch_id)` and
/// `source_created_at` so Session scope deletions purge all rollouts regardless of retention scope.
fn add_memory_rollouts_session_columns(conn: &Connection) -> Result<(), SdkError> {
    let tx =
        Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(sqlite_err)?;
    let columns: Vec<String> = {
        let mut stmt = tx
            .prepare("PRAGMA table_info(memory_rollouts)")
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(sqlite_err)?;
        rows.collect::<Result<_, _>>().map_err(sqlite_err)?
    };
    for (column, ddl) in [
        (
            "session_id",
            "ALTER TABLE memory_rollouts ADD COLUMN session_id INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "branch_id",
            "ALTER TABLE memory_rollouts ADD COLUMN branch_id INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "source_created_at",
            "ALTER TABLE memory_rollouts ADD COLUMN source_created_at INTEGER NOT NULL DEFAULT 0",
        ),
    ] {
        if !columns.iter().any(|existing| existing == column) {
            tx.execute(ddl, []).map_err(sqlite_err)?;
        }
    }
    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_memory_rollouts_session
             ON memory_rollouts (session_id, branch_id)",
        [],
    )
    .map_err(sqlite_err)?;
    tx.commit().map_err(sqlite_err)
}

/// Older builds recorded only which exchanges they were given, without scope and content.
fn add_retained_content_columns(conn: &Connection) -> Result<(), SdkError> {
    let tx =
        Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(sqlite_err)?;
    let columns: Vec<String> = {
        let mut stmt = tx
            .prepare("PRAGMA table_info(retained_exchanges)")
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(sqlite_err)?;
        rows.collect::<Result<_, _>>().map_err(sqlite_err)?
    };
    for (column, ddl) in [
        (
            "scope_key",
            "ALTER TABLE retained_exchanges ADD COLUMN scope_key TEXT",
        ),
        (
            "payload",
            "ALTER TABLE retained_exchanges ADD COLUMN payload BLOB",
        ),
    ] {
        if !columns.iter().any(|existing| existing == column) {
            tx.execute(ddl, []).map_err(sqlite_err)?;
        }
    }
    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_retained_exchanges_scope
             ON retained_exchanges (scope_key, retained_at)",
        [],
    )
    .map_err(sqlite_err)?;
    tx.commit().map_err(sqlite_err)
}

/// Write the whole WAL back and empty it, so that deleted content is not left in it.
pub(super) fn truncate_wal(conn: &Connection) -> Result<(), SdkError> {
    let busy: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| row.get(0))
        .map_err(sqlite_err)?;
    if busy != 0 {
        return Err(SdkError::Internal(
            "the memory was deleted, but another process is reading the database, so old bytes can remain in its write-ahead log; delete the scope again".to_owned(),
        ));
    }
    Ok(())
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed by name to `map_err`, which hands over the owned error"
)]
pub(super) fn sqlite_err(err: rusqlite::Error) -> SdkError {
    SdkError::Internal(format!("memory sqlite error: {err}"))
}
