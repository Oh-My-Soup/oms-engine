//! SQLite schema initialization, v1 -> v2 `session_leases` migration, and CAS/type conversion
//! helpers for [`super::DaemonStateStore`].

use std::{
    thread,
    time::{Duration, Instant},
};

use oms_contracts::LeaseEpoch;
use rusqlite::{Connection, ErrorCode, Transaction, TransactionBehavior};

use crate::{error::DaemonError, leases::MoveState};

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const BUSY_PAUSE: Duration = Duration::from_millis(5);

#[derive(Clone, Copy)]
pub(super) enum EpochWriteCheck {
    RequireAbsent,
    MatchStored(LeaseEpoch),
    Monotonic,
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

pub(super) fn configure_and_init(
    conn: &mut Connection,
    expect_wal: bool,
) -> Result<(), DaemonError> {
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
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(sqlite_err)?;

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS daemon_meta (
             key   TEXT PRIMARY KEY,
             value TEXT NOT NULL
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
             ON transcript_index (workspace_root, updated_at_unix_ms DESC);",
    )
    .map_err(sqlite_err)?;

    ensure_session_leases_v2(&tx)?;
    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

/// Ensure `session_leases` uses `lease_key TEXT PRIMARY KEY` with an optional `data_dir TEXT`
/// column, migrating any pre-existing v1 table (`session_id INTEGER PRIMARY KEY`) atomically in
/// place without dropping live or frozen lease rows.
fn ensure_session_leases_v2(tx: &Transaction<'_>) -> Result<(), DaemonError> {
    let columns: Vec<(String, i64)> = {
        let mut stmt = tx
            .prepare("PRAGMA table_info(session_leases)")
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?))
            })
            .map_err(sqlite_err)?;
        let mut collected = Vec::new();
        for row in rows {
            collected.push(row.map_err(sqlite_err)?);
        }
        collected
    };

    if columns.is_empty() {
        tx.execute_batch(
            "CREATE TABLE session_leases (
                 lease_key          TEXT PRIMARY KEY,
                 data_dir           TEXT,
                 session_id         INTEGER NOT NULL CHECK (session_id >= 1),
                 holder_json        TEXT,
                 lease_epoch        INTEGER NOT NULL CHECK (lease_epoch >= 1),
                 expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms >= 0),
                 move_state         TEXT NOT NULL CHECK (move_state IN ('active', 'frozen')),
                 freeze_tx_id       TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_session_leases_scope
                 ON session_leases (data_dir, session_id);",
        )
        .map_err(sqlite_err)?;
        return Ok(());
    }

    let has_data_dir = columns.iter().any(|(name, _)| name == "data_dir");
    let lease_key_is_pk = columns
        .iter()
        .any(|(name, pk_idx)| name == "lease_key" && *pk_idx == 1);
    if has_data_dir && lease_key_is_pk {
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_session_leases_scope
                 ON session_leases (data_dir, session_id);",
        )
        .map_err(sqlite_err)?;
        return Ok(());
    }

    tx.execute_batch(
        "ALTER TABLE session_leases RENAME TO session_leases_v1;
         CREATE TABLE session_leases (
             lease_key          TEXT PRIMARY KEY,
             data_dir           TEXT,
             session_id         INTEGER NOT NULL CHECK (session_id >= 1),
             holder_json        TEXT,
             lease_epoch        INTEGER NOT NULL CHECK (lease_epoch >= 1),
             expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms >= 0),
             move_state         TEXT NOT NULL CHECK (move_state IN ('active', 'frozen')),
             freeze_tx_id       TEXT
         );
         INSERT INTO session_leases
             (lease_key, data_dir, session_id, holder_json, lease_epoch, expires_at_unix_ms, move_state, freeze_tx_id)
         SELECT
             lease_key, NULL, session_id, holder_json, lease_epoch, expires_at_unix_ms, move_state, freeze_tx_id
         FROM session_leases_v1;
         DROP TABLE session_leases_v1;
         CREATE INDEX IF NOT EXISTS idx_session_leases_scope
             ON session_leases (data_dir, session_id);",
    )
    .map_err(sqlite_err)?;
    Ok(())
}

pub(super) const fn move_state_to_db(state: MoveState) -> &'static str {
    match state {
        MoveState::Active => "active",
        MoveState::Frozen => "frozen",
    }
}

pub(super) fn move_state_from_db(raw: &str) -> Result<MoveState, DaemonError> {
    match raw {
        "active" => Ok(MoveState::Active),
        "frozen" => Ok(MoveState::Frozen),
        other => Err(DaemonError::StorageError(format!(
            "corrupt move_state `{other}` in session_leases"
        ))),
    }
}

pub(super) fn u64_to_i64(value: u64, field: &str) -> Result<i64, DaemonError> {
    i64::try_from(value).map_err(|_err| {
        DaemonError::InvalidArgument(format!("field `{field}` value {value} exceeds i64::MAX"))
    })
}

pub(super) fn i64_to_u64(value: i64, field: &str) -> Result<u64, DaemonError> {
    u64::try_from(value).map_err(|_err| {
        DaemonError::StorageError(format!("corrupt negative `{field}` value {value}"))
    })
}

pub(super) fn resolve_cas_target_epoch(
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

pub(super) fn sqlite_err<E: std::fmt::Display>(error: E) -> DaemonError {
    DaemonError::StorageError(format!("daemon sqlite error: {error}"))
}
