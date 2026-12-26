//! Durable counters for IDs that belong to no session (RFC-0001 §2.2).

use oms_contracts::{ConnectionEpoch, ContractError, EngineId, SessionId};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::SqliteSessionStore;
use crate::schema::{i64_to_u64, sqlite_err, u64_to_i64};

const ENGINE_ID: &str = "engine_id";
const CONNECTION_EPOCH: &str = "connection_epoch";
const SESSION_ID: &str = "session_id";

impl SqliteSessionStore {
    /// Hand out an [`EngineId`] that no other engine of this database has or had.
    ///
    /// Older builds used the process ID. The new ID is also above every lease holder in the
    /// database, so it never equals one of those.
    pub fn allocate_engine_id(&self) -> Result<EngineId, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let highest_holder: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(lease_holder), 0) FROM sessions",
                [],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        let above_holders = i64_to_u64(highest_holder, "lease_holder")?
            .checked_add(1)
            .ok_or(SdkError::Contract(ContractError::IdOverflow(ENGINE_ID)))?;
        let id = allocate_tx(&tx, ENGINE_ID, above_holders)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(EngineId::new(id))
    }

    /// Hand out a [`ConnectionEpoch`] that no other module connection of this database has or had.
    pub fn allocate_connection_epoch(&self) -> Result<ConnectionEpoch, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let epoch = allocate_tx(&tx, CONNECTION_EPOCH, 1)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(ConnectionEpoch::new(epoch))
    }

    /// Hand out a monotonic [`SessionId`] strictly above every active, deleted, or previously
    /// moved session in this database so deleted session IDs are never reused.
    pub fn allocate_session_id(&self) -> Result<SessionId, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let id = allocate_session_id_tx(&tx)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(id)
    }
}

/// Variant of [`SqliteSessionStore::allocate_session_id`] inside an active transaction.
pub(crate) fn allocate_session_id_tx(tx: &Transaction<'_>) -> Result<SessionId, SdkError> {
    let highest_used: i64 = tx
        .query_row(
            "SELECT MAX(
                 COALESCE((SELECT MAX(session_id) FROM sessions), 0),
                 COALESCE((SELECT MAX(session_id) FROM deleted_sessions), 0),
                 COALESCE((SELECT MAX(session_id) FROM session_move_tx_history), 0)
             )",
            [],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    let minimum = i64_to_u64(highest_used, "session_id")?
        .checked_add(1)
        .ok_or(SdkError::Contract(ContractError::IdOverflow(SESSION_ID)))?;
    allocate_tx(tx, SESSION_ID, minimum).map(SessionId::new)
}

/// Advance the monotonic `"session_id"` counter to at least `session_id + 1` inside an active
/// transaction (for example, when deleting a session).
pub(super) fn advance_session_id_counter_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<(), SdkError> {
    let Some(minimum) = session_id.as_u64().checked_add(1) else {
        return Ok(());
    };
    let Ok(minimum_i64) = i64::try_from(minimum) else {
        return Ok(());
    };
    let stored: Option<i64> = tx
        .query_row(
            "SELECT next_value FROM store_counters WHERE name = ?1",
            params![SESSION_ID],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    let next_value = match stored {
        Some(existing) => existing.max(minimum_i64),
        None => minimum_i64,
    };
    tx.execute(
        "INSERT INTO store_counters (name, next_value) VALUES (?1, ?2)
         ON CONFLICT(name) DO UPDATE SET next_value = excluded.next_value",
        params![SESSION_ID, next_value],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Return the next value of the counter, at least `minimum`, and store its successor.
fn allocate_tx(tx: &Transaction<'_>, name: &'static str, minimum: u64) -> Result<u64, SdkError> {
    let stored: Option<i64> = tx
        .query_row(
            "SELECT next_value FROM store_counters WHERE name = ?1",
            params![name],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    let value = match stored {
        Some(next) => i64_to_u64(next, "next_value")?.max(minimum),
        None => minimum,
    };
    let successor = value
        .checked_add(1)
        .ok_or(SdkError::Contract(ContractError::IdOverflow(name)))?;
    tx.execute(
        "INSERT INTO store_counters (name, next_value) VALUES (?1, ?2)
         ON CONFLICT(name) DO UPDATE SET next_value = excluded.next_value",
        params![name, u64_to_i64(successor, "next_value")?],
    )
    .map_err(sqlite_err)?;
    Ok(value)
}
