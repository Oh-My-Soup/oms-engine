//! Durable counters for IDs that belong to no session (RFC-0001 §2.2).

use oms_contracts::{ConnectionEpoch, ContractError, EngineId};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::SqliteSessionStore;
use crate::schema::{i64_to_u64, sqlite_err, u64_to_i64};

const ENGINE_ID: &str = "engine_id";
const CONNECTION_EPOCH: &str = "connection_epoch";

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
