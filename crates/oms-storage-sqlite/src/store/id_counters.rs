//! Durable counters for the IDs that a session hands out.

use oms_contracts::{ContractError, JournalEntry, SessionId, StorageFence};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{SqliteSessionStore, lease::validate_fence_readonly_tx};
use crate::schema::{i64_to_u64, sqlite_err, u64_to_i64};

/// Durable monotonic high-water ID counters stored on `sessions` (Astra `H9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdCounters {
    pub next_run_id: u64,
    pub next_attempt_id: u64,
    pub next_batch_id: u64,
    pub next_trajectory_seq: u64,
}

impl Default for SessionIdCounters {
    fn default() -> Self {
        Self {
            next_run_id: 1,
            next_attempt_id: 1,
            next_batch_id: 1,
            next_trajectory_seq: 1,
        }
    }
}

impl SqliteSessionStore {
    /// Load durable monotonic high-water ID counters for `session_id` (Astra `H9`).
    ///
    /// For legacy databases where the counter columns defaulted to `1`, conservatively takes
    /// `max(stored, derived_max_from_journal + 1)` so IDs never regress after recovery.
    pub fn load_session_id_counters(
        &self,
        session_id: SessionId,
    ) -> Result<SessionIdCounters, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let row: Option<(i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT next_run_id, next_attempt_id, next_batch_id, next_trajectory_seq
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (stored_run, stored_attempt, stored_batch, stored_traj) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        let mut max_run: u64 = 0;
        let mut max_attempt: u64 = 0;
        let mut max_batch: u64 = 0;
        let mut max_traj: u64 = 0;

        {
            let mut stmt = conn
                .prepare(
                    "SELECT entry_json FROM execution_journal
                     WHERE session_id = ?1
                     ORDER BY seq ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![session_id_i64], |columns| {
                    columns.get::<_, String>(0)
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let json = row.map_err(sqlite_err)?;
                let entry: JournalEntry = serde_json::from_str(&json)
                    .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;
                if let Some(value) = entry
                    .payload_json
                    .get("run_id")
                    .and_then(serde_json::Value::as_u64)
                {
                    max_run = max_run.max(value);
                }
                if let Some(value) = entry
                    .payload_json
                    .get("attempt_id")
                    .and_then(serde_json::Value::as_u64)
                {
                    max_attempt = max_attempt.max(value);
                }
                if let Some(value) = entry
                    .payload_json
                    .get("batch_id")
                    .and_then(serde_json::Value::as_u64)
                {
                    max_batch = max_batch.max(value);
                }
                if let Some(value) = entry
                    .payload_json
                    .get("trajectory_seq")
                    .or_else(|| entry.payload_json.get("trajectory_event_id"))
                    .and_then(serde_json::Value::as_u64)
                {
                    max_traj = max_traj.max(value);
                }
            }
        }

        let derived_run = max_run
            .checked_add(1)
            .ok_or(SdkError::Contract(ContractError::IdOverflow("next_run_id")))?;
        let derived_attempt =
            max_attempt
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow(
                    "next_attempt_id",
                )))?;
        let derived_batch =
            max_batch
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow(
                    "next_batch_id",
                )))?;
        let derived_traj =
            max_traj
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow(
                    "next_trajectory_seq",
                )))?;

        Ok(SessionIdCounters {
            next_run_id: i64_to_u64(stored_run, "next_run_id")?
                .max(derived_run)
                .max(1),
            next_attempt_id: i64_to_u64(stored_attempt, "next_attempt_id")?
                .max(derived_attempt)
                .max(1),
            next_batch_id: i64_to_u64(stored_batch, "next_batch_id")?
                .max(derived_batch)
                .max(1),
            next_trajectory_seq: i64_to_u64(stored_traj, "next_trajectory_seq")?
                .max(derived_traj)
                .max(1),
        })
    }

    /// Monotonically advance persistent session ID counters inside `BEGIN IMMEDIATE` after
    /// validating `fence` (`lease_valid`, `lease_holder`, `lease_epoch`, `expected_rev`, `Active`
    /// move state), without modifying `sessions.revision` (Astra `H9`).
    pub fn advance_session_id_counters(
        &self,
        session_id: SessionId,
        fence: &StorageFence,
        counters: SessionIdCounters,
    ) -> Result<(), SdkError> {
        if fence.session_id != session_id {
            return Err(SdkError::InvalidArgument(format!(
                "fence session_id {} does not match target session_id {}",
                fence.session_id, session_id
            )));
        }
        validate_id_counters(counters)?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        validate_fence_readonly_tx(&tx, fence)?;
        advance_id_counters_tx(&tx, session_id, counters)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }
}

pub(super) fn validate_id_counters(counters: SessionIdCounters) -> Result<(), SdkError> {
    if counters.next_run_id == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "next_run_id",
        )));
    }
    if counters.next_attempt_id == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "next_attempt_id",
        )));
    }
    if counters.next_batch_id == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "next_batch_id",
        )));
    }
    if counters.next_trajectory_seq == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "next_trajectory_seq",
        )));
    }
    Ok(())
}

pub(super) fn advance_id_counters_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    counters: SessionIdCounters,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let run_i64 = u64_to_i64(counters.next_run_id, "next_run_id")?;
    let attempt_i64 = u64_to_i64(counters.next_attempt_id, "next_attempt_id")?;
    let batch_i64 = u64_to_i64(counters.next_batch_id, "next_batch_id")?;
    let traj_i64 = u64_to_i64(counters.next_trajectory_seq, "next_trajectory_seq")?;

    let changed = tx
        .execute(
            "UPDATE sessions
             SET next_run_id         = MAX(next_run_id, ?1),
                 next_attempt_id     = MAX(next_attempt_id, ?2),
                 next_batch_id       = MAX(next_batch_id, ?3),
                 next_trajectory_seq = MAX(next_trajectory_seq, ?4)
             WHERE session_id = ?5",
            params![run_i64, attempt_i64, batch_i64, traj_i64, session_id_i64],
        )
        .map_err(sqlite_err)?;

    if changed != 1 {
        return Err(SdkError::NotFound(format!(
            "session {session_id} not found"
        )));
    }
    Ok(())
}
