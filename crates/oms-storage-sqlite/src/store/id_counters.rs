//! Durable counters for the IDs that a session hands out.

use oms_contracts::{
    ContractError, EffectId, JournalEntry, LogicalCallId, SessionId, StorageFence,
};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{SqliteSessionStore, lease::validate_fence_readonly_tx};
use crate::schema::{i64_to_u64, sqlite_err, u64_to_i64};

/// Durable monotonic high-water ID counters stored on `sessions` (Astra `H9`).
///
/// An ID below its counter may have been handed out, even if no row names it, and is never
/// handed out again (RFC-0001 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdCounters {
    pub next_run_id: u64,
    pub next_attempt_id: u64,
    pub next_batch_id: u64,
    pub next_trajectory_seq: u64,
    pub next_turn_id: u64,
    pub next_effect_id: u64,
    pub next_logical_call_id: u64,
}

impl Default for SessionIdCounters {
    fn default() -> Self {
        Self {
            next_run_id: 1,
            next_attempt_id: 1,
            next_batch_id: 1,
            next_trajectory_seq: 1,
            next_turn_id: 1,
            next_effect_id: 1,
            next_logical_call_id: 1,
        }
    }
}

impl SqliteSessionStore {
    /// Load durable monotonic high-water ID counters for `session_id` (Astra `H9`).
    ///
    /// For legacy databases where the counter columns defaulted to `1`, conservatively takes
    /// `max(stored, derived_max_from_journal + 1)` so IDs never regress after recovery. The effect
    /// ID also stays above those of the injection receipts, which are stored before the dispatch
    /// of their effect is journaled.
    pub fn load_session_id_counters(
        &self,
        session_id: SessionId,
    ) -> Result<SessionIdCounters, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let stored = load_stored_id_counters_conn(&conn, session_id_i64)?
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        let mut max_run: u64 = 0;
        let mut max_attempt: u64 = 0;
        let mut max_batch: u64 = 0;
        let mut max_traj: u64 = 0;
        let mut max_turn: u64 = 0;
        let mut max_effect: u64 = 0;
        let mut max_call: u64 = 0;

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
                max_turn = max_turn.max(entry.turn_id.as_u64());
                max_effect = max_effect.max(entry.effect_id.map_or(0, EffectId::as_u64));
                max_call = max_call.max(entry.logical_call_id.map_or(0, LogicalCallId::as_u64));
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

        let max_receipt_effect: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(provider_effect_id), 0) FROM injection_receipts
                 WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        max_effect = max_effect.max(i64_to_u64(max_receipt_effect, "provider_effect_id")?);

        Ok(SessionIdCounters {
            next_run_id: stored.next_run_id.max(next_after(max_run, "next_run_id")?),
            next_attempt_id: stored
                .next_attempt_id
                .max(next_after(max_attempt, "next_attempt_id")?),
            next_batch_id: stored
                .next_batch_id
                .max(next_after(max_batch, "next_batch_id")?),
            next_trajectory_seq: stored
                .next_trajectory_seq
                .max(next_after(max_traj, "next_trajectory_seq")?),
            next_turn_id: stored
                .next_turn_id
                .max(next_after(max_turn, "next_turn_id")?),
            next_effect_id: stored
                .next_effect_id
                .max(next_after(max_effect, "next_effect_id")?),
            next_logical_call_id: stored
                .next_logical_call_id
                .max(next_after(max_call, "next_logical_call_id")?),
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

fn next_after(highest: u64, field: &'static str) -> Result<u64, SdkError> {
    highest
        .checked_add(1)
        .ok_or(SdkError::Contract(ContractError::IdOverflow(field)))
}

/// The counter columns as they are stored. Databases from older builds can hold `1` although the
/// journal names higher IDs; [`SqliteSessionStore::load_session_id_counters`] covers that.
pub(crate) fn load_stored_id_counters_conn(
    conn: &Connection,
    session_id_i64: i64,
) -> Result<Option<SessionIdCounters>, SdkError> {
    let row: Option<[i64; 7]> = conn
        .query_row(
            "SELECT next_run_id, next_attempt_id, next_batch_id, next_trajectory_seq,
                    next_turn_id, next_effect_id, next_logical_call_id
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok([
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ])
            },
        )
        .optional()
        .map_err(sqlite_err)?;
    let Some([run, attempt, batch, trajectory, turn, effect, logical_call]) = row else {
        return Ok(None);
    };
    Ok(Some(SessionIdCounters {
        next_run_id: i64_to_u64(run, "next_run_id")?.max(1),
        next_attempt_id: i64_to_u64(attempt, "next_attempt_id")?.max(1),
        next_batch_id: i64_to_u64(batch, "next_batch_id")?.max(1),
        next_trajectory_seq: i64_to_u64(trajectory, "next_trajectory_seq")?.max(1),
        next_turn_id: i64_to_u64(turn, "next_turn_id")?.max(1),
        next_effect_id: i64_to_u64(effect, "next_effect_id")?.max(1),
        next_logical_call_id: i64_to_u64(logical_call, "next_logical_call_id")?.max(1),
    }))
}

pub(crate) fn validate_id_counters(counters: SessionIdCounters) -> Result<(), SdkError> {
    for (value, field) in [
        (counters.next_run_id, "next_run_id"),
        (counters.next_attempt_id, "next_attempt_id"),
        (counters.next_batch_id, "next_batch_id"),
        (counters.next_trajectory_seq, "next_trajectory_seq"),
        (counters.next_turn_id, "next_turn_id"),
        (counters.next_effect_id, "next_effect_id"),
        (counters.next_logical_call_id, "next_logical_call_id"),
    ] {
        if value == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(field)));
        }
    }
    Ok(())
}

pub(crate) fn advance_id_counters_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    counters: SessionIdCounters,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let run_i64 = u64_to_i64(counters.next_run_id, "next_run_id")?;
    let attempt_i64 = u64_to_i64(counters.next_attempt_id, "next_attempt_id")?;
    let batch_i64 = u64_to_i64(counters.next_batch_id, "next_batch_id")?;
    let traj_i64 = u64_to_i64(counters.next_trajectory_seq, "next_trajectory_seq")?;
    let turn_i64 = u64_to_i64(counters.next_turn_id, "next_turn_id")?;
    let effect_i64 = u64_to_i64(counters.next_effect_id, "next_effect_id")?;
    let call_i64 = u64_to_i64(counters.next_logical_call_id, "next_logical_call_id")?;

    let changed = tx
        .execute(
            "UPDATE sessions
             SET next_run_id          = MAX(next_run_id, ?1),
                 next_attempt_id      = MAX(next_attempt_id, ?2),
                 next_batch_id        = MAX(next_batch_id, ?3),
                 next_trajectory_seq  = MAX(next_trajectory_seq, ?4),
                 next_turn_id         = MAX(next_turn_id, ?5),
                 next_effect_id       = MAX(next_effect_id, ?6),
                 next_logical_call_id = MAX(next_logical_call_id, ?7)
             WHERE session_id = ?8",
            params![
                run_i64,
                attempt_i64,
                batch_i64,
                traj_i64,
                turn_i64,
                effect_i64,
                call_i64,
                session_id_i64
            ],
        )
        .map_err(sqlite_err)?;

    if changed != 1 {
        return Err(SdkError::NotFound(format!(
            "session {session_id} not found"
        )));
    }
    Ok(())
}
