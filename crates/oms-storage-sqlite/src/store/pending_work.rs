//! Journaled work that a crash left unresolved.

use std::collections::{HashMap, HashSet};

use oms_contracts::{BranchId, EffectLifecycleState, JournalEntry, SessionId};
use oms_sdk::SdkError;
use rusqlite::{Connection, params};

use super::SqliteSessionStore;
use crate::schema::{sqlite_err, u64_to_i64};

impl SqliteSessionStore {
    /// Crash-recovery query returning every journaled effect that crossed `MayHaveDispatched`
    /// (`DispatchCommitted` or `Dispatched`) without a subsequent terminal outcome
    /// (`Completed`, `Failed`, `Denied`, `Cancelled`, `OutcomeUnknown`, or `Recorded`).
    ///
    /// Used on startup to conservatively reconcile pending effects to `OutcomeUnknown`
    /// with zero blind re-execution (RFC-0001 §2.2, Scenario 4).
    pub fn load_pending_dispatches(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<JournalEntry>, SdkError> {
        let conn = self.lock_conn()?;
        load_pending_dispatches_conn(&conn, session_id)
    }

    /// Crash-recovery query returning completed provider response journal entries
    /// (`logical_call_id IS NULL`, `effect_id IS NOT NULL`, `state == Completed`) that have NOT
    /// yet been canonically adopted by a subsequent `Recorded` (or terminal error) journal entry.
    ///
    /// Allows `SessionCoordinator::recover_session` to reconstruct and adopt completed-but-unadopted
    /// provider turns without re-invoking the provider.
    pub fn load_pending_provider_outcomes(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<JournalEntry>, SdkError> {
        let conn = self.lock_conn()?;
        load_pending_provider_outcomes_conn(&conn, session_id)
    }
}

/// Refuse to copy a branch while a call of it has no result in the transcript. Recovery only
/// looks at its own branch, so it would not find the call on the copy, and the model could repeat
/// it there.
///
/// The results of a tool batch are adopted together with the provider response that asked for it,
/// so a finished tool whose result is missing shows up as a pending provider outcome.
pub(super) fn ensure_no_open_work(
    conn: &Connection,
    session_id: SessionId,
    branch_id: BranchId,
) -> Result<(), SdkError> {
    let mut open_work = load_pending_dispatches_conn(conn, session_id)?;
    open_work.extend(load_pending_provider_outcomes_conn(conn, session_id)?);
    if open_work.iter().any(|entry| entry.branch_id == branch_id) {
        return Err(SdkError::InvalidArgument(format!(
            "branch {branch_id} of session {session_id} has unfinished work, which a copy would lose; open the session with a model first, so that the outcome is recorded"
        )));
    }
    Ok(())
}

fn load_pending_dispatches_conn(
    conn: &Connection,
    session_id: SessionId,
) -> Result<Vec<JournalEntry>, SdkError> {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    enum EffectKey {
        Effect(u64),
        LogicalCall(u64),
        Row(i64),
    }

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut stmt = conn
        .prepare(
            "SELECT seq, entry_json FROM execution_journal
             WHERE session_id = ?1
             ORDER BY seq ASC",
        )
        .map_err(sqlite_err)?;

    let rows = stmt
        .query_map(params![session_id_i64], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sqlite_err)?;

    let mut resolved_effects: HashSet<u64> = HashSet::new();
    let mut resolved_calls: HashSet<u64> = HashSet::new();
    let mut latest_by_key: HashMap<EffectKey, (i64, JournalEntry)> = HashMap::new();

    for row in rows {
        let (seq, json) = row.map_err(sqlite_err)?;
        let entry: JournalEntry = serde_json::from_str(&json)
            .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;

        if is_terminal_lifecycle_state(entry.state) {
            if let Some(eid) = entry.effect_id {
                resolved_effects.insert(eid.as_u64());
            }
            if let Some(lcid) = entry.logical_call_id {
                resolved_calls.insert(lcid.as_u64());
            }
        }

        let key = if let Some(eid) = entry.effect_id {
            EffectKey::Effect(eid.as_u64())
        } else if let Some(lcid) = entry.logical_call_id {
            EffectKey::LogicalCall(lcid.as_u64())
        } else {
            EffectKey::Row(seq)
        };

        latest_by_key
            .entry(key)
            .and_modify(|(_, existing)| *existing = entry.clone())
            .or_insert((seq, entry));
    }

    let mut pending: Vec<(i64, JournalEntry)> = latest_by_key
        .into_values()
        .filter(|(_, entry)| {
            matches!(
                entry.state,
                EffectLifecycleState::DispatchCommitted | EffectLifecycleState::Dispatched
            ) && !entry
                .effect_id
                .is_some_and(|eid| resolved_effects.contains(&eid.as_u64()))
                && !entry
                    .logical_call_id
                    .is_some_and(|lcid| resolved_calls.contains(&lcid.as_u64()))
        })
        .collect();

    pending.sort_by_key(|(first_seq, _)| *first_seq);
    Ok(pending.into_iter().map(|(_, entry)| entry).collect())
}

fn load_pending_provider_outcomes_conn(
    conn: &Connection,
    session_id: SessionId,
) -> Result<Vec<JournalEntry>, SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut stmt = conn
        .prepare(
            "SELECT seq, entry_json FROM execution_journal
             WHERE session_id = ?1
             ORDER BY seq ASC",
        )
        .map_err(sqlite_err)?;

    let rows = stmt
        .query_map(params![session_id_i64], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sqlite_err)?;

    let mut completed_provider: Vec<(i64, u64, JournalEntry)> = Vec::new();
    let mut adopted_effects: HashSet<u64> = HashSet::new();
    let mut adopted_turns: HashSet<u64> = HashSet::new();

    for row in rows {
        let (seq, json) = row.map_err(sqlite_err)?;
        let entry: JournalEntry = serde_json::from_str(&json)
            .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;

        let kind = entry
            .payload_json
            .get("kind")
            .and_then(serde_json::Value::as_str);

        match entry.state {
            EffectLifecycleState::Completed
                if entry.logical_call_id.is_none()
                    && entry.effect_id.is_some()
                    && matches!(
                        kind,
                        Some(
                            "provider_response_received"
                                | "ProviderResponseReceived"
                                | "provider_turn_completed"
                                | "provider_outcome"
                        ) | None
                    ) =>
            {
                if let Some(eid) = entry.effect_id {
                    completed_provider.push((seq, eid.as_u64(), entry));
                }
            }
            EffectLifecycleState::Recorded => {
                if let Some(eid) = entry.effect_id {
                    adopted_effects.insert(eid.as_u64());
                }
                if let Some(peid) = entry
                    .payload_json
                    .get("provider_effect_id")
                    .and_then(serde_json::Value::as_u64)
                {
                    adopted_effects.insert(peid);
                }
                if matches!(
                    kind,
                    Some(
                        "assistant_turn_recorded"
                            | "assistant_tool_call_turn_recorded"
                            | "grouped_exchange_recorded"
                            | "provider_outcome_adopted"
                    )
                ) {
                    adopted_turns.insert(entry.turn_id.as_u64());
                }
            }
            EffectLifecycleState::Failed
            | EffectLifecycleState::Denied
            | EffectLifecycleState::Cancelled
            | EffectLifecycleState::OutcomeUnknown => {
                if let Some(eid) = entry.effect_id {
                    adopted_effects.insert(eid.as_u64());
                }
            }
            _ => {}
        }
    }

    let mut pending: Vec<(i64, JournalEntry)> = completed_provider
        .into_iter()
        .filter(|(_, eid, entry)| {
            !adopted_effects.contains(eid) && !adopted_turns.contains(&entry.turn_id.as_u64())
        })
        .map(|(seq, _, entry)| (seq, entry))
        .collect();

    pending.sort_by_key(|(seq, _)| *seq);
    Ok(pending.into_iter().map(|(_, entry)| entry).collect())
}

const fn is_terminal_lifecycle_state(state: EffectLifecycleState) -> bool {
    matches!(
        state,
        EffectLifecycleState::Completed
            | EffectLifecycleState::Failed
            | EffectLifecycleState::Denied
            | EffectLifecycleState::Cancelled
            | EffectLifecycleState::OutcomeUnknown
            | EffectLifecycleState::Recorded
    )
}
