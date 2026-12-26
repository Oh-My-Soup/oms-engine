//! Non-mutating batch session lease probe helper (`session lease`).

use oms_contracts::SessionId;
use serde::{Deserialize, Serialize};

use super::{MoveState, SessionLeaseKey, SessionLeaseService, normalize_lease_data_dir};
use crate::error::DaemonError;

/// Non-mutating snapshot classifying probed sessions as `held`, `free`, or `unknown`
/// without taking, renewing, or mutating any lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLeaseProbeReport {
    /// Session IDs with a live, unexpired holder at `evaluated_at_unix_ms`.
    pub held: Vec<SessionId>,
    /// Session IDs confirmed free (no live unexpired holder and not frozen).
    pub free: Vec<SessionId>,
    /// Session IDs whose ownership could not be classified cleanly as free or held
    /// (for example frozen during a 2PC move or unresolvable).
    pub unknown: Vec<SessionId>,
    /// Authoritative daemon timestamp in Unix milliseconds used for TTL checks.
    pub evaluated_at_unix_ms: u64,
}

impl SessionLeaseService {
    /// Probe the ownership state of `session_ids` under optional `data_dir` without acquiring,
    /// renewing, or modifying any lease.
    ///
    /// Checks the `data_dir`-scoped key first (when `data_dir` is `Some`), falling back
    /// conservatively to any legacy unscoped lease record for the same session ID.
    pub fn probe_leases_for_dir(
        &self,
        data_dir: Option<&str>,
        session_ids: &[SessionId],
        now_unix_ms: u64,
    ) -> Result<SessionLeaseProbeReport, DaemonError> {
        let normalized_dir = data_dir.map(normalize_lease_data_dir).transpose()?;
        let guard = self.lock();
        let mut held = Vec::new();
        let mut free = Vec::new();
        let mut unknown = Vec::new();

        for &session_id in session_ids {
            let scoped_record = normalized_dir
                .as_deref()
                .map(|dir| SessionLeaseKey::from_persisted(Some(dir.to_owned()), session_id))
                .transpose()?
                .and_then(|key| guard.get(&key));
            let record =
                scoped_record.or_else(|| guard.get(&SessionLeaseKey::unscoped(session_id)));

            match record {
                Some(rec) if rec.is_held_and_valid(now_unix_ms) => held.push(session_id),
                Some(rec) if rec.move_state == MoveState::Frozen => unknown.push(session_id),
                Some(_) | None => free.push(session_id),
            }
        }

        Ok(SessionLeaseProbeReport {
            held,
            free,
            unknown,
            evaluated_at_unix_ms: now_unix_ms,
        })
    }
}
