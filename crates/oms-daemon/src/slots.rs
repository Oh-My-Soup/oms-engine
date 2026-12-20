//! Cross-process provider concurrency slot broker (`ProviderSlotBroker`, RFC-0001 Phase 2).
//!
//! Features:
//! - Lanes keyed by `shared:<provider>:<cred_sha256>`
//! - FIFO fairness among eligible waiters
//! - Higher-limit waiters passing lower-limit waiters (`active_count < waiter.max_concurrency`)
//! - Automatic release of active leases and queued waiters when a client UDS connection drops!

use crate::error::DaemonError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use tokio::sync::oneshot;

/// Format a canonical provider concurrency lane key `shared:<provider>:<cred_sha256>`.
pub fn format_lane_key(provider: &str, credential_material: &[u8]) -> Result<String, DaemonError> {
    if provider.is_empty()
        || provider.contains(':')
        || provider.chars().any(char::is_whitespace)
    {
        return Err(DaemonError::InvalidLaneKey(provider.to_owned()));
    }
    let digest = Sha256::digest(credential_material);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("shared:{provider}:{hex}"))
}

/// Validate that `lane_key` strictly matches `shared:<provider>:<64-hex-sha256>`.
pub fn validate_lane_key(lane_key: &str) -> Result<(), DaemonError> {
    let mut parts = lane_key.split(':');
    let Some(prefix) = parts.next() else {
        return Err(DaemonError::InvalidLaneKey(lane_key.to_owned()));
    };
    let Some(provider) = parts.next() else {
        return Err(DaemonError::InvalidLaneKey(lane_key.to_owned()));
    };
    let Some(cred_sha256) = parts.next() else {
        return Err(DaemonError::InvalidLaneKey(lane_key.to_owned()));
    };
    if parts.next().is_some() {
        return Err(DaemonError::InvalidLaneKey(lane_key.to_owned()));
    }
    if prefix != "shared"
        || provider.is_empty()
        || provider.chars().any(char::is_whitespace)
        || cred_sha256.len() != 64
        || !cred_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(DaemonError::InvalidLaneKey(lane_key.to_owned()));
    }
    Ok(())
}

/// Granted concurrency slot lease returned to an acquiring client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotGrant {
    pub lease_id: u64,
    pub lane_key: String,
    pub active_count: usize,
}

/// Diagnostic snapshot of a single concurrency lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotLaneSnapshot {
    pub lane_key: String,
    pub active_count: usize,
    pub queued_waiters: usize,
}

struct SlotWaiter {
    conn_id: u64,
    max_concurrency: usize,
    tx: oneshot::Sender<Result<SlotGrant, DaemonError>>,
}

#[derive(Default)]
struct LaneState {
    /// Active slot leases (`lease_id -> conn_id`).
    active: BTreeMap<u64, u64>,
    /// FIFO waiter queue.
    waiters: VecDeque<SlotWaiter>,
}

struct BrokerState {
    next_lease_id: u64,
    lanes: BTreeMap<String, LaneState>,
    lease_to_lane: BTreeMap<u64, String>,
}

/// Cross-process provider concurrency slot broker.
pub struct ProviderSlotBroker {
    state: Mutex<BrokerState>,
}

impl Default for ProviderSlotBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderSlotBroker {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BrokerState {
                next_lease_id: 1,
                lanes: BTreeMap::new(),
                lease_to_lane: BTreeMap::new(),
            }),
        }
    }

    /// Enqueue a slot acquisition for `conn_id` on `lane_key` with caller limit `max_concurrency`.
    ///
    /// Returns a `oneshot::Receiver` that resolves immediately if `active_count < max_concurrency`
    /// or as soon as slots free up according to FIFO fairness + higher-limit pass-through.
    pub fn enqueue_acquire(
        &self,
        lane_key: &str,
        conn_id: u64,
        max_concurrency: usize,
    ) -> Result<oneshot::Receiver<Result<SlotGrant, DaemonError>>, DaemonError> {
        validate_lane_key(lane_key)?;
        if max_concurrency == 0 {
            return Err(DaemonError::InvalidArgument(
                "slot max_concurrency must be >= 1".to_owned(),
            ));
        }

        let (tx, rx) = oneshot::channel();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DaemonError::Internal("slot broker mutex poisoned".to_owned()))?;
        let lane = guard.lanes.entry(lane_key.to_owned()).or_default();
        lane.waiters.push_back(SlotWaiter {
            conn_id,
            max_concurrency,
            tx,
        });
        dispatch_lane_waiters(&mut guard, lane_key);
        Ok(rx)
    }

    /// Convenience async helper that acquires a slot and awaits the grant.
    pub async fn acquire(
        &self,
        lane_key: &str,
        conn_id: u64,
        max_concurrency: usize,
    ) -> Result<SlotGrant, DaemonError> {
        let rx = self.enqueue_acquire(lane_key, conn_id, max_concurrency)?;
        rx.await
            .map_err(|_| DaemonError::Io("slot waiter channel closed".to_owned()))?
    }

    /// Explicitly release a granted slot lease owned by `conn_id`, waking eligible waiters.
    pub fn release(&self, lease_id: u64, conn_id: u64) -> Result<(), DaemonError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DaemonError::Internal("slot broker mutex poisoned".to_owned()))?;
        let Some(lane_key) = guard.lease_to_lane.get(&lease_id).cloned() else {
            return Err(DaemonError::SlotNotFound(lease_id));
        };

        let owner_matches = guard
            .lanes
            .get(&lane_key)
            .and_then(|l| l.active.get(&lease_id))
            .is_some_and(|&owner| owner == conn_id);
        if !owner_matches {
            return Err(DaemonError::SlotNotFound(lease_id));
        }

        if let Some(lane) = guard.lanes.get_mut(&lane_key) {
            lane.active.remove(&lease_id);
        }
        guard.lease_to_lane.remove(&lease_id);
        dispatch_lane_waiters(&mut guard, &lane_key);
        Ok(())
    }

    /// Automatically release ALL active slot leases and queued waiters belonging to `conn_id`
    /// (invoked when a client's UDS connection disconnects).
    ///
    /// Returns the number of active slot leases reclaimed.
    pub fn release_connection(&self, conn_id: u64) -> usize {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut affected_lanes = Vec::new();
        let mut reclaimed_leases = Vec::new();

        for (lane_key, lane) in &mut guard.lanes {
            let owned_ids: Vec<u64> = lane
                .active
                .iter()
                .filter_map(|(&lid, &owner)| (owner == conn_id).then_some(lid))
                .collect();
            let prev_waiters = lane.waiters.len();
            lane.waiters.retain(|w| w.conn_id != conn_id);

            if !owned_ids.is_empty() || lane.waiters.len() != prev_waiters {
                for lid in &owned_ids {
                    lane.active.remove(lid);
                }
                reclaimed_leases.extend(owned_ids);
                affected_lanes.push(lane_key.clone());
            }
        }

        for lid in &reclaimed_leases {
            guard.lease_to_lane.remove(lid);
        }
        for lane_key in affected_lanes {
            dispatch_lane_waiters(&mut guard, &lane_key);
        }
        reclaimed_leases.len()
    }

    /// Inspect current active count and queued waiter count for a lane.
    pub fn lane_status(&self, lane_key: &str) -> Result<SlotLaneSnapshot, DaemonError> {
        validate_lane_key(lane_key)?;
        let guard = self
            .state
            .lock()
            .map_err(|_| DaemonError::Internal("slot broker mutex poisoned".to_owned()))?;
        let (active_count, queued_waiters) = guard
            .lanes
            .get(lane_key)
            .map(|l| (l.active.len(), l.waiters.len()))
            .unwrap_or((0, 0));
        Ok(SlotLaneSnapshot {
            lane_key: lane_key.to_owned(),
            active_count,
            queued_waiters,
        })
    }
}

/// Dispatch eligible waiters in FIFO order while allowing higher-limit waiters
/// (`active_count < waiter.max_concurrency`) to pass blocked lower-limit waiters!
fn dispatch_lane_waiters(state: &mut BrokerState, lane_key: &str) {
    loop {
        let eligible_idx = {
            let Some(lane) = state.lanes.get_mut(lane_key) else {
                return;
            };
            // Prune disconnected/cancelled waiters first.
            lane.waiters.retain(|w| !w.tx.is_closed());
            let active = lane.active.len();
            lane.waiters
                .iter()
                .position(|w| active < w.max_concurrency)
        };

        let Some(idx) = eligible_idx else {
            break;
        };

        let Some(waiter) = state
            .lanes
            .get_mut(lane_key)
            .and_then(|lane| lane.waiters.remove(idx))
        else {
            break;
        };

        let lease_id = state.next_lease_id;
        state.next_lease_id = state.next_lease_id.saturating_add(1);

        let Some(active_count) = state.lanes.get_mut(lane_key).map(|lane| {
            lane.active.insert(lease_id, waiter.conn_id);
            lane.active.len()
        }) else {
            break;
        };
        state.lease_to_lane.insert(lease_id, lane_key.to_owned());

        let grant = SlotGrant {
            lease_id,
            lane_key: lane_key.to_owned(),
            active_count,
        };
        if waiter.tx.send(Ok(grant)).is_err() {
            // Receiver dropped concurrently; immediately reclaim lease and continue dispatching!
            if let Some(lane) = state.lanes.get_mut(lane_key) {
                lane.active.remove(&lease_id);
            }
            state.lease_to_lane.remove(&lease_id);
        }
    }
}
