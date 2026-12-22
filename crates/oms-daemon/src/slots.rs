//! Cross-process provider concurrency slot broker (`ProviderSlotBroker`, RFC-0001 Phase 2).
//!
//! Features:
//! - Lanes keyed by `shared:<provider>:<cred_sha256>`
//! - FIFO fairness among eligible waiters
//! - Higher-limit waiters passing lower-limit waiters (`active_count < waiter.max_concurrency`)
//! - Automatic release of active leases and queued waiters when a client UDS connection drops!

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Mutex, MutexGuard, PoisonError},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, watch};

use crate::error::DaemonError;

/// Format a canonical provider concurrency lane key `shared:<provider>:<cred_sha256>`.
pub fn format_lane_key(provider: &str, credential_material: &[u8]) -> Result<String, DaemonError> {
    if provider.is_empty() || provider.contains(':') || provider.chars().any(char::is_whitespace) {
        return Err(DaemonError::InvalidLaneKey(provider.to_owned()));
    }
    let digest = Sha256::digest(credential_material);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "formatting a byte into a String cannot fail"
        )]
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(format!("shared:{provider}:{hex}"))
}

/// Validate that `lane_key` strictly matches `shared:<provider>:<64-hex-sha256>`.
fn validate_lane_key(lane_key: &str) -> Result<(), DaemonError> {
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
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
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
    waiter_id: u64,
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
    next_waiter_id: u64,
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
                next_waiter_id: 1,
                lanes: BTreeMap::new(),
                lease_to_lane: BTreeMap::new(),
            }),
        }
    }

    /// Every change below leaves complete records behind before it calls code that could panic.
    fn lock(&self) -> MutexGuard<'_, BrokerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enqueue_acquire_with_id(
        &self,
        lane_key: &str,
        conn_id: u64,
        max_concurrency: usize,
    ) -> Result<(u64, oneshot::Receiver<Result<SlotGrant, DaemonError>>), DaemonError> {
        validate_lane_key(lane_key)?;
        if max_concurrency == 0 {
            return Err(DaemonError::InvalidArgument(
                "slot max_concurrency must be >= 1".to_owned(),
            ));
        }

        let (tx, rx) = oneshot::channel();
        let mut guard = self.lock();
        let waiter_id = guard.next_waiter_id;
        guard.next_waiter_id = waiter_id
            .checked_add(1)
            .ok_or_else(|| DaemonError::Internal("slot waiter IDs are used up".to_owned()))?;
        let lane = guard.lanes.entry(lane_key.to_owned()).or_default();
        lane.waiters.push_back(SlotWaiter {
            waiter_id,
            conn_id,
            max_concurrency,
            tx,
        });
        dispatch_lane_waiters(&mut guard, lane_key);
        Ok((waiter_id, rx))
    }

    /// Remove a queued waiter, and dispatch any waiters that may now be eligible.
    fn cancel_waiter(&self, lane_key: &str, waiter_id: u64) {
        let mut guard = self.lock();
        if let Some(lane) = guard.lanes.get_mut(lane_key) {
            lane.waiters.retain(|w| w.waiter_id != waiter_id);
            dispatch_lane_waiters(&mut guard, lane_key);
        }
    }

    /// Queue for a slot. Dropping the result gives up the place in the queue or the slot.
    fn enqueue_pending<'a>(
        &'a self,
        lane_key: &'a str,
        conn_id: u64,
        max_concurrency: usize,
    ) -> Result<PendingSlot<'a>, DaemonError> {
        let (waiter_id, rx) = self.enqueue_acquire_with_id(lane_key, conn_id, max_concurrency)?;
        Ok(PendingSlot {
            broker: self,
            lane_key,
            conn_id,
            waiter_id,
            rx,
            answered: false,
        })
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
        let (_, rx) = self.enqueue_acquire_with_id(lane_key, conn_id, max_concurrency)?;
        Ok(rx)
    }

    /// Convenience async helper that acquires a slot and awaits the grant.
    pub async fn acquire(
        &self,
        lane_key: &str,
        conn_id: u64,
        max_concurrency: usize,
    ) -> Result<SlotGrant, DaemonError> {
        self.enqueue_pending(lane_key, conn_id, max_concurrency)?
            .granted()
            .await
    }

    /// Acquire a concurrency slot on `lane_key` for `conn_id`, cancelling immediately if
    /// `disconnect_rx` observes `true` (or its sender drops) while the request is queued.
    ///
    /// Note on serialized connections: if a single connection already holds slots on
    /// `lane_key` and queues for another slot on the same lane, the wait remains cancellable
    /// via `disconnect_rx` so peer disconnect immediately removes the queued waiter and
    /// allows the connection's RAII guard to reclaim all held slots without stranding them.
    pub async fn acquire_slot_cancellable(
        &self,
        lane_key: &str,
        conn_id: u64,
        max_concurrency: usize,
        mut disconnect_rx: watch::Receiver<bool>,
    ) -> Result<SlotGrant, DaemonError> {
        if *disconnect_rx.borrow() {
            return Err(DaemonError::Disconnected);
        }

        let mut pending = self.enqueue_pending(lane_key, conn_id, max_concurrency)?;
        tokio::select! {
            biased;
            () = wait_until_true(&mut disconnect_rx) => Err(DaemonError::Disconnected),
            granted = pending.granted() => granted,
        }
    }

    /// Explicitly release a granted slot lease owned by `conn_id`, waking eligible waiters.
    pub fn release(&self, lease_id: u64, conn_id: u64) -> Result<(), DaemonError> {
        let mut guard = self.lock();
        let Some(lane_key) = guard.lease_to_lane.get(&lease_id).cloned() else {
            return Err(DaemonError::SlotNotFound(lease_id));
        };

        let owner_matches = guard
            .lanes
            .get(&lane_key)
            .and_then(|lane| lane.active.get(&lease_id))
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
        let mut guard = self.lock();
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
        let guard = self.lock();
        let (active_count, queued_waiters) = guard
            .lanes
            .get(lane_key)
            .map_or((0, 0), |lane| (lane.active.len(), lane.waiters.len()));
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
            lane.waiters.iter().position(|w| active < w.max_concurrency)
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
        let Some(next_lease_id) = lease_id.checked_add(1) else {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a waiter that is gone does not need the error"
            )]
            let _ = waiter.tx.send(Err(DaemonError::Internal(
                "slot lease IDs are used up".to_owned(),
            )));
            continue;
        };
        state.next_lease_id = next_lease_id;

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

    // A new credential is a new lane, so a daemon that keeps empty lanes grows with every token
    // that a client has ever used.
    if state
        .lanes
        .get(lane_key)
        .is_some_and(|lane| lane.active.is_empty() && lane.waiters.is_empty())
    {
        state.lanes.remove(lane_key);
    }
}

/// A place in the queue of a lane.
struct PendingSlot<'a> {
    broker: &'a ProviderSlotBroker,
    lane_key: &'a str,
    conn_id: u64,
    waiter_id: u64,
    rx: oneshot::Receiver<Result<SlotGrant, DaemonError>>,
    /// The caller of [`Self::granted`] has the answer.
    answered: bool,
}

impl PendingSlot<'_> {
    async fn granted(&mut self) -> Result<SlotGrant, DaemonError> {
        let answer = (&mut self.rx).await;
        self.answered = true;
        answer.unwrap_or_else(|closed| {
            Err(DaemonError::Io(format!(
                "slot waiter channel closed: {closed}"
            )))
        })
    }
}

impl Drop for PendingSlot<'_> {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        self.broker.cancel_waiter(self.lane_key, self.waiter_id);
        // The slot can have been granted without anybody seeing it.
        if let Ok(Ok(grant)) = self.rx.try_recv() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fails only if release_connection has already taken the slot back"
            )]
            let _ = self.broker.release(grant.lease_id, self.conn_id);
        }
    }
}

/// Wait until the value is `true` or its sender is gone.
pub(crate) async fn wait_until_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Waker},
    };

    use super::*;

    #[tokio::test]
    async fn a_slot_that_nobody_received_is_given_back() {
        let broker = ProviderSlotBroker::new();
        let lane = format_lane_key("openai", b"key").unwrap();
        let first = broker.acquire(&lane, 1, 1).await.unwrap();
        let (_disconnect_tx, disconnect_rx) = watch::channel(false);
        {
            let mut waiting = pin!(broker.acquire_slot_cancellable(&lane, 2, 1, disconnect_rx));
            let mut context = Context::from_waker(Waker::noop());
            assert!(waiting.as_mut().poll(&mut context).is_pending());
            // The slot passes to connection 2, which stops waiting before it sees that.
            broker.release(first.lease_id, 1).unwrap();
            assert_eq!(broker.lane_status(&lane).unwrap().active_count, 1);
        }
        assert_eq!(broker.lane_status(&lane).unwrap().active_count, 0);
    }

    #[tokio::test]
    async fn lanes_without_users_are_forgotten() {
        let broker = ProviderSlotBroker::new();
        let released = format_lane_key("openai", b"one").unwrap();
        let disconnected = format_lane_key("openai", b"two").unwrap();
        let grant = broker.acquire(&released, 1, 1).await.unwrap();
        broker.acquire(&disconnected, 1, 1).await.unwrap();
        broker.release(grant.lease_id, 1).unwrap();
        assert_eq!(broker.release_connection(1), 1);
        assert!(broker.lock().lanes.is_empty());
    }

    #[tokio::test]
    async fn lease_ids_are_never_used_twice() {
        let broker = ProviderSlotBroker::new();
        let lane = format_lane_key("openai", b"key").unwrap();
        broker.lock().next_lease_id = u64::MAX;
        let refused = broker.acquire(&lane, 1, 2).await;
        assert!(matches!(refused, Err(DaemonError::Internal(_))));
    }
}
