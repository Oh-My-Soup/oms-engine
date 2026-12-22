//! Publishes engine events, tool progress and trajectory records.

use std::{
    sync::{PoisonError, atomic::Ordering},
    time::Duration,
};

use oms_contracts::{EffectLifecycleState, EngineEvent, LogicalCallId, TrajectoryEvent, TurnId};
use serde_json::Value;
use tokio::sync::broadcast;

use super::session::{SessionCoordinator, now_unix_ms};

/// Longest time that one observer may take to accept an event.
const OBSERVER_TIMEOUT: Duration = Duration::from_millis(25);

/// Trajectory events that attached observers did not take.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObserverLosses {
    /// Events that an observer did not accept in time.
    pub timed_out: u64,
    /// Events that an observer answered with an error.
    pub failed: u64,
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "send fails only when no event subscriber is attached"
)]
pub(super) fn publish_event(event_tx: &broadcast::Sender<EngineEvent>, event: EngineEvent) {
    let _ = event_tx.send(event);
}

impl SessionCoordinator {
    /// Subscribe to public [`EngineEvent`]s emitted by this session coordinator.
    pub fn subscribe_events(&self) -> broadcast::Receiver<EngineEvent> {
        self.event_tx.subscribe()
    }

    /// How many trajectory events observers did not take since this coordinator was built.
    pub fn observer_losses(&self) -> ObserverLosses {
        *self
            .observer_losses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn emit_tool_status(
        &self,
        turn_id: TurnId,
        logical_call_id: LogicalCallId,
        tool_name: &str,
        state: EffectLifecycleState,
    ) {
        publish_event(
            &self.event_tx,
            EngineEvent::ToolCallStatus {
                session_id: self.session_id,
                turn_id,
                logical_call_id,
                tool_name: tool_name.to_owned(),
                state,
            },
        );
    }

    pub(super) async fn emit_trajectory_event(
        &self,
        turn_id: Option<TurnId>,
        category: &str,
        payload: Value,
    ) {
        if self.observers.is_empty() {
            return;
        }
        let event_id = self
            .next_trajectory_event_id
            .fetch_add(1, Ordering::Relaxed);
        let redacted_payload_json = self.redact_json_value(payload);
        let event = TrajectoryEvent {
            event_id,
            session_id: self.session_id,
            turn_id,
            category: category.to_owned(),
            redacted_payload_json,
            timestamp_unix_ms: now_unix_ms(),
        };
        for obs in &self.observers {
            // Bounded non-blocking delivery: observer slowness or errors never stall or fail a
            // turn. They are only counted.
            let delivery = tokio::time::timeout(OBSERVER_TIMEOUT, obs.observe(event.clone())).await;
            if matches!(delivery, Ok(Ok(()))) {
                continue;
            }
            let mut losses = self
                .observer_losses
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let count = match delivery {
                Ok(_) => &mut losses.failed,
                Err(_) => &mut losses.timed_out,
            };
            *count = count.saturating_add(1);
        }
    }
}
