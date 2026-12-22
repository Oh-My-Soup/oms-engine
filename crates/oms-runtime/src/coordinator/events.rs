//! Publishes engine events, tool progress and trajectory records.

use std::{sync::atomic::Ordering, time::Duration};

use async_trait::async_trait;
use oms_contracts::{
    EffectLifecycleState, EngineEvent, LogicalCallId, ToolProgressUpdate, TrajectoryEvent, TurnId,
};
use oms_sdk::{ProgressSink, SdkError};
use oms_security_runtime::StreamingLiteralRedactor;
use serde_json::Value;
use tokio::sync::broadcast;

use super::session::{SessionCoordinator, now_unix_ms};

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
            // Bounded non-blocking delivery: observer slowness or errors never stall or fail a turn.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "observer timeouts and errors must not fail the turn"
            )]
            let _ =
                tokio::time::timeout(Duration::from_millis(25), obs.observe(event.clone())).await;
        }
    }
}

pub(super) struct BroadcastProgressSink {
    pub(super) event_tx: broadcast::Sender<EngineEvent>,
    pub(super) redactor: Option<StreamingLiteralRedactor>,
}

#[async_trait]
impl ProgressSink for BroadcastProgressSink {
    async fn report(
        &self,
        mut update: ToolProgressUpdate,
        _chunk: Vec<u8>,
    ) -> Result<(), SdkError> {
        if let Some(ref redactor) = self.redactor {
            let safe = redactor.redact_bytes(update.message.as_bytes());
            update.message = String::from_utf8_lossy(&safe).into_owned();
        }
        publish_event(&self.event_tx, EngineEvent::ToolProgress(update));
        Ok(())
    }
}
