//! Runs one provider request and forwards its redacted deltas.

use std::sync::Arc;

use oms_contracts::{
    EngineEvent, ProviderEvent, ProviderRequestPlan, ProviderTurnResult, RunId, TurnId,
};
use oms_sdk::{CancelSignal, SdkError};
use oms_security_runtime::StreamingLiteralRedactor;
use tokio::sync::mpsc;

use super::{events::publish_event, redaction::StreamingUtf8Redactor, session::SessionCoordinator};

impl SessionCoordinator {
    /// Execute `Provider::stream_turn` concurrently with bounded-literal streaming secret
    /// redaction (`StreamingLiteralRedactor`), emitting public [`EngineEvent`]s
    /// (`AssistantTextDelta`, `AssistantReasoningDelta`, `Warning`) while preserving any
    /// observed `ProviderEvent::RequestAcknowledged` timestamp even on error.
    pub(super) async fn execute_provider_stream(
        &self,
        run_id: RunId,
        turn_id: TurnId,
        plan: ProviderRequestPlan,
        mut cancel: CancelSignal,
    ) -> (Result<ProviderTurnResult, SdkError>, Option<u64>) {
        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let event_tx = self.event_tx.clone();
        let session_id = self.session_id;
        let mut text = DeltaRedactor::new(self.redactor.clone());
        let mut reasoning = DeltaRedactor::new(self.redactor.clone());
        let ack_ts_slot: Arc<std::sync::Mutex<Option<u64>>> = Arc::new(std::sync::Mutex::new(None));
        let ack_ts_writer = Arc::clone(&ack_ts_slot);

        let forwarder = tokio::spawn(async move {
            let publish_text = |delta: String| {
                if !delta.is_empty() {
                    publish_event(
                        &event_tx,
                        EngineEvent::AssistantTextDelta {
                            session_id,
                            turn_id,
                            delta,
                        },
                    );
                }
            };
            let publish_reasoning = |delta: String| {
                if !delta.is_empty() {
                    publish_event(
                        &event_tx,
                        EngineEvent::AssistantReasoningDelta {
                            session_id,
                            run_id,
                            turn_id,
                            delta,
                        },
                    );
                }
            };

            while let Some(ev) = prov_rx.recv().await {
                match ev {
                    ProviderEvent::RequestAcknowledged {
                        acknowledged_at_unix_ms,
                        ..
                    } => {
                        *ack_ts_writer
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(acknowledged_at_unix_ms);
                    }
                    ProviderEvent::TextDelta { delta } => publish_text(text.push(delta)),
                    ProviderEvent::ReasoningDelta { delta } => {
                        publish_reasoning(reasoning.push(delta));
                    }
                    ProviderEvent::RefusalDiagnostic {
                        message,
                        provider_code,
                    } => {
                        let code = provider_code.unwrap_or_else(|| "provider_refusal".to_owned());
                        publish_event(
                            &event_tx,
                            EngineEvent::Warning {
                                code: text.redact_whole(code),
                                message: text.redact_whole(message),
                            },
                        );
                    }
                    _ => {}
                }
            }
            publish_text(text.finish());
            publish_reasoning(reasoning.finish());
        });

        let stream_res = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(SdkError::Cancelled("provider stream cancelled".to_owned())),
            res = self.provider.stream_turn(plan, prov_tx) => res,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the provider result is returned below; if the forwarder panicked before recording an acknowledgement, observed_ack stays None and a failed stream counts as unacknowledged"
        )]
        let _ = forwarder.await;
        let observed_ack = *ack_ts_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (stream_res, observed_ack)
    }
}

/// Redacts the deltas of one stream, if the session has a redactor.
struct DeltaRedactor(Option<StreamingUtf8Redactor>);

impl DeltaRedactor {
    fn new(redactor: Option<StreamingLiteralRedactor>) -> Self {
        Self(redactor.map(StreamingUtf8Redactor::new))
    }

    /// The part of the stream that is safe to show now. The rest is held back.
    fn push(&mut self, delta: String) -> String {
        match &mut self.0 {
            Some(redactor) => redactor.push_str(&delta),
            None => delta,
        }
    }

    /// Redact a text that is not part of the stream.
    fn redact_whole(&self, text: String) -> String {
        match &self.0 {
            Some(redactor) => redactor.redact_str_oneshot(&text),
            None => text,
        }
    }

    /// What was held back until the end.
    fn finish(self) -> String {
        self.0.map_or_default(StreamingUtf8Redactor::finish)
    }
}
