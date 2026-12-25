//! Runs one provider request and forwards its redacted deltas, tracking strictly whether any
//! observable output delta was emitted downstream (`R9`, `R13`).

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use oms_contracts::{
    EngineEvent, ProviderEvent, ProviderRequestEnvelope, ProviderTurnResult, RunId, TurnId,
};
use oms_sdk::{CancelSignal, Provider, SdkError};
use oms_security_runtime::StreamingLiteralRedactor;
use tokio::sync::mpsc;

use super::{events::publish_event, redaction::StreamingUtf8Redactor, session::SessionCoordinator};

/// Outcome of one streamed provider invocation.
pub(super) struct StreamAttemptResult {
    pub(super) result: Result<ProviderTurnResult, SdkError>,
    pub(super) observed_ack_ts: Option<u64>,
    /// `true` once ANY observable text, reasoning, or tool-call delta has been emitted
    /// downstream — forbids any retry or fallback after partial output (`R9`, `R13`).
    pub(super) emitted_any_delta: bool,
}

impl SessionCoordinator {
    /// Execute `provider.stream_turn_with_options` concurrently with bounded-literal streaming
    /// secret redaction (`StreamingLiteralRedactor`), emitting public [`EngineEvent`]s
    /// (`AssistantTextDelta`, `AssistantReasoningDelta`, `Warning`) while preserving any
    /// observed `ProviderEvent::RequestAcknowledged` timestamp and `emitted_any_delta` flag even
    /// on error.
    pub(super) async fn execute_provider_stream_with(
        &self,
        provider: &Arc<dyn Provider>,
        run_id: RunId,
        turn_id: TurnId,
        envelope: ProviderRequestEnvelope,
        mut cancel: CancelSignal,
    ) -> StreamAttemptResult {
        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let event_tx = self.event_tx.clone();
        let session_id = self.session_id;
        let mut text = DeltaRedactor::new(self.redactor.clone());
        let mut reasoning = DeltaRedactor::new(self.redactor.clone());
        let ack_ts_slot: Arc<std::sync::Mutex<Option<u64>>> = Arc::new(std::sync::Mutex::new(None));
        let ack_ts_writer = Arc::clone(&ack_ts_slot);
        let emitted_flag = Arc::new(AtomicBool::new(false));
        let emitted_writer = Arc::clone(&emitted_flag);

        let forwarder = tokio::spawn(async move {
            let publish_text = |delta: String| {
                if !delta.is_empty() {
                    emitted_writer.store(true, Ordering::Release);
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
                    emitted_writer.store(true, Ordering::Release);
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
                    ProviderEvent::TextDelta { delta } => {
                        if !delta.is_empty() {
                            emitted_writer.store(true, Ordering::Release);
                        }
                        publish_text(text.push(delta));
                    }
                    ProviderEvent::ReasoningDelta { delta } => {
                        if !delta.is_empty() {
                            emitted_writer.store(true, Ordering::Release);
                        }
                        publish_reasoning(reasoning.push(delta));
                    }
                    ProviderEvent::ToolCallProposed(_)
                    | ProviderEvent::ToolCallArgumentsDelta { .. } => {
                        emitted_writer.store(true, Ordering::Release);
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
            res = provider.stream_turn_with_options(envelope, prov_tx) => res,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the provider result is returned below; if the forwarder panicked before recording an acknowledgement, observed_ack stays None and a failed stream counts as unacknowledged"
        )]
        let _ = forwarder.await;
        let observed_ack_ts = *ack_ts_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let emitted_any_delta = emitted_flag.load(Ordering::Acquire);
        StreamAttemptResult {
            result: stream_res,
            observed_ack_ts,
            emitted_any_delta,
        }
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
