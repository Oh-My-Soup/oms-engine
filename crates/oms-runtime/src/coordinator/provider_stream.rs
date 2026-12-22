//! Runs one provider request and forwards its redacted deltas.

use std::sync::Arc;

use oms_contracts::{
    EngineEvent, ProviderEvent, ProviderRequestPlan, ProviderTurnResult, RunId, TurnId,
};
use oms_sdk::{CancelSignal, SdkError};
use tokio::sync::mpsc;

use super::{events::publish_event, redaction::StreamingUtf8Redactor, session::SessionCoordinator};

impl SessionCoordinator {
    /// Execute `Provider::stream_turn` concurrently with bounded-literal streaming secret
    /// redaction (`StreamingLiteralRedactor`), emitting public [`EngineEvent`]s
    /// (`AssistantTextDelta`, `AssistantReasoningDelta`, `Warning`) while preserving any
    /// observed `ProviderEvent::RequestAcknowledged` timestamp even on error (`H11`, `M7`).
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
        let text_redactor_template = self.redactor.clone();
        let reasoning_redactor_template = self.redactor.clone();
        let ack_ts_slot: Arc<std::sync::Mutex<Option<u64>>> = Arc::new(std::sync::Mutex::new(None));
        let ack_ts_writer = Arc::clone(&ack_ts_slot);

        let forwarder = tokio::spawn(async move {
            let mut text_redactor = text_redactor_template.map(StreamingUtf8Redactor::new);
            let mut reasoning_redactor =
                reasoning_redactor_template.map(StreamingUtf8Redactor::new);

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
                        if let Some(redactor) = &mut text_redactor {
                            let safe = redactor.push_str(&delta);
                            if !safe.is_empty() {
                                publish_event(
                                    &event_tx,
                                    EngineEvent::AssistantTextDelta {
                                        session_id,
                                        turn_id,
                                        delta: safe,
                                    },
                                );
                            }
                        } else if !delta.is_empty() {
                            publish_event(
                                &event_tx,
                                EngineEvent::AssistantTextDelta {
                                    session_id,
                                    turn_id,
                                    delta,
                                },
                            );
                        }
                    }
                    ProviderEvent::ReasoningDelta { delta } => {
                        if let Some(redactor) = &mut reasoning_redactor {
                            let safe = redactor.push_str(&delta);
                            if !safe.is_empty() {
                                publish_event(
                                    &event_tx,
                                    EngineEvent::AssistantReasoningDelta {
                                        session_id,
                                        run_id,
                                        turn_id,
                                        delta: safe,
                                    },
                                );
                            }
                        } else if !delta.is_empty() {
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
                    }
                    ProviderEvent::RefusalDiagnostic {
                        message,
                        provider_code,
                    } => {
                        let code = provider_code.unwrap_or_else(|| "provider_refusal".to_owned());
                        let (safe_code, safe_msg) = if let Some(redactor) = &text_redactor {
                            (
                                redactor.redact_str_oneshot(&code),
                                redactor.redact_str_oneshot(&message),
                            )
                        } else {
                            (code, message)
                        };
                        publish_event(
                            &event_tx,
                            EngineEvent::Warning {
                                code: safe_code,
                                message: safe_msg,
                            },
                        );
                    }
                    _ => {}
                }
            }

            if let Some(redactor) = text_redactor {
                let tail = redactor.finish();
                if !tail.is_empty() {
                    publish_event(
                        &event_tx,
                        EngineEvent::AssistantTextDelta {
                            session_id,
                            turn_id,
                            delta: tail,
                        },
                    );
                }
            }
            if let Some(redactor) = reasoning_redactor {
                let tail = redactor.finish();
                if !tail.is_empty() {
                    publish_event(
                        &event_tx,
                        EngineEvent::AssistantReasoningDelta {
                            session_id,
                            run_id,
                            turn_id,
                            delta: tail,
                        },
                    );
                }
            }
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
