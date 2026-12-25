//! Runs one provider request and forwards its redacted deltas, tracking strictly whether any
//! observable output delta was emitted downstream (`R9`, `R13`), while optionally applying
//! [`StreamMarkupHealer`], [`ThinkingLoopDetector`], and per-event stream-stall monitoring.
//!
//! Only flushes buffered healer/loop-detector/redactor tails on a clean `Ok` provider completion;
//! cancelled or errored streams never emit post-cancel deltas or trigger spurious `ThinkingLoop`
//! detections on EOF.

use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicBool, Ordering},
};

use oms_contracts::{
    EngineEvent, ProviderEvent, ProviderRequestEnvelope, ProviderTurnResult, RunId, TurnId,
};
use oms_provider_support::{
    stream_heal::StreamMarkupHealer,
    thinking_loop::{ThinkingLoopDetection, ThinkingLoopDetector},
};
use oms_sdk::{CancelSignal, Provider, SdkError};
use oms_security_runtime::StreamingLiteralRedactor;
use tokio::sync::{Notify, broadcast, mpsc, oneshot};

use super::{events::publish_event, redaction::StreamingUtf8Redactor, session::SessionCoordinator};

/// Outcome of one streamed provider invocation.
pub(super) struct StreamAttemptResult {
    pub(super) result: Result<ProviderTurnResult, SdkError>,
    pub(super) observed_ack_ts: Option<u64>,
    /// `true` once ANY observable text, reasoning, or tool-call delta has been emitted
    /// downstream — forbids any retry or fallback after partial output (`R9`, `R13`).
    pub(super) emitted_any_delta: bool,
    /// `true` if the configured per-event stream stall timer expired and aborted the stream.
    pub(super) stream_stalled: bool,
    /// Populated when [`ThinkingLoopDetector`] interrupted a runaway reasoning loop.
    pub(super) thinking_loop_detection: Option<ThinkingLoopDetection>,
    /// `true` when at least one non-empty reasoning delta passed through the stream monitor.
    pub(super) saw_reasoning_delta: bool,
}

impl SessionCoordinator {
    /// Execute `provider.stream_turn_with_options` concurrently with bounded-literal streaming
    /// secret redaction (`StreamingLiteralRedactor`) and optional [`StreamMarkupHealer`],
    /// [`ThinkingLoopDetector`], and stream-stall timeout monitoring, emitting public
    /// [`EngineEvent`]s (`AssistantTextDelta`, `AssistantReasoningDelta`, `Warning`) while
    /// preserving any observed `ProviderEvent::RequestAcknowledged` timestamp and
    /// `emitted_any_delta` flag even on error.
    pub(super) async fn execute_provider_stream_with(
        &self,
        provider: &Arc<dyn Provider>,
        run_id: RunId,
        turn_id: TurnId,
        envelope: ProviderRequestEnvelope,
        mut cancel: CancelSignal,
    ) -> StreamAttemptResult {
        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let (clean_eof_tx, clean_eof_rx) = oneshot::channel::<bool>();
        let event_tx = self.event_tx.clone();
        let session_id = self.session_id;
        let mut text = DeltaRedactor::new(self.redactor.clone());
        let mut reasoning = DeltaRedactor::new(self.redactor.clone());
        let ack_ts_slot: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
        let ack_ts_writer = Arc::clone(&ack_ts_slot);
        let emitted_flag = Arc::new(AtomicBool::new(false));
        let emitted_writer = Arc::clone(&emitted_flag);
        let stalled_flag = Arc::new(AtomicBool::new(false));
        let stalled_writer = Arc::clone(&stalled_flag);
        let saw_reasoning_flag = Arc::new(AtomicBool::new(false));
        let saw_reasoning_writer = Arc::clone(&saw_reasoning_flag);
        let loop_slot: Arc<Mutex<Option<ThinkingLoopDetection>>> = Arc::new(Mutex::new(None));
        let loop_slot_writer = Arc::clone(&loop_slot);
        let internal_abort = Arc::new(Notify::new());
        let internal_abort_writer = Arc::clone(&internal_abort);
        let mut forwarder_cancel = cancel.clone();

        let stream_heal_config = self.turn_recovery_policy.stream_heal_config;
        let thinking_loop_config = self.turn_recovery_policy.thinking_loop_config;
        let first_event_timeout = self.turn_recovery_policy.first_event_timeout;
        let stream_stall_timeout = self.turn_recovery_policy.stream_stall_timeout;

        let forwarder = tokio::spawn(async move {
            let mut healer = stream_heal_config.map(StreamMarkupHealer::with_config);
            let mut loop_detector = thinking_loop_config.map(ThinkingLoopDetector::new);
            let mut aborted = false;
            let mut received_first_event = false;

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

            loop {
                let active_timeout = if received_first_event {
                    stream_stall_timeout
                } else {
                    first_event_timeout
                };
                let next_ev = match active_timeout {
                    Some(timeout) => {
                        tokio::select! {
                            biased;
                            () = forwarder_cancel.cancelled() => {
                                aborted = true;
                                break;
                            }
                            timed = tokio::time::timeout(timeout, prov_rx.recv()) => match timed {
                                Ok(ev) => ev,
                                Err(_elapsed) => {
                                    stalled_writer.store(true, Ordering::Release);
                                    aborted = true;
                                    let message = if received_first_event {
                                        format!(
                                            "provider stream stalled for {}ms without emitting events",
                                            timeout.as_millis()
                                        )
                                    } else {
                                        format!(
                                            "provider stream timed out waiting for first event after {}ms",
                                            timeout.as_millis()
                                        )
                                    };
                                    publish_event(
                                        &event_tx,
                                        EngineEvent::Warning {
                                            code: "STREAM_STALL_DETECTED".to_owned(),
                                            message,
                                        },
                                    );
                                    internal_abort_writer.notify_one();
                                    break;
                                }
                            }
                        }
                    }
                    None => {
                        tokio::select! {
                            biased;
                            () = forwarder_cancel.cancelled() => {
                                aborted = true;
                                break;
                            }
                            ev = prov_rx.recv() => ev,
                        }
                    }
                };

                let Some(ev) = next_ev else {
                    // Only flush buffered healer/loop-detector/redactor tails when the provider
                    // completed cleanly with `Ok(...)` (never on cancelled or errored streams).
                    let clean_eof = clean_eof_rx.await.unwrap_or(false);
                    if !clean_eof || forwarder_cancel.is_cancelled() {
                        aborted = true;
                        break;
                    }
                    if let Some(ref mut active_healer) = healer {
                        let tail = active_healer.flush();
                        if !tail.thinking_delta.is_empty() {
                            saw_reasoning_writer.store(true, Ordering::Release);
                            if let Some(ref mut detector) = loop_detector {
                                if let Some(detection) = detector.push(&tail.thinking_delta) {
                                    record_thinking_loop(
                                        &loop_slot_writer,
                                        &event_tx,
                                        &internal_abort_writer,
                                        detection,
                                    );
                                    aborted = true;
                                    break;
                                }
                            }
                            publish_reasoning(reasoning.push(tail.thinking_delta));
                        }
                        if !tail.text_delta.is_empty() {
                            publish_text(text.push(tail.text_delta));
                        }
                    }
                    if let Some(ref mut detector) = loop_detector {
                        if let Some(detection) = detector.flush() {
                            record_thinking_loop(
                                &loop_slot_writer,
                                &event_tx,
                                &internal_abort_writer,
                                detection,
                            );
                            aborted = true;
                        }
                    }
                    break;
                };

                received_first_event = true;

                match ev {
                    ProviderEvent::RequestAcknowledged {
                        acknowledged_at_unix_ms,
                        ..
                    } => {
                        *ack_ts_writer.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(acknowledged_at_unix_ms);
                    }
                    ProviderEvent::TextDelta { delta } => {
                        if let Some(ref mut active_healer) = healer {
                            let chunk = active_healer.push(&delta);
                            if !chunk.thinking_delta.is_empty() {
                                saw_reasoning_writer.store(true, Ordering::Release);
                                emitted_writer.store(true, Ordering::Release);
                                if let Some(ref mut detector) = loop_detector {
                                    if let Some(detection) = detector.push(&chunk.thinking_delta) {
                                        record_thinking_loop(
                                            &loop_slot_writer,
                                            &event_tx,
                                            &internal_abort_writer,
                                            detection,
                                        );
                                        aborted = true;
                                        break;
                                    }
                                }
                                publish_reasoning(reasoning.push(chunk.thinking_delta));
                            }
                            if !chunk.text_delta.is_empty() {
                                emitted_writer.store(true, Ordering::Release);
                                publish_text(text.push(chunk.text_delta));
                            }
                        } else {
                            if !delta.is_empty() {
                                emitted_writer.store(true, Ordering::Release);
                            }
                            publish_text(text.push(delta));
                        }
                    }
                    ProviderEvent::ReasoningDelta { delta } => {
                        if !delta.is_empty() {
                            saw_reasoning_writer.store(true, Ordering::Release);
                            emitted_writer.store(true, Ordering::Release);
                            if let Some(ref mut detector) = loop_detector {
                                if let Some(detection) = detector.push(&delta) {
                                    record_thinking_loop(
                                        &loop_slot_writer,
                                        &event_tx,
                                        &internal_abort_writer,
                                        detection,
                                    );
                                    aborted = true;
                                    break;
                                }
                            }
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

            if !aborted && !forwarder_cancel.is_cancelled() {
                publish_text(text.finish());
                publish_reasoning(reasoning.finish());
            }
        });

        let stream_res = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let _sent = clean_eof_tx.send(false);
                Err(SdkError::Cancelled("provider stream cancelled".to_owned()))
            }
            () = internal_abort.notified() => {
                let _sent = clean_eof_tx.send(false);
                Err(SdkError::TimedOut(
                    "provider stream aborted by turn recovery monitor".to_owned(),
                ))
            }
            res = provider.stream_turn_with_options(envelope, prov_tx) => {
                let _sent = clean_eof_tx.send(res.is_ok());
                res
            }
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the provider result is returned below; if the forwarder panicked before recording an acknowledgement, observed_ack stays None and a failed stream counts as unacknowledged"
        )]
        let _ = forwarder.await;
        let observed_ack_ts = *ack_ts_slot.lock().unwrap_or_else(PoisonError::into_inner);
        let emitted_any_delta = emitted_flag.load(Ordering::Acquire);
        let stream_stalled = stalled_flag.load(Ordering::Acquire);
        let saw_reasoning_delta = saw_reasoning_flag.load(Ordering::Acquire);
        let thinking_loop_detection = *loop_slot.lock().unwrap_or_else(PoisonError::into_inner);
        StreamAttemptResult {
            result: stream_res,
            observed_ack_ts,
            emitted_any_delta,
            stream_stalled,
            thinking_loop_detection,
            saw_reasoning_delta,
        }
    }
}

fn record_thinking_loop(
    slot: &Mutex<Option<ThinkingLoopDetection>>,
    event_tx: &broadcast::Sender<EngineEvent>,
    internal_abort: &Notify,
    detection: ThinkingLoopDetection,
) {
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(detection);
    publish_event(
        event_tx,
        EngineEvent::Warning {
            code: "THINKING_LOOP_DETECTED".to_owned(),
            message: detection.to_string(),
        },
    );
    internal_abort.notify_one();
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
