//! Prints the events of a turn while `oms run` waits for it.

use std::{fmt::Display, io::Write};

use oms_admin::terminal_text::{TerminalTextFilter, clean_terminal_text};
use oms_contracts::EngineEvent;
use tokio::sync::broadcast;

/// Print events until the session ends: the answer on `stdout`, everything else on `stderr`.
///
/// Returns `false` if events were lost because printing was too slow. The printed answer then has
/// gaps.
pub(crate) async fn print_events(
    mut event_rx: broadcast::Receiver<EngineEvent>,
    stream_human_stdout: bool,
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> bool {
    let mut is_complete = true;
    let mut saw_text_delta = false;
    let mut text_filter = TerminalTextFilter::default();
    let mut reasoning_filter = TerminalTextFilter::default();
    loop {
        match event_rx.recv().await {
            Ok(EngineEvent::AssistantTextDelta { delta, .. }) => {
                if stream_human_stdout && !delta.is_empty() {
                    show(&mut stdout, &text_filter.push(&delta));
                    saw_text_delta = true;
                }
            }
            Ok(EngineEvent::AssistantReasoningDelta { delta, .. }) => {
                if stream_human_stdout && !delta.is_empty() {
                    show(&mut stderr, &reasoning_filter.push(&delta));
                }
            }
            Ok(EngineEvent::ToolCallStatus {
                logical_call_id,
                tool_name,
                state,
                ..
            }) => {
                // The message before a tool call is complete.
                show(&mut stdout, &text_filter.finish());
                show(&mut stderr, &reasoning_filter.finish());
                if stream_human_stdout {
                    show(
                        &mut stderr,
                        &format_args!(
                            "[tool #{}: {} -> {:?}]\n",
                            logical_call_id.as_u64(),
                            clean_terminal_text(&tool_name),
                            state
                        ),
                    );
                }
            }
            Ok(EngineEvent::ToolProgress(upd)) => {
                if stream_human_stdout {
                    show(
                        &mut stderr,
                        &format_args!(
                            "[tool #{} progress] {}\n",
                            upd.logical_call_id.as_u64(),
                            clean_terminal_text(&upd.message)
                        ),
                    );
                }
            }
            Ok(EngineEvent::ToolCallFinished { result, .. }) => {
                if stream_human_stdout {
                    show(
                        &mut stderr,
                        &format_args!(
                            "[tool #{} ({}) finished]\n",
                            result.logical_call_id.as_u64(),
                            clean_terminal_text(&result.tool_name)
                        ),
                    );
                }
            }
            Ok(EngineEvent::TurnFailed { code, message, .. }) => {
                show(&mut stdout, &text_filter.finish());
                show(&mut stderr, &reasoning_filter.finish());
                show(
                    &mut stderr,
                    &format_args!(
                        "[turn_failed:{}] {}\n",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    ),
                );
            }
            Ok(EngineEvent::Warning { code, message }) => {
                show(
                    &mut stderr,
                    &format_args!(
                        "[warning:{}] {}\n",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    ),
                );
            }
            Ok(EngineEvent::Error { code, message }) => {
                show(
                    &mut stderr,
                    &format_args!(
                        "[error:{}] {}\n",
                        clean_terminal_text(&code),
                        clean_terminal_text(&message)
                    ),
                );
            }
            Ok(_) => {}
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                is_complete = false;
                if stream_human_stdout {
                    show(
                        &mut stderr,
                        &format_args!("[warning:event_stream_lagged] dropped {skipped} event(s)\n"),
                    );
                }
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
    show(&mut stdout, &text_filter.finish());
    show(&mut stderr, &reasoning_filter.finish());
    if stream_human_stdout && saw_text_delta {
        show(&mut stdout, &"\n");
    }
    is_complete
}

/// Write `text` at once. The turn has to end and be recorded also if nobody reads the output any
/// more, as in `oms run ... | head`.
#[expect(
    clippy::let_underscore_must_use,
    reason = "without a reader there is nobody to report the error to"
)]
pub(crate) fn show(stream: &mut impl Write, text: &dyn Display) {
    let _ = write!(stream, "{text}").and_then(|()| stream.flush());
}

#[cfg(test)]
mod tests {
    use std::io;

    use oms_contracts::{SessionId, TurnId};

    use super::*;

    struct ClosedPipe;

    impl Write for ClosedPipe {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    fn delta(text: &str) -> EngineEvent {
        EngineEvent::AssistantTextDelta {
            session_id: SessionId::new(1),
            turn_id: TurnId::new(1),
            delta: text.to_owned(),
        }
    }

    /// Three deltas, for a printer that reads them only after the last one was sent.
    fn late_receiver(capacity: usize) -> broadcast::Receiver<EngineEvent> {
        let (event_tx, event_rx) = broadcast::channel(capacity);
        for text in ["a", "b", "c"] {
            event_tx.send(delta(text)).unwrap();
        }
        event_rx
    }

    #[tokio::test]
    async fn lost_events_are_reported() {
        let mut stdout = Vec::new();
        assert!(print_events(late_receiver(4), true, &mut stdout, ClosedPipe).await);
        assert_eq!(stdout, b"abc\n");

        let mut stderr = Vec::new();
        assert!(!print_events(late_receiver(2), true, io::sink(), &mut stderr).await);
        let warning = String::from_utf8(stderr).unwrap();
        assert!(warning.contains("dropped 1 event"), "{warning}");
    }

    #[tokio::test]
    async fn printing_ends_normally_when_nobody_reads() {
        assert!(print_events(late_receiver(4), true, ClosedPipe, ClosedPipe).await);
    }
}
