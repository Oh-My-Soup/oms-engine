//! Prints the events of a turn while `oms run` waits for it.

use std::{
    fmt::Display,
    io::{self, Write},
};

use oms_admin::terminal_text::{TerminalTextFilter, clean_terminal_text};
use oms_contracts::EngineEvent;
use tokio::sync::broadcast;

/// What [`print_events`] printed.
pub(crate) struct Printed {
    /// `false` if events were lost because printing was too slow. The printed answer then has gaps.
    pub(crate) is_complete: bool,
    /// The first error of [`show_answer`].
    pub(crate) answer: io::Result<()>,
}

/// Print events until the session ends: the answer on `stdout`, everything else on `stderr`.
pub(crate) async fn print_events(
    mut event_rx: broadcast::Receiver<EngineEvent>,
    stream_human_stdout: bool,
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> Printed {
    let mut printed = Printed {
        is_complete: true,
        answer: Ok(()),
    };
    let mut saw_text_delta = false;
    let mut text_filter = TerminalTextFilter::default();
    let mut reasoning_filter = TerminalTextFilter::default();
    loop {
        match event_rx.recv().await {
            Ok(EngineEvent::AssistantTextDelta { delta, .. }) => {
                if stream_human_stdout && !delta.is_empty() {
                    show_answer(&mut printed.answer, &mut stdout, &text_filter.push(&delta));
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
                show_answer(&mut printed.answer, &mut stdout, &text_filter.finish());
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
                show_answer(&mut printed.answer, &mut stdout, &text_filter.finish());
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
                printed.is_complete = false;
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
    show_answer(&mut printed.answer, &mut stdout, &text_filter.finish());
    show(&mut stderr, &reasoning_filter.finish());
    if stream_human_stdout && saw_text_delta {
        show_answer(&mut printed.answer, &mut stdout, &"\n");
    }
    printed
}

/// Write a part of the answer at once, unless an earlier part failed. An error is kept in `answer`
/// until the turn has ended and is recorded.
///
/// A closed pipe is no error: in `oms run ... | head` the reader has what it wants.
pub(crate) fn show_answer(
    answer: &mut io::Result<()>,
    stdout: &mut impl Write,
    text: &dyn Display,
) {
    if answer.is_ok() {
        *answer = write_now(stdout, text).or_else(|error| {
            if error.kind() == io::ErrorKind::BrokenPipe {
                Ok(())
            } else {
                Err(error)
            }
        });
    }
}

/// Write a message at once. The turn has to end and be recorded also if that fails.
#[expect(
    clippy::let_underscore_must_use,
    reason = "without stderr there is nowhere to report the error"
)]
pub(crate) fn show(stderr: &mut impl Write, text: &dyn Display) {
    let _ = write_now(stderr, text);
}

fn write_now(stream: &mut impl Write, text: &dyn Display) -> io::Result<()> {
    write!(stream, "{text}")?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use oms_contracts::{SessionId, TurnId};

    use super::*;

    /// Every write fails with this error.
    struct Failing(ErrorKind);

    impl Write for Failing {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(self.0.into())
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
        let printed = print_events(late_receiver(4), true, &mut stdout, io::sink()).await;
        assert!(printed.is_complete);
        assert_eq!(stdout, b"abc\n");

        let mut stderr = Vec::new();
        let printed = print_events(late_receiver(2), true, io::sink(), &mut stderr).await;
        assert!(!printed.is_complete);
        let warning = String::from_utf8(stderr).unwrap();
        assert!(warning.contains("dropped 1 event"), "{warning}");
    }

    #[tokio::test]
    async fn only_an_answer_that_a_reader_misses_is_an_error() {
        for (stdout, stderr, expected) in [
            (ErrorKind::BrokenPipe, ErrorKind::BrokenPipe, None),
            (ErrorKind::BrokenPipe, ErrorKind::StorageFull, None),
            (
                ErrorKind::StorageFull,
                ErrorKind::BrokenPipe,
                Some(ErrorKind::StorageFull),
            ),
        ] {
            let printed =
                print_events(late_receiver(2), true, Failing(stdout), Failing(stderr)).await;
            assert!(!printed.is_complete, "printing goes on to the last event");
            assert_eq!(printed.answer.err().map(|error| error.kind()), expected);
        }
    }
}
