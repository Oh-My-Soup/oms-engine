//! Prints the events of a turn while `oms run` waits for it.

use std::io::Write;

use oms_admin::terminal_text::{TerminalTextFilter, clean_terminal_text};
use oms_contracts::EngineEvent;
use tokio::sync::broadcast;

/// Print events until the session ends: the answer on stdout, everything else on stderr.
pub(crate) async fn print_events(
    mut event_rx: broadcast::Receiver<EngineEvent>,
    stream_human_stdout: bool,
) {
    let mut saw_text_delta = false;
    let mut text_filter = TerminalTextFilter::default();
    let mut reasoning_filter = TerminalTextFilter::default();
    loop {
        match event_rx.recv().await {
            Ok(EngineEvent::AssistantTextDelta { delta, .. }) => {
                if stream_human_stdout && !delta.is_empty() {
                    print!("{}", text_filter.push(&delta));
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort flush of streamed progress output"
                    )]
                    let _ = std::io::stdout().flush();
                    saw_text_delta = true;
                }
            }
            Ok(EngineEvent::AssistantReasoningDelta { delta, .. }) => {
                if stream_human_stdout && !delta.is_empty() {
                    eprint!("{}", reasoning_filter.push(&delta));
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort flush of streamed progress output"
                    )]
                    let _ = std::io::stderr().flush();
                }
            }
            Ok(EngineEvent::ToolCallStatus {
                logical_call_id,
                tool_name,
                state,
                ..
            }) => {
                // The message before a tool call is complete.
                print!("{}", text_filter.finish());
                eprint!("{}", reasoning_filter.finish());
                if stream_human_stdout {
                    eprintln!(
                        "[tool #{}: {} -> {:?}]",
                        logical_call_id.as_u64(),
                        clean_terminal_text(&tool_name),
                        state
                    );
                }
            }
            Ok(EngineEvent::ToolProgress(upd)) => {
                if stream_human_stdout {
                    eprintln!(
                        "[tool #{} progress] {}",
                        upd.logical_call_id.as_u64(),
                        clean_terminal_text(&upd.message)
                    );
                }
            }
            Ok(EngineEvent::ToolCallFinished { result, .. }) => {
                if stream_human_stdout {
                    eprintln!(
                        "[tool #{} ({}) finished]",
                        result.logical_call_id.as_u64(),
                        clean_terminal_text(&result.tool_name)
                    );
                }
            }
            Ok(EngineEvent::TurnFailed { code, message, .. }) => {
                print!("{}", text_filter.finish());
                eprint!("{}", reasoning_filter.finish());
                eprintln!(
                    "[turn_failed:{}] {}",
                    clean_terminal_text(&code),
                    clean_terminal_text(&message)
                );
            }
            Ok(EngineEvent::Warning { code, message }) => {
                eprintln!(
                    "[warning:{}] {}",
                    clean_terminal_text(&code),
                    clean_terminal_text(&message)
                );
            }
            Ok(EngineEvent::Error { code, message }) => {
                eprintln!(
                    "[error:{}] {}",
                    clean_terminal_text(&code),
                    clean_terminal_text(&message)
                );
            }
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
    print!("{}", text_filter.finish());
    eprint!("{}", reasoning_filter.finish());
    if stream_human_stdout && saw_text_delta {
        println!();
    }
}
