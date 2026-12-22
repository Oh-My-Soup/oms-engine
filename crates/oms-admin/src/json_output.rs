//! Writes the results of commands to stdout, as JSON or as text.

use std::{
    fmt,
    io::{self, Write},
};

use serde::Serialize;

use crate::{
    AdminResult,
    terminal_text::{clean_terminal_text, escape_json_controls},
};

/// Print `value` as indented JSON that is safe to show in a terminal.
pub fn print_json<T: Serialize>(value: &T) -> AdminResult<()> {
    let serialized = serde_json::to_string_pretty(value)
        .map_err(|error| format!("failed to serialize JSON output: {error}"))?;
    let mut line = escape_json_controls(&serialized);
    line.push('\n');
    write_stdout(&line)
}

/// Print a line of text. Names from manifests and session files can come from anybody, so control
/// sequences are removed.
pub(crate) fn print_line(text: fmt::Arguments<'_>) -> AdminResult<()> {
    let mut line = clean_terminal_text(&text.to_string());
    line.push('\n');
    write_stdout(&line)
}

/// Write `text` to stdout. `print!` would panic if the reader is gone, as in `oms ... | head`.
pub(crate) fn write_stdout(text: &str) -> AdminResult<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("failed to write to stdout: {error}"))
}
