//! JSON output on stdout.

#![expect(clippy::print_stdout, reason = "command line output")]

use serde::Serialize;

use crate::{AdminResult, terminal_text::escape_json_controls};

/// Print `value` as indented JSON that is safe to show in a terminal.
pub fn print_json<T: Serialize>(value: &T) -> AdminResult<()> {
    let serialized = serde_json::to_string_pretty(value)
        .map_err(|error| format!("failed to serialize JSON output: {error}"))?;
    println!("{}", escape_json_controls(&serialized));
    Ok(())
}
