//! Text of an approval prompt: redacted, bounded and without hidden characters.

use oms_contracts::{CapabilitySpec, wide_authority_notice};
use serde_json::Value;

use super::session::SessionCoordinator;

/// Bytes of argument values shown in an approval prompt, shared between all arguments.
const MAX_APPROVAL_ARGUMENT_BYTES: usize = 4 * 1024;

/// Most arguments shown in an approval prompt.
const MAX_APPROVAL_FIELDS: usize = 64;

/// Longest argument name shown in an approval prompt.
const MAX_APPROVAL_NAME_BYTES: usize = 128;

impl SessionCoordinator {
    /// Build the text of an approval prompt: what `capabilities` allow beyond the workspace,
    /// `title`, then the redacted tool arguments.
    ///
    /// Only an argument name starts in the first column. Further lines of a value are indented,
    /// so a value cannot pass for another argument, and each value is cut on its own, so a long
    /// one cannot push another argument out of the prompt.
    pub(super) fn approval_summary(
        &self,
        title: &str,
        capabilities: &[CapabilitySpec],
        arguments: &Value,
    ) -> String {
        let (fields, hidden_fields) = match arguments {
            Value::Object(map) if !map.is_empty() => {
                let fields: Vec<(String, String)> = map
                    .iter()
                    .take(MAX_APPROVAL_FIELDS)
                    .map(|(name, value)| {
                        let text = match value {
                            Value::String(text) => self.redact_str(text),
                            other => self.redact_json_value(other.clone()).to_string(),
                        };
                        (
                            approval_field_label(&self.redact_str(name)),
                            mark_hidden_characters(&text),
                        )
                    })
                    .collect();
                (fields, map.len().saturating_sub(MAX_APPROVAL_FIELDS))
            }
            other => {
                let text = self.redact_json_value(other.clone()).to_string();
                (vec![(String::new(), mark_hidden_characters(&text))], 0)
            }
        };

        let value_limit = fair_value_limit(fields.iter().map(|(_, value)| value.len()).collect());
        let mut summary = match wide_authority_notice(capabilities) {
            Some(notice) => format!("{notice}: {title}"),
            None => title.to_owned(),
        };
        for (label, value) in &fields {
            let (shown, hidden_bytes) = cut_at_char_boundary(value, value_limit);
            summary.push('\n');
            summary.push_str(label);
            summary.push_str(&shown.replace('\n', "\n    "));
            if hidden_bytes > 0 {
                let note = format!("\n    [cut: {hidden_bytes} more bytes are not shown]");
                summary.push_str(&note);
            }
        }
        if hidden_fields > 0 {
            let note = format!("\n[cut: {hidden_fields} more arguments are not shown]");
            summary.push_str(&note);
        }
        summary
    }
}

/// Whether `ch` could hide or reorder text in an approval prompt: control characters other than
/// newline and tab, Unicode line separators, and the characters that Unicode lists as default
/// ignorable (invisible characters, variation selectors and bidirectional controls).
fn is_hidden_in_approval(ch: char) -> bool {
    (ch.is_control() && !matches!(ch, '\n' | '\t'))
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// Replace every character of `text` that a prompt would not show with U+FFFD.
fn mark_hidden_characters(text: &str) -> String {
    let mut marked = String::with_capacity(text.len());
    let mut previous: Option<char> = None;
    let mut rest = text.chars().peekable();
    while let Some(ch) = rest.next() {
        let is_visible_symbol = |near: Option<char>| {
            near.is_some_and(|ch| !ch.is_ascii() && !is_hidden_in_approval(ch))
        };
        // Emoji use a zero-width joiner and U+FE0F between visible symbols. Elsewhere they only
        // hide something.
        let hidden = match ch {
            '\u{FE0F}' => !is_visible_symbol(previous),
            '\u{200D}' => {
                !(previous == Some('\u{FE0F}') || is_visible_symbol(previous))
                    || !is_visible_symbol(rest.peek().copied())
            }
            _ => is_hidden_in_approval(ch),
        };
        marked.push(if hidden { '\u{FFFD}' } else { ch });
        previous = Some(ch);
    }
    marked
}

/// Split `text` at `limit` bytes or just before, and count the bytes left out.
fn cut_at_char_boundary(text: &str, limit: usize) -> (&str, usize) {
    text.split_at_checked(text.floor_char_boundary(limit))
        .map_or((text, 0), |(shown, hidden)| (shown, hidden.len()))
}

/// Format an argument name as the start of its line. A line break in it could pass for another
/// argument, so it is replaced.
fn approval_field_label(name: &str) -> String {
    let marked = mark_hidden_characters(name).replace('\n', "\u{FFFD}");
    let (shown, hidden_bytes) = cut_at_char_boundary(&marked, MAX_APPROVAL_NAME_BYTES);
    if hidden_bytes == 0 {
        format!("{shown}: ")
    } else {
        format!("{shown} [cut: {hidden_bytes} more bytes of this name are not shown]: ")
    }
}

/// Longest value that may be shown so that all values fit in [`MAX_APPROVAL_ARGUMENT_BYTES`].
/// Space that short values do not use goes to the longer ones.
fn fair_value_limit(mut lengths: Vec<usize>) -> usize {
    lengths.sort_unstable();
    let mut unused_bytes = MAX_APPROVAL_ARGUMENT_BYTES;
    let mut values_left = lengths.len();
    for length in lengths {
        let share = unused_bytes / values_left;
        if length > share {
            return share;
        }
        unused_bytes -= length;
        values_left -= 1;
    }
    MAX_APPROVAL_ARGUMENT_BYTES
}
