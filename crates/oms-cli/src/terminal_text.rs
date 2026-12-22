//! Keeps text from the model and from tools from controlling the terminal.

use std::mem;

/// Most text held back while waiting for the end of a control sequence.
const MAX_HELD_BYTES: usize = 4096;

/// Position of a [`TerminalTextFilter`] inside a control sequence.
#[derive(Debug, Default, Clone, Copy)]
enum SequenceState {
    #[default]
    Text,
    /// After `ESC`.
    Escape,
    /// Inside a CSI sequence: characters in `' '..='?'`, then one in `'@'..='~'`.
    Csi,
    /// Inside an OSC, DCS, APC, PM or SOS string, which ends at `ST`. OSC can also end at `BEL`.
    ControlString {
        ends_at_bell: bool,
        after_escape: bool,
    },
}

/// Removes terminal control sequences from text that arrives in chunks, also when a sequence is
/// split across chunks. Newlines and tabs stay.
///
/// Text inside a sequence is held back until the sequence ends. If it does not end, the text is
/// returned without its control characters, so an answer is never cut off. Call
/// [`Self::finish`] at the end of each message to get the text that is still held.
///
/// The one-character (C1) forms of the sequence starts are only removed themselves, because they
/// also occur in wrongly decoded text.
#[derive(Debug, Default)]
pub(crate) struct TerminalTextFilter {
    state: SequenceState,
    held: String,
}

impl TerminalTextFilter {
    /// Return the text that is safe to print after the earlier chunks.
    pub(crate) fn push(&mut self, chunk: &str) -> String {
        let mut clean = String::with_capacity(chunk.len());
        for scalar in chunk.chars() {
            self.read(scalar, &mut clean);
        }
        clean
    }

    /// End the message, and return the text of a sequence that did not end.
    pub(crate) fn finish(&mut self) -> String {
        self.state = SequenceState::Text;
        mem::take(&mut self.held)
    }

    fn read(&mut self, scalar: char, clean: &mut String) {
        match self.state {
            SequenceState::Text => self.read_text(scalar, clean),
            SequenceState::Escape => self.read_after_escape(scalar, clean),
            SequenceState::Csi => {
                if ('@'..='~').contains(&scalar) {
                    self.drop_sequence();
                } else if (' '..='?').contains(&scalar) {
                    self.hold(scalar, clean);
                } else {
                    self.release(clean);
                    self.read_text(scalar, clean);
                }
            }
            SequenceState::ControlString {
                ends_at_bell,
                after_escape,
            } => {
                let ended = scalar == '\u{009C}'
                    || (ends_at_bell && scalar == '\x07')
                    || (after_escape && scalar == '\\');
                if ended {
                    self.drop_sequence();
                } else {
                    self.state = SequenceState::ControlString {
                        ends_at_bell,
                        after_escape: scalar == '\x1b',
                    };
                    self.hold(scalar, clean);
                }
            }
        }
    }

    fn read_text(&mut self, scalar: char, clean: &mut String) {
        if scalar == '\x1b' {
            self.state = SequenceState::Escape;
        } else if is_printable(scalar) {
            clean.push(scalar);
        }
    }

    fn read_after_escape(&mut self, scalar: char, clean: &mut String) {
        self.state = match scalar {
            '[' => SequenceState::Csi,
            ']' => control_string(true),
            'P' | 'X' | '^' | '_' => control_string(false),
            _ => SequenceState::Text,
        };
        // Other ASCII characters complete a two-character sequence such as `ESC c`.
        if !(' '..='~').contains(&scalar) {
            self.read_text(scalar, clean);
        }
    }

    fn hold(&mut self, scalar: char, clean: &mut String) {
        if is_printable(scalar) {
            self.held.push(scalar);
        }
        if self.held.len() >= MAX_HELD_BYTES {
            self.release(clean);
        }
    }

    fn release(&mut self, clean: &mut String) {
        self.state = SequenceState::Text;
        clean.push_str(&self.held);
        self.held.clear();
    }

    fn drop_sequence(&mut self) {
        self.state = SequenceState::Text;
        self.held.clear();
    }
}

/// Remove terminal control sequences from a complete text.
pub(crate) fn clean_terminal_text(text: &str) -> String {
    let mut filter = TerminalTextFilter::default();
    let mut clean = filter.push(text);
    clean.push_str(&filter.finish());
    clean
}

const fn control_string(ends_at_bell: bool) -> SequenceState {
    SequenceState::ControlString {
        ends_at_bell,
        after_escape: false,
    }
}

fn is_printable(scalar: char) -> bool {
    matches!(scalar, '\n' | '\t') || !(scalar.is_control() || is_bidi_control(scalar))
}

/// Direction controls can make text read differently from what it says.
const fn is_bidi_control(scalar: char) -> bool {
    matches!(
        scalar,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Escape the control characters that `serde_json` writes unescaped (`DEL` and C1), so that JSON
/// is safe to print to a terminal. The parsed value stays the same.
pub(crate) fn escape_json_controls(json: &str) -> String {
    let mut escaped = String::with_capacity(json.len());
    for scalar in json.chars() {
        if ('\u{007F}'..='\u{009F}').contains(&scalar) {
            escaped.extend(format!("\\u{:04x}", u32::from(scalar)).chars());
        } else {
            escaped.push(scalar);
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_removes_control_sequences_at_every_split() {
        let cases = [
            ("plain\n\ttext é", "plain\n\ttext é"),
            ("a\x1b]52;c;eA==\x07b", "ab"),
            ("a\x1b]8;;http://x\x1b\\b", "ab"),
            ("a\x1b[31mb\x1b[0m", "ab"),
            ("a\x1bPq\x07\x1b\\b", "ab"),
            ("a\x1bcb", "ab"),
            ("a\x1b\nb", "a\nb"),
            ("a\x1b\x1b[2Jb", "ab"),
            ("a\x07\x08\rb\x7f", "ab"),
            ("a\u{202E}b", "ab"),
            // C1 characters go, the text after them stays.
            ("a\u{009D}b\u{0090}c\u{0098}d", "abcd"),
            ("a\u{009B}2Jb\u{009E}c\u{009F}d", "a2Jbcd"),
            // Sequences that never end.
            ("a\x1b]rest\x1b[1m of\nit", "arest[1m of\nit"),
            ("a\x1bPrest\x07", "arest"),
            ("a\x1b[31", "a31"),
            ("a\x1b[1é rest", "a1é rest"),
        ];
        for (input, expected) in cases {
            assert_eq!(clean_terminal_text(input), expected, "{input:?}");
            for (split, _) in input.char_indices() {
                let (head, tail) = input.split_at(split);
                let mut filter = TerminalTextFilter::default();
                let mut clean = filter.push(head);
                clean.push_str(&filter.push(tail));
                clean.push_str(&filter.finish());
                assert_eq!(clean, expected, "{input:?} split at {split}");
            }
        }
    }

    #[test]
    fn a_long_unfinished_sequence_is_released_before_the_message_ends() {
        let text = "x".repeat(MAX_HELD_BYTES + 10);
        let mut filter = TerminalTextFilter::default();
        assert_eq!(filter.push("\x1b]"), "");
        assert_eq!(filter.push(&text), text);
        assert_eq!(filter.finish(), "");
    }

    #[test]
    fn finish_starts_a_new_message() {
        let mut filter = TerminalTextFilter::default();
        assert_eq!(filter.push("\x1b]first"), "");
        assert_eq!(filter.finish(), "first");
        assert_eq!(filter.push("second\x07"), "second");
    }

    #[test]
    fn escaped_json_has_no_raw_controls_and_parses_to_the_same_value() {
        let text = "a\u{009B}2J\x7f\x1b[0mé";
        let json = serde_json::to_string(text).unwrap();
        let escaped = escape_json_controls(&json);
        assert!(!escaped.chars().any(char::is_control), "{escaped:?}");
        assert_eq!(serde_json::from_str::<String>(&escaped).unwrap(), text);
    }
}
