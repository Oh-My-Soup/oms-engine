//! Secret redaction for consolidated memory files (`CS-54`, `CS-55`, `CS-56`).
//!
//! Ensures credentials, API keys, bearer tokens, HTTP auth headers, JSON-encoded secrets,
//! private keys, and caller-registered literals never land in `MEMORY.md`, `learned.md`,
//! or persisted rollout summaries.

use std::fmt;

/// Replacement sentinel written whenever sensitive material is scrubbed from memory output.
pub const MEMORY_REDACTION_SENTINEL: &str = "[REDACTED]";

/// Minimum length (bytes) required for caller-registered literal secrets (`CS-55`).
pub const MIN_REDACTED_KEY_BYTES: usize = 8;

/// Maximum number of caller-registered literal secrets tracked by [`MemorySecretRedactor`] (`CS-37`).
pub const MAX_REDACTED_LITERALS: usize = 1_024;

/// Deterministic, zero-regex-backtracking secret redactor for memory text (`CS-55`).
///
/// Implements a custom [`fmt::Debug`] that NEVER prints registered literal secrets (`CS-54`).
#[derive(Clone, Default)]
pub struct MemorySecretRedactor {
    extra_literals: Vec<String>,
}

impl fmt::Debug for MemorySecretRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySecretRedactor")
            .field("extra_literal_count", &self.extra_literals.len())
            .finish()
    }
}

impl MemorySecretRedactor {
    /// Construct a redactor with built-in token/PEM/assignment patterns and optional extra literals.
    ///
    /// Literals shorter than [`MIN_REDACTED_KEY_BYTES`] (8 bytes) are ignored (`CS-55`) and at
    /// most [`MAX_REDACTED_LITERALS`] distinct literals are retained (`CS-37`).
    pub fn new(extra_literals: Vec<String>) -> Self {
        let mut filtered: Vec<String> = extra_literals
            .into_iter()
            .filter(|literal| literal.len() >= MIN_REDACTED_KEY_BYTES)
            .collect();
        filtered.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
        filtered.dedup();
        filtered.truncate(MAX_REDACTED_LITERALS);
        Self {
            extra_literals: filtered,
        }
    }

    /// Scrub sensitive tokens, PEM private keys, key-value/JSON/HTTP secrets, and registered
    /// literals from `input`, returning `(redacted_text, redaction_count)`.
    pub fn redact(&self, input: &str) -> (String, usize) {
        let mut working = input.to_owned();
        let mut redactions = 0usize;

        // 1. Registered literal secrets (longest-first so prefixes cannot mask longer literals).
        for literal in &self.extra_literals {
            if working.contains(literal.as_str()) {
                let occurrences = working.matches(literal.as_str()).count();
                working = working.replace(literal.as_str(), MEMORY_REDACTION_SENTINEL);
                redactions = redactions.saturating_add(occurrences);
            }
        }

        // 2. PEM private key blocks (`-----BEGIN <LABEL>-----` .. exact `-----END <LABEL>-----`).
        let (after_pem, pem_hits) = redact_pem_private_keys(&working);
        working = after_pem;
        redactions = redactions.saturating_add(pem_hits);

        // 3. Line-by-line Bearer tokens, HTTP/JSON/KV assignments, and known API key prefixes.
        let mut output_lines = Vec::new();
        for line in working.split('\n') {
            let (clean_line, hits) = redact_line_tokens(line);
            redactions = redactions.saturating_add(hits);
            output_lines.push(clean_line);
        }
        (output_lines.join("\n"), redactions)
    }
}

fn redact_pem_private_keys(text: &str) -> (String, usize) {
    const BEGIN_MARKER: &str = "-----BEGIN ";
    const END_DASHER: &str = "-----";

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut count = 0usize;

    while let Some(begin_pos) = rest.find(BEGIN_MARKER) {
        let before = rest.get(..begin_pos).unwrap_or_default();
        let from_begin = rest.get(begin_pos..).unwrap_or_default();
        let after_begin = from_begin.get(BEGIN_MARKER.len()..).unwrap_or_default();
        let line_limit = after_begin.find(['\n', '\r']).unwrap_or(after_begin.len());
        let header_segment = after_begin.get(..line_limit).unwrap_or_default();

        let matched_header = header_segment.find(END_DASHER).and_then(|close_pos| {
            let candidate = header_segment.get(..close_pos).unwrap_or_default().trim();
            is_private_key_pem_label(candidate).then_some((candidate, close_pos))
        });

        let Some((label, close_pos)) = matched_header else {
            out.push_str(before);
            out.push_str(BEGIN_MARKER);
            rest = after_begin;
            continue;
        };

        out.push_str(before);
        out.push_str(MEMORY_REDACTION_SENTINEL);
        count = count.saturating_add(1);

        // Require the exact matching `-----END <LABEL>-----` so an attacker cannot spoof early
        // termination with `-----END FAKE-----`, while also matching trailing-space headers and
        // JSON-escaped single-line PEM payloads (`-----BEGIN ...-----\\n...\\n-----END ...-----`).
        let expected_end = format!("-----END {label}-----");
        let body_start = BEGIN_MARKER
            .len()
            .saturating_add(close_pos)
            .saturating_add(END_DASHER.len());
        let after_header = from_begin.get(body_start..).unwrap_or_default();

        if let Some(end_pos) = after_header.find(&expected_end) {
            let tail_start = end_pos.saturating_add(expected_end.len());
            rest = after_header.get(tail_start..).unwrap_or_default();
        } else {
            // Unterminated or spoofed PEM private key: redact through end of input (fail-closed!).
            rest = "";
            break;
        }
    }

    out.push_str(rest);
    (out, count)
}

fn is_private_key_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label.contains("PRIVATE KEY")
        && label.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(byte, b' ' | b'-')
        })
}

const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "sk-proj-",
    "sk-ant-",
    "sk-live-",
    "sk-test-",
    "sk-",
    "xai-",
    "gsk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "AIza",
    "hf_",
    "AKIA",
    "ASIA",
];

/// Longest-first sensitive assignment, JSON field, env var, and HTTP header names.
const SENSITIVE_ASSIGNMENT_KEYS: &[&str] = &[
    "aws_secret_access_key",
    "awssecretaccesskey",
    "proxy-authorization",
    "aws_access_key_id",
    "awsaccesskeyid",
    "aws_session_token",
    "awssessiontoken",
    "secret_access_key",
    "secretaccesskey",
    "dpop_private_key",
    "dpop-private-key",
    "dpopprivatekey",
    "x-access-token",
    "x-secret-key",
    "x-auth-token",
    "authorization",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "client_secret",
    "client-secret",
    "clientsecret",
    "session_token",
    "session-token",
    "sessiontoken",
    "access_token",
    "access-token",
    "accesstoken",
    "bearer_token",
    "bearer-token",
    "bearertoken",
    "private_key",
    "private-key",
    "privatekey",
    "secret_key",
    "secret-key",
    "secretkey",
    "auth_token",
    "auth-token",
    "authtoken",
    "api_secret",
    "api-secret",
    "apisecret",
    "signing_key",
    "signing-key",
    "signingkey",
    "x-api-key",
    "password",
    "api_key",
    "api-key",
    "apikey",
    "passwd",
    "secret",
    "token",
];

fn redact_line_tokens(line: &str) -> (String, usize) {
    let mut out = String::with_capacity(line.len());
    let mut hits = 0usize;
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let remaining = line.get(pos..).unwrap_or_default();
        let prev_byte = pos.checked_sub(1).and_then(|idx| bytes.get(idx).copied());
        let at_word_boundary = prev_byte.is_none_or(|prev| !prev.is_ascii_alphanumeric());

        // 1. Sensitive `key=value`, `"key": "value"`, or HTTP header (`Authorization`, `X-Api-Key`).
        if let Some((prefix_len, secret_len)) = match_sensitive_assignment(remaining, prev_byte) {
            out.push_str(remaining.get(..prefix_len).unwrap_or_default());
            out.push_str(MEMORY_REDACTION_SENTINEL);
            hits = hits.saturating_add(1);
            pos = pos.saturating_add(prefix_len).saturating_add(secret_len);
            continue;
        }

        // 2. `Bearer <token>` (case-insensitive, supports multiple spaces/tabs and quoted tokens).
        if at_word_boundary {
            if let Some((prefix_len, secret_len)) = match_bearer_token(remaining) {
                out.push_str(remaining.get(..prefix_len).unwrap_or_default());
                out.push_str(MEMORY_REDACTION_SENTINEL);
                hits = hits.saturating_add(1);
                pos = pos.saturating_add(prefix_len).saturating_add(secret_len);
                continue;
            }
        }

        // 3. Well-known provider/cloud token prefixes at word boundary.
        if at_word_boundary {
            if let Some(secret_len) = match_known_secret_prefix(remaining) {
                out.push_str(MEMORY_REDACTION_SENTINEL);
                hits = hits.saturating_add(1);
                pos = pos.saturating_add(secret_len);
                continue;
            }
        }

        if let Some(ch) = remaining.chars().next() {
            out.push(ch);
            pos = pos.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    (out, hits)
}

fn match_bearer_token(text: &str) -> Option<(usize, usize)> {
    if text.len() <= 6 || !text.get(..6)?.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let after_word = text.get(6..)?;
    let trimmed_ws = after_word.trim_start_matches([' ', '\t']);
    let ws_len = after_word.len().saturating_sub(trimmed_ws.len());
    if ws_len == 0 {
        return None;
    }
    let mut prefix_len = 6usize.saturating_add(ws_len);
    let quote = match text.get(prefix_len..) {
        Some(rest) if rest.starts_with("\\\"") => {
            prefix_len = prefix_len.saturating_add(2);
            Some(QuoteStyle::EscapedDouble)
        }
        Some(rest) if rest.starts_with('"') => {
            prefix_len = prefix_len.saturating_add(1);
            Some(QuoteStyle::Single(b'"'))
        }
        Some(rest) if rest.starts_with('\'') => {
            prefix_len = prefix_len.saturating_add(1);
            Some(QuoteStyle::Single(b'\''))
        }
        _ => None,
    };
    let val_start = text.get(prefix_len..)?;
    if val_start.starts_with(MEMORY_REDACTION_SENTINEL) {
        return None;
    }
    let token_len = match quote {
        Some(style) => take_quoted_len(val_start, style),
        None => take_token_len(val_start),
    };
    if token_len >= MIN_REDACTED_KEY_BYTES {
        Some((prefix_len, token_len))
    } else {
        None
    }
}

fn match_known_secret_prefix(text: &str) -> Option<usize> {
    for &prefix in KNOWN_SECRET_PREFIXES {
        if text.starts_with(prefix) {
            let token_len = take_token_len(text);
            let min_len = if prefix == "AKIA" || prefix == "ASIA" {
                20
            } else {
                prefix.len().saturating_add(MIN_REDACTED_KEY_BYTES)
            };
            if token_len >= min_len {
                return Some(token_len);
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
enum QuoteStyle {
    Single(u8),
    EscapedDouble,
}

const MAX_QUOTED_KEY_BYTES: usize = 128;

const fn is_quoted_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/')
}

const fn is_sensitive_prefix_boundary(prev: u8, first: u8, second: Option<u8>) -> bool {
    !prev.is_ascii_alphanumeric()
        || ((prev.is_ascii_lowercase() || prev.is_ascii_digit()) && first.is_ascii_uppercase())
        || (prev.is_ascii_uppercase()
            && first.is_ascii_uppercase()
            && matches!(second, Some(byte) if byte.is_ascii_lowercase()))
}

fn match_sensitive_key_suffix(raw_key: &str) -> Option<&'static str> {
    let raw_bytes = raw_key.as_bytes();
    for &key in SENSITIVE_ASSIGNMENT_KEYS {
        if raw_key.len() < key.len() {
            continue;
        }
        let prefix_len = raw_key.len().saturating_sub(key.len());
        let suffix = raw_key.get(prefix_len..)?;
        if !suffix.eq_ignore_ascii_case(key) {
            continue;
        }
        if prefix_len == 0 {
            return Some(key);
        }
        let prev = raw_bytes.get(prefix_len.saturating_sub(1)).copied()?;
        let first = suffix.as_bytes().first().copied()?;
        let second = suffix.as_bytes().get(1).copied();
        if is_sensitive_prefix_boundary(prev, first, second) {
            return Some(key);
        }
    }
    None
}

fn match_sensitive_assignment(text: &str, prev_byte: Option<u8>) -> Option<(usize, usize)> {
    let key_quote = if text.starts_with("\\\"") {
        Some(QuoteStyle::EscapedDouble)
    } else if text.starts_with('"') {
        Some(QuoteStyle::Single(b'"'))
    } else if text.starts_with('\'') {
        Some(QuoteStyle::Single(b'\''))
    } else {
        None
    };

    let key_offset = match key_quote {
        Some(QuoteStyle::EscapedDouble) => 2,
        Some(QuoteStyle::Single(_)) => 1,
        None => 0,
    };
    let key_slice = text.get(key_offset..)?;

    let (matched_key, mut consumed) =
        if let Some(style) = key_quote {
            let key_len = key_slice
                .bytes()
                .take(MAX_QUOTED_KEY_BYTES.saturating_add(1))
                .take_while(|&byte| is_quoted_key_byte(byte))
                .count();
            if key_len == 0 || key_len > MAX_QUOTED_KEY_BYTES {
                return None;
            }
            let raw_key = key_slice.get(..key_len)?;
            let close_pos = key_offset.saturating_add(key_len);
            let after_close = match style {
                QuoteStyle::EscapedDouble => {
                    if !text.get(close_pos..)?.starts_with("\\\"") {
                        return None;
                    }
                    close_pos.saturating_add(2)
                }
                QuoteStyle::Single(q_byte) => {
                    if text.as_bytes().get(close_pos).copied() != Some(q_byte) {
                        return None;
                    }
                    close_pos.saturating_add(1)
                }
            };
            let matched = match_sensitive_key_suffix(raw_key)?;
            (matched, after_close)
        } else {
            let first_key_byte = key_slice.as_bytes().first().copied()?;
            // If unquoted, require boundary before key (allowing `_`, `-`, and camelCase transitions
            // so `OPENAI_API_KEY=...`, `dbPassword=...`, and `my-token=...` match cleanly while
            // mid-word substrings do not).
            if let Some(prev) = prev_byte {
                let second = key_slice.as_bytes().get(1).copied();
                if !is_sensitive_prefix_boundary(prev, first_key_byte, second) {
                    return None;
                }
            }
            let mut found = None;
            for &key in SENSITIVE_ASSIGNMENT_KEYS {
                if key_slice.len() < key.len() {
                    continue;
                }
                let Some(candidate) = key_slice.get(..key.len()) else {
                    continue;
                };
                if !candidate.eq_ignore_ascii_case(key) {
                    continue;
                }
                if text.as_bytes().get(key.len()).is_some_and(|next| {
                    next.is_ascii_alphanumeric() || *next == b'_' || *next == b'-'
                }) {
                    continue;
                }
                found = Some((key, key.len()));
                break;
            }
            found?
        };

    let after_key = text.get(consumed..)?;
    let trimmed_ws = after_key.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_key.len().saturating_sub(trimmed_ws.len()));

    let sep = trimmed_ws.as_bytes().first().copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    consumed = consumed.saturating_add(1);

    let after_sep = text.get(consumed..)?;
    let trimmed_val_ws = after_sep.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_sep.len().saturating_sub(trimmed_val_ws.len()));

    let val_quote = match text.get(consumed..) {
        Some(rest) if rest.starts_with("\\\"") => {
            consumed = consumed.saturating_add(2);
            Some(QuoteStyle::EscapedDouble)
        }
        Some(rest) if rest.starts_with('"') => {
            consumed = consumed.saturating_add(1);
            Some(QuoteStyle::Single(b'"'))
        }
        Some(rest) if rest.starts_with('\'') => {
            consumed = consumed.saturating_add(1);
            Some(QuoteStyle::Single(b'\''))
        }
        _ => None,
    };
    let val_start = text.get(consumed..)?;
    if val_start.starts_with(MEMORY_REDACTION_SENTINEL) {
        return None;
    }

    let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
    let val_len = match val_quote {
        Some(style) => take_quoted_len(val_start, style),
        None if is_auth_header => take_auth_header_value_len(val_start),
        None => take_unquoted_assignment_len(val_start),
    };
    if val_len >= 4 {
        Some((consumed, val_len))
    } else {
        None
    }
}

fn take_quoted_len(text: &str, style: QuoteStyle) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        match style {
            QuoteStyle::EscapedDouble => {
                if byte == b'\\' && bytes.get(idx.saturating_add(1)) == Some(&b'"') {
                    return idx;
                }
                if byte == b'\\' {
                    idx = advance_escaped_char(text, idx);
                    continue;
                }
                idx = idx.saturating_add(1);
            }
            QuoteStyle::Single(q_byte) => {
                if byte == b'\\' && q_byte == b'"' {
                    idx = advance_escaped_char(text, idx);
                    continue;
                }
                if byte == q_byte {
                    return idx;
                }
                idx = idx.saturating_add(1);
            }
        }
    }
    // Unterminated quoted secret: redact fail-closed through end of line.
    text.trim_end_matches('\r').len()
}

fn take_auth_header_value_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    let mut in_quote: Option<u8> = None;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if matches!(byte, b'\r' | b'\n') {
            break;
        }
        if let Some(q_byte) = in_quote {
            if byte == b'\\' && q_byte == b'"' {
                idx = advance_escaped_char(text, idx);
                continue;
            }
            idx = idx.saturating_add(1);
            if byte == q_byte {
                in_quote = None;
            }
            continue;
        }
        if matches!(byte, b'}' | b']') {
            break;
        }
        if byte == b'"' || byte == b'\'' {
            in_quote = Some(byte);
            idx = idx.saturating_add(1);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    let clamped = text.floor_char_boundary(idx.min(bytes.len()));
    text.get(..clamped)
        .map_or(0, |slice| slice.trim_end().len())
}

fn take_unquoted_assignment_len(text: &str) -> usize {
    text.bytes()
        .take_while(|&byte| {
            !byte.is_ascii_whitespace()
                && !matches!(
                    byte,
                    b',' | b';' | b'}' | b']' | b')' | b'"' | b'\'' | b'\\' | b'<' | b'>'
                )
        })
        .count()
}

fn advance_escaped_char(text: &str, backslash_idx: usize) -> usize {
    let next_idx = backslash_idx.saturating_add(1);
    let Some(rest) = text.get(next_idx..) else {
        return text.len();
    };
    match rest.chars().next() {
        Some(ch) => next_idx.saturating_add(ch.len_utf8()),
        None => text.len(),
    }
}

fn take_token_len(text: &str) -> usize {
    text.bytes()
        .take_while(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
        })
        .count()
}
