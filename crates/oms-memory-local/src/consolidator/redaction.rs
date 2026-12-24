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
        let header_end = from_begin.find('\n').unwrap_or(from_begin.len());
        let header_line = from_begin
            .get(..header_end)
            .unwrap_or_default()
            .trim_end_matches('\r');

        let label = header_line
            .strip_prefix(BEGIN_MARKER)
            .and_then(|after| after.strip_suffix(END_DASHER))
            .map(str::trim)
            .filter(|lbl| is_private_key_pem_label(lbl));

        let Some(label) = label else {
            out.push_str(before);
            out.push_str(BEGIN_MARKER);
            rest = from_begin.get(BEGIN_MARKER.len()..).unwrap_or_default();
            continue;
        };

        out.push_str(before);
        out.push_str(MEMORY_REDACTION_SENTINEL);
        count = count.saturating_add(1);

        // Require the exact matching `-----END <LABEL>-----` on its own trimmed line so an
        // attacker cannot spoof early termination with `-----END FAKE-----`.
        let expected_end = format!("-----END {label}-----");
        let after_header = if header_end < from_begin.len() {
            from_begin
                .get(header_end.saturating_add(1)..)
                .unwrap_or_default()
        } else {
            ""
        };

        let mut offset = 0usize;
        let mut matched_tail: Option<&str> = None;
        while offset < after_header.len() {
            let slice = after_header.get(offset..).unwrap_or_default();
            let line_len = slice.find('\n').unwrap_or(slice.len());
            let line = slice.get(..line_len).unwrap_or_default().trim();
            let next_offset = offset.saturating_add(line_len);
            if line == expected_end {
                matched_tail = Some(after_header.get(next_offset..).unwrap_or_default());
                break;
            }
            if next_offset >= after_header.len() {
                break;
            }
            offset = next_offset.saturating_add(1);
        }

        if let Some(tail) = matched_tail {
            rest = tail;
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
    "proxy-authorization",
    "aws_access_key_id",
    "aws_session_token",
    "secret_access_key",
    "x-api-key",
    "x-auth-token",
    "x-secret-key",
    "x-access-token",
    "authorization",
    "refresh_token",
    "refresh-token",
    "client_secret",
    "client-secret",
    "session_token",
    "session-token",
    "access_token",
    "access-token",
    "bearer_token",
    "bearer-token",
    "private_key",
    "private-key",
    "secret_key",
    "secret-key",
    "auth_token",
    "auth-token",
    "api_secret",
    "api-secret",
    "signing_key",
    "signing-key",
    "password",
    "api_key",
    "api-key",
    "apikey",
    "passwd",
];

fn redact_line_tokens(line: &str) -> (String, usize) {
    let mut out = String::with_capacity(line.len());
    let mut hits = 0usize;
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let remaining = line.get(pos..).unwrap_or_default();
        let prev_byte = pos.checked_sub(1).and_then(|idx| bytes.get(idx).copied());
        let at_word_boundary =
            prev_byte.is_none_or(|prev| !prev.is_ascii_alphanumeric() && prev != b'_');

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
    let quote = trimmed_ws
        .as_bytes()
        .first()
        .copied()
        .filter(|byte| *byte == b'"' || *byte == b'\'');
    if quote.is_some() {
        prefix_len = prefix_len.saturating_add(1);
    }
    let val_start = text.get(prefix_len..)?;
    if val_start.starts_with(MEMORY_REDACTION_SENTINEL) {
        return None;
    }
    let token_len = match quote {
        Some(q_byte) => take_quoted_len(val_start, q_byte),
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

fn match_sensitive_assignment(text: &str, prev_byte: Option<u8>) -> Option<(usize, usize)> {
    let first_byte = text.as_bytes().first().copied()?;
    let key_quote = matches!(first_byte, b'"' | b'\'').then_some(first_byte);

    // If unquoted, require boundary before key (allowing `_` so prefixed env vars like
    // `OPENAI_API_KEY=...` or `MY_SECRET_KEY=...` match cleanly while mid-word substrings do not).
    if key_quote.is_none()
        && prev_byte.is_some_and(|prev| prev.is_ascii_alphanumeric() || prev == b'-')
    {
        return None;
    }

    let key_offset = usize::from(key_quote.is_some());
    let key_slice = text.get(key_offset..)?;
    let lower_prefix_cap = 40.min(key_slice.len());
    let cut = key_slice.floor_char_boundary(lower_prefix_cap);
    let head_lower = key_slice.get(..cut)?.to_ascii_lowercase();

    for &key in SENSITIVE_ASSIGNMENT_KEYS {
        if !head_lower.starts_with(key) {
            continue;
        }
        let mut consumed = key_offset.saturating_add(key.len());

        if let Some(q_byte) = key_quote {
            if text.as_bytes().get(consumed).copied() != Some(q_byte) {
                continue;
            }
            consumed = consumed.saturating_add(1);
        } else if text
            .as_bytes()
            .get(consumed)
            .is_some_and(|next| next.is_ascii_alphanumeric() || *next == b'_' || *next == b'-')
        {
            continue;
        }

        let after_key = text.get(consumed..)?;
        let trimmed_ws = after_key.trim_start_matches([' ', '\t']);
        consumed = consumed.saturating_add(after_key.len().saturating_sub(trimmed_ws.len()));

        let sep = trimmed_ws.as_bytes().first().copied()?;
        if sep != b'=' && sep != b':' {
            continue;
        }
        consumed = consumed.saturating_add(1);

        let after_sep = text.get(consumed..)?;
        let trimmed_val_ws = after_sep.trim_start_matches([' ', '\t']);
        consumed = consumed.saturating_add(after_sep.len().saturating_sub(trimmed_val_ws.len()));

        let val_quote = trimmed_val_ws
            .as_bytes()
            .first()
            .copied()
            .filter(|byte| *byte == b'"' || *byte == b'\'');
        if val_quote.is_some() {
            consumed = consumed.saturating_add(1);
        }
        let val_start = text.get(consumed..)?;
        if val_start.starts_with(MEMORY_REDACTION_SENTINEL) {
            return None;
        }

        let is_auth_header = matches!(key, "authorization" | "proxy-authorization");
        let val_len = match val_quote {
            Some(q_byte) => take_quoted_len(val_start, q_byte),
            None if is_auth_header => take_auth_header_value_len(val_start),
            None => take_token_len(val_start),
        };
        if val_len >= 4 {
            return Some((consumed, val_len));
        }
    }
    None
}

fn take_quoted_len(text: &str, quote: u8) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if byte == b'\\' && quote == b'"' {
            idx = idx.saturating_add(2);
            continue;
        }
        if byte == quote {
            return idx;
        }
        idx = idx.saturating_add(1);
    }
    take_token_len(text)
}

fn take_auth_header_value_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    let mut in_quote: Option<u8> = None;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if let Some(q_byte) = in_quote {
            if byte == b'\\' && q_byte == b'"' {
                idx = idx.saturating_add(2);
                continue;
            }
            idx = idx.saturating_add(1);
            if byte == q_byte {
                in_quote = None;
            }
            continue;
        }
        if matches!(byte, b'\r' | b'\n' | b',' | b';' | b'}' | b']') {
            break;
        }
        if byte == b'"' || byte == b'\'' {
            in_quote = Some(byte);
            idx = idx.saturating_add(1);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    text.get(..idx).map_or(0, |slice| slice.trim_end().len())
}

fn take_token_len(text: &str) -> usize {
    text.bytes()
        .take_while(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
        })
        .count()
}
