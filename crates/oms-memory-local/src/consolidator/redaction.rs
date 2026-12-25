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

        // 3. Whole-text Bearer tokens, HTTP/JSON/TOML/YAML assignments, and known API key prefixes.
        let (clean_text, token_hits) = redact_text_tokens(&working);
        redactions = redactions.saturating_add(token_hits);
        (clean_text, redactions)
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

fn redact_text_tokens(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut hits = 0usize;
    let bytes = text.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let remaining = text.get(pos..).unwrap_or_default();
        let prev_byte = pos.checked_sub(1).and_then(|idx| bytes.get(idx).copied());
        let at_word_boundary = prev_byte.is_none_or(|prev| !prev.is_ascii_alphanumeric());

        // 1. Sensitive `key=value`, `"key": "value"`, multiline JSON/TOML, YAML block scalars,
        //    or HTTP headers (`Authorization`, `X-Api-Key`).
        if let Some((prefix_len, secret_len)) = match_sensitive_assignment(text, pos, prev_byte) {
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
    let quote = match text.get(prefix_len..).and_then(detect_value_quote) {
        Some((quote_len, style)) => {
            prefix_len = prefix_len.saturating_add(quote_len);
            Some(style)
        }
        None => None,
    };
    let val_start = text.get(prefix_len..)?;
    let token_len = match quote {
        Some(style) => take_quoted_len(val_start, style),
        None => take_token_len_allowing_sentinel(val_start),
    };
    let raw_token = val_start.get(..token_len)?;
    if raw_token.trim() == MEMORY_REDACTION_SENTINEL {
        return None;
    }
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
    Triple(u8),
    EscapedDouble(usize),
}

enum EscapedQuoteAction {
    Close { keep_backslashes: usize },
    EscapedInside,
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

fn detect_escaped_double_quote(text: &str) -> Option<usize> {
    let bs_count = text.bytes().take_while(|&byte| byte == b'\\').count();
    if (1..=3).contains(&bs_count) && text.as_bytes().get(bs_count) == Some(&b'"') {
        Some(bs_count)
    } else {
        None
    }
}

fn detect_key_quote(text: &str) -> Option<(usize, QuoteStyle)> {
    if let Some(bs_count) = detect_escaped_double_quote(text) {
        Some((
            bs_count.saturating_add(1),
            QuoteStyle::EscapedDouble(bs_count),
        ))
    } else if text.starts_with('"') {
        Some((1, QuoteStyle::Single(b'"')))
    } else if text.starts_with('\'') {
        Some((1, QuoteStyle::Single(b'\'')))
    } else {
        None
    }
}

fn detect_value_quote(text: &str) -> Option<(usize, QuoteStyle)> {
    if text.starts_with("\"\"\"") {
        Some((3, QuoteStyle::Triple(b'"')))
    } else if text.starts_with("'''") {
        Some((3, QuoteStyle::Triple(b'\'')))
    } else if let Some(bs_count) = detect_escaped_double_quote(text) {
        Some((
            bs_count.saturating_add(1),
            QuoteStyle::EscapedDouble(bs_count),
        ))
    } else if text.starts_with('"') {
        Some((1, QuoteStyle::Single(b'"')))
    } else if text.starts_with('\'') {
        Some((1, QuoteStyle::Single(b'\'')))
    } else {
        None
    }
}

fn has_escaped_double_quote_at(text: &str, bs_count: usize) -> bool {
    text.as_bytes()
        .get(..bs_count)
        .is_some_and(|prefix| prefix.iter().all(|&byte| byte == b'\\'))
        && text.as_bytes().get(bs_count) == Some(&b'"')
}

fn after_closing_quote_slice(val_start: &str, val_len: usize, style: QuoteStyle) -> Option<&str> {
    let close_len = match style {
        QuoteStyle::Single(_) => 1,
        QuoteStyle::Triple(_) => 3,
        QuoteStyle::EscapedDouble(bs_count) => bs_count.saturating_add(1),
    };
    val_start.get(val_len.saturating_add(close_len)..)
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

fn match_sensitive_assignment(
    full_text: &str,
    pos: usize,
    prev_byte: Option<u8>,
) -> Option<(usize, usize)> {
    let remaining = full_text.get(pos..)?;
    let (key_offset, key_quote) = match detect_key_quote(remaining) {
        Some((offset, style)) => (offset, Some(style)),
        None => (0, None),
    };
    let key_slice = remaining.get(key_offset..)?;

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
                QuoteStyle::EscapedDouble(bs_count) => {
                    if !has_escaped_double_quote_at(remaining.get(close_pos..)?, bs_count) {
                        return None;
                    }
                    close_pos.saturating_add(bs_count).saturating_add(1)
                }
                QuoteStyle::Single(q_byte) => {
                    if remaining.as_bytes().get(close_pos).copied() != Some(q_byte) {
                        return None;
                    }
                    close_pos.saturating_add(1)
                }
                QuoteStyle::Triple(_) => return None,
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
                if remaining.as_bytes().get(key.len()).is_some_and(|next| {
                    next.is_ascii_alphanumeric() || *next == b'_' || *next == b'-'
                }) {
                    continue;
                }
                found = Some((key, key.len()));
                break;
            }
            found?
        };

    let after_key = remaining.get(consumed..)?;
    let trimmed_ws = after_key.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_key.len().saturating_sub(trimmed_ws.len()));

    let sep = trimmed_ws.as_bytes().first().copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    consumed = consumed.saturating_add(1);

    let after_sep = remaining.get(consumed..)?;
    let same_line_ws = after_sep
        .bytes()
        .take_while(|&byte| matches!(byte, b' ' | b'\t'))
        .count();
    consumed = consumed.saturating_add(same_line_ws);

    // YAML block scalar (`password: |\n  secret` or `password: >-\n  secret`).
    if sep == b':' {
        if let Some(block_match) =
            match_yaml_block_scalar(full_text, pos, pos.saturating_add(consumed))
        {
            return Some(block_match);
        }
    }

    // Multiline JSON / TOML quoted value (`"api_key":\n  "secret"` or `api_key =\n  """..."""`).
    let after_same_line = remaining.get(consumed..)?;
    let multiline_ws = after_same_line
        .bytes()
        .take_while(|&byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    if multiline_ws > 0 {
        if let Some(after_nl) = after_same_line.get(multiline_ws..) {
            if let Some((quote_len, style)) = detect_value_quote(after_nl) {
                let val_candidate = after_nl.get(quote_len..)?;
                let val_len = take_quoted_len(val_candidate, style);
                let looks_like_nested_key = key_quote.is_none()
                    && after_closing_quote_slice(val_candidate, val_len, style)
                        .is_some_and(|tail| tail.trim_start_matches([' ', '\t']).starts_with(':'));
                if !looks_like_nested_key {
                    let raw_val = val_candidate.get(..val_len)?;
                    if raw_val.trim() == MEMORY_REDACTION_SENTINEL {
                        return None;
                    }
                    return (val_len >= 4).then_some((
                        consumed
                            .saturating_add(multiline_ws)
                            .saturating_add(quote_len),
                        val_len,
                    ));
                }
            }
        }
    }

    let val_quote = match remaining.get(consumed..).and_then(detect_value_quote) {
        Some((quote_len, style)) => {
            consumed = consumed.saturating_add(quote_len);
            Some(style)
        }
        None => None,
    };
    let val_start = remaining.get(consumed..)?;

    let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
    let val_len = match val_quote {
        Some(style) => take_quoted_len(val_start, style),
        None if is_auth_header => take_auth_header_value_len(val_start),
        None => take_unquoted_assignment_len(val_start),
    };
    let raw_val = val_start.get(..val_len)?;
    if raw_val.trim() == MEMORY_REDACTION_SENTINEL {
        return None;
    }
    if val_len >= 4 {
        Some((consumed, val_len))
    } else {
        None
    }
}

fn match_yaml_block_scalar(
    full_text: &str,
    key_pos: usize,
    val_pos: usize,
) -> Option<(usize, usize)> {
    let rest = full_text.get(val_pos..)?;
    if !matches!(rest.as_bytes().first(), Some(b'|' | b'>')) {
        return None;
    }
    let header_nl_rel = rest.find('\n')?;
    let header_line = rest.get(..header_nl_rel)?.trim_end_matches('\r');
    let mut header_idx = 1usize;
    let mut saw_chomp = false;
    let mut saw_indent = false;
    while let Some(&byte) = header_line.as_bytes().get(header_idx) {
        if !saw_chomp && matches!(byte, b'-' | b'+') {
            saw_chomp = true;
            header_idx = header_idx.saturating_add(1);
        } else if !saw_indent && matches!(byte, b'1'..=b'9') {
            saw_indent = true;
            header_idx = header_idx.saturating_add(1);
        } else {
            break;
        }
    }
    let header_tail = header_line
        .get(header_idx..)?
        .trim_start_matches([' ', '\t']);
    if !header_tail.is_empty() && !header_tail.starts_with('#') {
        return None;
    }

    let before_key = full_text.get(..key_pos)?;
    let key_line_start = before_key
        .rfind('\n')
        .map_or(0, |nl_idx| nl_idx.saturating_add(1));
    let key_line_indent = full_text
        .get(key_line_start..key_pos)?
        .bytes()
        .take_while(|&byte| matches!(byte, b' ' | b'\t'))
        .count();

    let body_start = val_pos.saturating_add(header_nl_rel).saturating_add(1);
    let mut cursor = body_start;
    let mut first_secret_start: Option<usize> = None;
    let mut block_end = body_start;

    while cursor < full_text.len() {
        let remaining = full_text.get(cursor..)?;
        let line_nl = remaining.find('\n');
        let raw_line_len = line_nl.unwrap_or(remaining.len());
        let line_no_cr = remaining.get(..raw_line_len)?.trim_end_matches('\r');
        let next_cursor = line_nl.map_or(full_text.len(), |nl_idx| {
            cursor.saturating_add(nl_idx).saturating_add(1)
        });

        if line_no_cr.trim().is_empty() {
            cursor = next_cursor;
            continue;
        }

        let line_indent = line_no_cr
            .bytes()
            .take_while(|&byte| matches!(byte, b' ' | b'\t'))
            .count();
        if line_indent <= key_line_indent {
            break;
        }

        if first_secret_start.is_none() {
            first_secret_start = Some(cursor.saturating_add(line_indent));
        }
        block_end = cursor.saturating_add(line_no_cr.len());
        cursor = next_cursor;
    }

    let secret_start = first_secret_start?;
    let secret_slice = full_text.get(secret_start..block_end)?;
    if secret_slice.trim() == MEMORY_REDACTION_SENTINEL || secret_slice.trim().len() < 4 {
        return None;
    }
    Some((
        secret_start.saturating_sub(key_pos),
        block_end.saturating_sub(secret_start),
    ))
}

const fn classify_escaped_quote_run(delim_bs: usize, run_len: usize) -> EscapedQuoteAction {
    match delim_bs {
        1 => {
            if run_len.is_multiple_of(2) {
                EscapedQuoteAction::Close {
                    keep_backslashes: run_len,
                }
            } else if run_len % 4 == 1 {
                EscapedQuoteAction::Close {
                    keep_backslashes: run_len.saturating_sub(1),
                }
            } else {
                EscapedQuoteAction::EscapedInside
            }
        }
        2 => {
            if run_len < 2 {
                EscapedQuoteAction::Close {
                    keep_backslashes: 0,
                }
            } else if run_len % 2 == 1 {
                EscapedQuoteAction::EscapedInside
            } else {
                EscapedQuoteAction::Close {
                    keep_backslashes: run_len.saturating_sub(2),
                }
            }
        }
        _ => {
            if run_len % 8 == 3 {
                EscapedQuoteAction::Close {
                    keep_backslashes: run_len.saturating_sub(3),
                }
            } else if run_len % 8 == 7 {
                EscapedQuoteAction::EscapedInside
            } else if run_len.is_multiple_of(2) {
                EscapedQuoteAction::Close {
                    keep_backslashes: run_len,
                }
            } else {
                EscapedQuoteAction::Close {
                    keep_backslashes: run_len.saturating_sub(1),
                }
            }
        }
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
            QuoteStyle::EscapedDouble(bs_count) => {
                if matches!(byte, b'\r' | b'\n') {
                    return idx;
                }
                if byte == b'"' {
                    return idx;
                }
                if byte == b'\\' {
                    let run_len = bytes
                        .get(idx..)
                        .map_or(0, |tail| tail.iter().take_while(|&&ch| ch == b'\\').count());
                    let after_run = idx.saturating_add(run_len);
                    if bytes.get(after_run) == Some(&b'"') {
                        match classify_escaped_quote_run(bs_count, run_len) {
                            EscapedQuoteAction::Close { keep_backslashes } => {
                                return idx.saturating_add(keep_backslashes);
                            }
                            EscapedQuoteAction::EscapedInside => {
                                idx = after_run.saturating_add(1);
                                continue;
                            }
                        }
                    }
                    idx = after_run;
                    continue;
                }
                idx = idx.saturating_add(1);
            }
            QuoteStyle::Single(q_byte) => {
                if matches!(byte, b'\r' | b'\n') {
                    return idx;
                }
                if byte == b'\\' {
                    idx = advance_escaped_char(text, idx);
                    continue;
                }
                if byte == q_byte {
                    return idx;
                }
                idx = idx.saturating_add(1);
            }
            QuoteStyle::Triple(q_byte) => {
                if byte == b'\\' {
                    if q_byte == b'"' {
                        idx = advance_escaped_char(text, idx);
                        continue;
                    }
                    // For `'''`, treat `\'` as escaped unless followed immediately by closing `'''`.
                    if bytes.get(idx.saturating_add(1)) == Some(&b'\'')
                        && bytes.get(idx.saturating_add(1)..idx.saturating_add(4))
                            != Some(b"'''".as_slice())
                    {
                        idx = advance_escaped_char(text, idx);
                        continue;
                    }
                }
                if bytes.get(idx..idx.saturating_add(3)) == Some(&[q_byte, q_byte, q_byte]) {
                    return idx;
                }
                idx = idx.saturating_add(1);
            }
        }
    }
    // Unterminated quoted secret: redact fail-closed through end of text/line.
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
            if byte == b'\\' {
                idx = advance_escaped_char(text, idx);
                continue;
            }
            idx = idx.saturating_add(1);
            if byte == q_byte {
                in_quote = None;
            }
            continue;
        }
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(MEMORY_REDACTION_SENTINEL))
        {
            idx = idx.saturating_add(MEMORY_REDACTION_SENTINEL.len());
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
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(MEMORY_REDACTION_SENTINEL))
        {
            idx = idx.saturating_add(MEMORY_REDACTION_SENTINEL.len());
            continue;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if byte.is_ascii_whitespace()
            || matches!(
                byte,
                b',' | b';' | b'}' | b']' | b')' | b'"' | b'\'' | b'\\' | b'<' | b'>'
            )
        {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn advance_escaped_char(text: &str, backslash_idx: usize) -> usize {
    let next_idx = backslash_idx.saturating_add(1);
    let Some(rest) = text.get(next_idx..) else {
        return text.len();
    };
    if matches!(rest.as_bytes().first(), Some(b'\r' | b'\n')) {
        return next_idx;
    }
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

fn take_token_len_allowing_sentinel(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(MEMORY_REDACTION_SENTINEL))
        {
            idx = idx.saturating_add(MEMORY_REDACTION_SENTINEL.len());
            continue;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b'+' | b'=') {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    idx
}
