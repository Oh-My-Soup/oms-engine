//! Canonical generic credential and secret pattern scrubber (`CS-55`, `CS-85`).
//!
//! Provides a single zero-regex-backtracking implementation shared across `oms-memory-local`,
//! `oms-runtime` (session notes), and `oms-daemon` (auth broker reason scrubbing) so every
//! persistence and wire boundary catches the exact same superset of secret patterns:
//! - Complete, JSON-escaped, truncated, and spoofed-footer PEM private key blocks.
//! - Sensitive key/value, JSON, multi-level escaped JSON, single-quoted, triple-quoted,
//!   multiline JSON/TOML, YAML block scalar, and HTTP `Authorization`/`Proxy-Authorization`
//!   assignments (sentinel-aware when literal redaction replaced a prefix with `[REDACTED]`).
//! - Standalone and header HTTP `Bearer` and `Basic` credentials (sentinel-aware).
//! - Well-known provider/cloud API token prefixes (`sk-`, `ghp_`, `ghr_`, `github_pat_`,
//!   `glpat-`, `xai-`, `gsk_`, `AIza`, `hf_`, `AKIA`, `ASIA`, etc.).

/// Canonical replacement sentinel inserted wherever sensitive material is scrubbed.
pub const GENERIC_REDACTION_SENTINEL: &str = "[REDACTED]";

/// Minimum suffix length required after a short token prefix (e.g. `sk-abcdefgh` = 3 + 8 = 11).
const MIN_PREFIX_SECRET_SUFFIX_BYTES: usize = 8;

/// Minimum token length required for standalone `Bearer` / `Basic` credential values.
const MIN_AUTH_SCHEME_TOKEN_BYTES: usize = 6;

/// Minimum assignment value length to avoid false positives on short prose like `secret: no`.
const MIN_ASSIGNMENT_VALUE_BYTES: usize = 4;

/// Maximum byte length inspected for a quoted key name (`CS-37`).
const MAX_QUOTED_KEY_BYTES: usize = 128;

/// Maximum escaping depth (`\"` through `\\\\\\\"`) supported for nested escaped JSON strings.
const MAX_ESCAPED_QUOTE_BACKSLASHES: usize = 7;

/// Longest-first well-known provider and cloud credential token prefixes.
const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "github_pat_",
    "sk-proj-",
    "sk-live-",
    "sk-test-",
    "sk-ant-",
    "glpat-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "xai-",
    "gsk_",
    "AIza",
    "AKIA",
    "ASIA",
    "sk-",
    "hf_",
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

#[derive(Clone, Copy)]
enum QuoteStyle {
    Single(u8),
    Triple(u8),
    EscapedDouble(usize),
}

/// Scrub PEM private key blocks, sensitive assignments/headers, `Bearer`/`Basic` credentials,
/// and well-known API/cloud token prefixes from `input`, returning `(scrubbed, replacement_count)`.
pub fn scrub_generic_secret_patterns(input: &str) -> (String, usize) {
    let (after_pem, pem_hits) = redact_pem_private_keys(input);
    let (clean, token_hits) = redact_text_tokens(&after_pem);
    (clean, pem_hits.saturating_add(token_hits))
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
        out.push_str(GENERIC_REDACTION_SENTINEL);
        count = count.saturating_add(1);

        // Require the exact matching `-----END <LABEL>-----` so an attacker cannot spoof early
        // termination with `-----END FAKE-----`, while also matching trailing-space headers and
        // JSON-escaped single-line PEM payloads (`-----BEGIN ...-----\n...\n-----END ...-----`).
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
            // Unterminated or spoofed PEM private key: redact through end of input (fail-closed).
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

fn redact_text_tokens(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut hits = 0usize;
    let bytes = text.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let Some(remaining) = text.get(pos..) else {
            break;
        };
        let prev_byte = pos.checked_sub(1).and_then(|idx| bytes.get(idx).copied());
        let at_word_boundary = prev_byte.is_none_or(|prev| !prev.is_ascii_alphanumeric());

        if let Some((prefix_len, secret_len)) = match_sensitive_assignment(text, pos, prev_byte) {
            if let Some(prefix) = remaining.get(..prefix_len) {
                out.push_str(prefix);
            }
            out.push_str(GENERIC_REDACTION_SENTINEL);
            hits = hits.saturating_add(1);
            pos = pos.saturating_add(prefix_len).saturating_add(secret_len);
            continue;
        }

        if at_word_boundary {
            if let Some((prefix_len, secret_len)) = match_auth_scheme(remaining) {
                if let Some(prefix) = remaining.get(..prefix_len) {
                    out.push_str(prefix);
                }
                out.push_str(GENERIC_REDACTION_SENTINEL);
                hits = hits.saturating_add(1);
                pos = pos.saturating_add(prefix_len).saturating_add(secret_len);
                continue;
            }
        }

        if at_word_boundary {
            if let Some(secret_len) = match_known_secret_prefix(remaining) {
                out.push_str(GENERIC_REDACTION_SENTINEL);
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

fn match_auth_scheme(tail: &str) -> Option<(usize, usize)> {
    for scheme in ["bearer", "basic"] {
        if tail.len() <= scheme.len() {
            continue;
        }
        if !tail
            .get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
        {
            continue;
        }
        let rest = tail.get(scheme.len()..)?;
        let ws_len = rest
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        if ws_len == 0 {
            continue;
        }
        let mut prefix_len = scheme.len().saturating_add(ws_len);
        let quote = detect_value_quote(tail.get(prefix_len..).unwrap_or_default());
        if let Some((open_len, _)) = quote {
            prefix_len = prefix_len.saturating_add(open_len);
        }
        let val_tail = tail.get(prefix_len..)?;
        let token_len = match quote {
            Some((_, style)) => take_quoted_value_len(val_tail, style),
            None => take_unquoted_token_len(val_tail),
        };
        let raw_token = val_tail.get(..token_len)?;
        if raw_token.trim() == GENERIC_REDACTION_SENTINEL {
            return None;
        }
        if token_len >= MIN_AUTH_SCHEME_TOKEN_BYTES {
            return Some((prefix_len, token_len));
        }
    }
    None
}

fn match_known_secret_prefix(text: &str) -> Option<usize> {
    for &prefix in KNOWN_SECRET_PREFIXES {
        if text.starts_with(prefix) {
            let token_len = take_unquoted_token_len(text);
            let min_len = if prefix == "AKIA" || prefix == "ASIA" {
                20
            } else {
                prefix.len().saturating_add(MIN_PREFIX_SECRET_SUFFIX_BYTES)
            };
            if token_len >= min_len {
                return Some(token_len);
            }
        }
    }
    None
}

fn detect_escaped_double_quote(slice: &str) -> Option<usize> {
    let bs_count = slice
        .bytes()
        .take(MAX_ESCAPED_QUOTE_BACKSLASHES.saturating_add(1))
        .take_while(|&byte| byte == b'\\')
        .count();
    if (1..=MAX_ESCAPED_QUOTE_BACKSLASHES).contains(&bs_count)
        && slice.as_bytes().get(bs_count) == Some(&b'"')
    {
        Some(bs_count)
    } else {
        None
    }
}

fn detect_key_quote(slice: &str) -> Option<(usize, QuoteStyle)> {
    if let Some(bs_count) = detect_escaped_double_quote(slice) {
        Some((
            bs_count.saturating_add(1),
            QuoteStyle::EscapedDouble(bs_count),
        ))
    } else if slice.starts_with('"') {
        Some((1, QuoteStyle::Single(b'"')))
    } else if slice.starts_with('\'') {
        Some((1, QuoteStyle::Single(b'\'')))
    } else {
        None
    }
}

fn detect_value_quote(slice: &str) -> Option<(usize, QuoteStyle)> {
    if slice.starts_with("\"\"\"") {
        Some((3, QuoteStyle::Triple(b'"')))
    } else if slice.starts_with("'''") {
        Some((3, QuoteStyle::Triple(b'\'')))
    } else if let Some(bs_count) = detect_escaped_double_quote(slice) {
        Some((
            bs_count.saturating_add(1),
            QuoteStyle::EscapedDouble(bs_count),
        ))
    } else if slice.starts_with('"') {
        Some((1, QuoteStyle::Single(b'"')))
    } else if slice.starts_with('\'') {
        Some((1, QuoteStyle::Single(b'\'')))
    } else {
        None
    }
}

fn has_exact_escaped_double_close(slice: &str, bs_count: usize) -> bool {
    let bytes = slice.as_bytes();
    bytes.len() > bs_count
        && bytes
            .get(..bs_count)
            .is_some_and(|prefix| prefix.iter().all(|&byte| byte == b'\\'))
        && bytes.get(bs_count) == Some(&b'"')
}

fn after_closing_quote_slice(val_start: &str, val_len: usize, style: QuoteStyle) -> Option<&str> {
    let close_len = match style {
        QuoteStyle::Single(_) => 1,
        QuoteStyle::Triple(_) => 3,
        QuoteStyle::EscapedDouble(bs_count) => bs_count.saturating_add(1),
    };
    val_start.get(val_len.saturating_add(close_len)..)
}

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
                    if !has_exact_escaped_double_close(remaining.get(close_pos..)?, bs_count) {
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
    let ws1 = after_key
        .bytes()
        .take_while(|&byte| matches!(byte, b' ' | b'\t'))
        .count();
    consumed = consumed.saturating_add(ws1);

    let sep = remaining.as_bytes().get(consumed).copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    consumed = consumed.saturating_add(1);

    let same_line_ws = remaining
        .get(consumed..)?
        .bytes()
        .take_while(|&byte| matches!(byte, b' ' | b'\t'))
        .count();
    consumed = consumed.saturating_add(same_line_ws);

    let key_indent = line_indent_before(full_text, pos);
    if sep == b':' {
        if let Some((block_start, block_end)) =
            match_yaml_block_scalar(remaining, consumed, key_indent)
        {
            let block_slice = remaining.get(block_start..block_end)?;
            if block_slice.trim() == GENERIC_REDACTION_SENTINEL {
                return None;
            }
            if block_slice.trim().len() >= MIN_ASSIGNMENT_VALUE_BYTES {
                return Some((block_start, block_end.saturating_sub(block_start)));
            }
            return None;
        }
    }

    // Multiline JSON / TOML quoted value (`"api_key":\n  "secret"` or `api_key =\n  """..."""`)
    // or indented YAML scalar on the next line.
    let after_same_line = remaining.get(consumed..)?;
    let multiline_ws = after_same_line
        .bytes()
        .take_while(|&byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    if multiline_ws > 0 {
        if let Some(after_nl) = after_same_line.get(multiline_ws..) {
            if let Some((quote_len, style)) = detect_value_quote(after_nl) {
                let val_candidate = after_nl.get(quote_len..)?;
                let val_len = take_quoted_value_len(val_candidate, style);
                let looks_like_nested_key = key_quote.is_none()
                    && after_closing_quote_slice(val_candidate, val_len, style)
                        .is_some_and(|tail| tail.trim_start_matches([' ', '\t']).starts_with(':'));
                if !looks_like_nested_key {
                    let raw_val = val_candidate.get(..val_len)?;
                    if raw_val.trim() == GENERIC_REDACTION_SENTINEL {
                        return None;
                    }
                    return (val_len >= MIN_ASSIGNMENT_VALUE_BYTES).then_some((
                        consumed
                            .saturating_add(multiline_ws)
                            .saturating_add(quote_len),
                        val_len,
                    ));
                }
            }
        }
        // Check single-newline indented YAML unquoted scalar (`password:\n  secretvalue`).
        if sep == b':' {
            if let Some(after_single_nl) = skip_single_newline(after_same_line) {
                let next_start = consumed.saturating_add(after_single_nl);
                let next_indent = remaining
                    .get(next_start..)?
                    .bytes()
                    .take_while(|&byte| matches!(byte, b' ' | b'\t'))
                    .count();
                let val_start = next_start.saturating_add(next_indent);
                let val_tail = remaining.get(val_start..)?;
                if next_indent > key_indent && !looks_like_yaml_mapping_line(val_tail) {
                    let is_auth_header =
                        matches!(matched_key, "authorization" | "proxy-authorization");
                    let val_len = if is_auth_header {
                        take_auth_header_value_len(val_tail)
                    } else {
                        take_unquoted_assignment_len(val_tail)
                    };
                    let val_slice = val_tail.get(..val_len)?;
                    if val_slice.trim() != GENERIC_REDACTION_SENTINEL
                        && val_len >= MIN_ASSIGNMENT_VALUE_BYTES
                    {
                        return Some((val_start, val_len));
                    }
                }
            }
        }
        return None;
    }

    let val_quote = detect_value_quote(remaining.get(consumed..)?);
    if let Some((open_len, _)) = val_quote {
        consumed = consumed.saturating_add(open_len);
    }
    let val_start = consumed;
    let val_tail = remaining.get(val_start..)?;

    let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
    let val_len = match val_quote {
        Some((_, style)) => take_quoted_value_len(val_tail, style),
        None if is_auth_header => take_auth_header_value_len(val_tail),
        None => take_unquoted_assignment_len(val_tail),
    };
    let val_slice = val_tail.get(..val_len)?;
    if val_slice.trim() == GENERIC_REDACTION_SENTINEL {
        return None;
    }
    if val_len >= MIN_ASSIGNMENT_VALUE_BYTES {
        Some((val_start, val_len))
    } else {
        None
    }
}

fn take_quoted_value_len(text: &str, style: QuoteStyle) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if matches!(byte, b'\n' | b'\r') && !matches!(style, QuoteStyle::Triple(_)) {
            return text.get(..idx).map_or(0, |slice| slice.trim_end().len());
        }
        match style {
            QuoteStyle::Triple(q_byte) => {
                if byte == b'\\' {
                    if q_byte == b'"' {
                        idx = advance_escaped_char(text, idx);
                        continue;
                    }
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
            QuoteStyle::EscapedDouble(bs_count) => {
                if byte == b'"' {
                    return idx;
                }
                if byte == b'\\' {
                    let run = bytes.get(idx..).map_or(0, |slice| {
                        slice.iter().take_while(|&&ch| ch == b'\\').count()
                    });
                    if bytes.get(idx.saturating_add(run)) == Some(&b'"') {
                        if let Some(stop_at) = escaped_double_quote_stop(idx, run, bs_count) {
                            return stop_at;
                        }
                        idx = idx.saturating_add(run).saturating_add(1);
                        continue;
                    }
                    idx = advance_escaped_char(text, idx);
                    continue;
                }
                idx = idx.saturating_add(1);
            }
            QuoteStyle::Single(q_byte) => {
                if byte == b'\\' {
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
    text.trim_end_matches(['\r', '\n']).len()
}

fn escaped_double_quote_stop(idx: usize, run: usize, bs_count: usize) -> Option<usize> {
    if run < bs_count {
        return Some(idx.saturating_add(run));
    }
    if run == bs_count {
        return Some(idx);
    }
    if bs_count.checked_add(1).is_some_and(usize::is_power_of_two) {
        let stride = bs_count.saturating_add(1).saturating_mul(2);
        let rem = run.checked_rem(stride).unwrap_or(0);
        if rem == bs_count {
            return Some(idx.saturating_add(run.saturating_sub(bs_count)));
        }
        if rem == bs_count.saturating_mul(2).saturating_add(1) {
            return None;
        }
        return Some(idx.saturating_add(run));
    }
    if run.checked_rem(2) == Some(1) {
        None
    } else {
        Some(idx.saturating_add(run.saturating_sub(bs_count)))
    }
}

fn line_indent_before(input: &str, idx: usize) -> usize {
    let prefix = input.get(..idx).unwrap_or_default();
    let line_start = prefix.rfind('\n').map_or(0, |pos| pos.saturating_add(1));
    input
        .get(line_start..idx)
        .unwrap_or_default()
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count()
}

fn skip_single_newline(slice: &str) -> Option<usize> {
    if slice.starts_with("\r\n") {
        Some(2)
    } else if slice.starts_with('\n') {
        Some(1)
    } else {
        None
    }
}

fn looks_like_yaml_mapping_line(slice: &str) -> bool {
    let line_end = slice.find(['\n', '\r']).unwrap_or(slice.len());
    let line = slice.get(..line_end).unwrap_or_default();
    let key_len = line
        .bytes()
        .take_while(|&byte| is_quoted_key_byte(byte))
        .count();
    if key_len == 0 {
        return false;
    }
    let after_key = line.get(key_len..).unwrap_or_default();
    after_key.starts_with(": ") || after_key == ":" || after_key.starts_with(":\t")
}

fn match_yaml_block_scalar(tail: &str, start: usize, key_indent: usize) -> Option<(usize, usize)> {
    let rest = tail.get(start..)?;
    let first = rest.as_bytes().first().copied()?;
    if first != b'|' && first != b'>' {
        return None;
    }
    let line_end = rest.find(['\n', '\r']).unwrap_or(rest.len());
    let header_rest = rest.get(1..line_end)?;
    let header_before_comment = header_rest.split('#').next().unwrap_or_default().trim();
    if !header_before_comment
        .bytes()
        .all(|byte| matches!(byte, b'-' | b'+' | b'1'..=b'9'))
    {
        return None;
    }
    let nl_len = skip_single_newline(rest.get(line_end..)?)?;
    let mut scan = start.saturating_add(line_end).saturating_add(nl_len);
    let mut block_start: Option<usize> = None;
    let mut block_end: Option<usize> = None;

    while scan < tail.len() {
        let line_slice = tail.get(scan..)?;
        let rel_end = line_slice.find(['\n', '\r']).unwrap_or(line_slice.len());
        let line = line_slice.get(..rel_end)?;
        let indent = line
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        let trimmed = line.get(indent..).unwrap_or_default().trim_end();
        if !trimmed.is_empty() {
            if indent <= key_indent {
                break;
            }
            if block_start.is_none() {
                block_start = Some(scan.saturating_add(indent));
            }
            block_end = Some(scan.saturating_add(indent).saturating_add(trimmed.len()));
        }
        let next_nl =
            skip_single_newline(line_slice.get(rel_end..).unwrap_or_default()).unwrap_or(0);
        if next_nl == 0 {
            break;
        }
        scan = scan.saturating_add(rel_end).saturating_add(next_nl);
    }

    match (block_start, block_end) {
        (Some(start_pos), Some(end_pos)) if end_pos > start_pos => Some((start_pos, end_pos)),
        _ => None,
    }
}

fn take_unquoted_token_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(GENERIC_REDACTION_SENTINEL))
        {
            idx = idx.saturating_add(GENERIC_REDACTION_SENTINEL.len());
            continue;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if !is_token_byte(byte) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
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
            .is_some_and(|rest| rest.starts_with(GENERIC_REDACTION_SENTINEL))
        {
            idx = idx.saturating_add(GENERIC_REDACTION_SENTINEL.len());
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
            .is_some_and(|rest| rest.starts_with(GENERIC_REDACTION_SENTINEL))
        {
            idx = idx.saturating_add(GENERIC_REDACTION_SENTINEL.len());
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

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_scrubber_catches_ghr_standalone_basic_short_sk_and_sentinel_prefixed_headers() {
        let samples = [
            ("refresh ghr_1234567890ab leaked", &["ghr_1234567890ab"][..]),
            (
                "credential Basic dXNlcjpwYXNzMTIz in log",
                &["dXNlcjpwYXNzMTIz"][..],
            ),
            ("short key sk-abcdefgh in note", &["sk-abcdefgh"][..]),
            (
                "Authorization: Bearer [REDACTED]_REAL_NEW_JWT; retry later",
                &["REAL_NEW_JWT"][..],
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261225/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef0123456789deadbeef",
                &["AKIAIOSFODNN7EXAMPLE", "abcdef0123456789deadbeef"][..],
            ),
            ("Bearer [REDACTED]_REAL_NEW_JWT", &["REAL_NEW_JWT"][..]),
            (
                r#"{"dpop_private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKcw"}"#,
                &["MIIEvAIBADAN", "PRIVATE KEY-----"][..],
            ),
            (
                r#"upstream: "{\"refresh_token\":\"rt-rotated-secret-999\",\"client_secret\":\"cs-secret-888\"}""#,
                &["rt-rotated-secret-999", "cs-secret-888"][..],
            ),
            (
                "password: |-\n  super-secret-yaml-line\nnext: ok",
                &["super-secret-yaml-line"][..],
            ),
        ];

        for (input, forbidden) in samples {
            let (scrubbed, hits) = scrub_generic_secret_patterns(input);
            assert!(hits >= 1, "expected redaction hit for `{input}`");
            for secret in forbidden {
                assert!(
                    !scrubbed.contains(secret),
                    "secret `{secret}` leaked in `{scrubbed}` (from `{input}`)"
                );
            }
        }

        // Already-redacted sentinels are idempotent and do not recount.
        let (again, hits) = scrub_generic_secret_patterns("Authorization: [REDACTED]");
        assert_eq!(again, "Authorization: [REDACTED]");
        assert_eq!(hits, 0);
        let (again_bearer, bearer_hits) = scrub_generic_secret_patterns("Bearer [REDACTED]");
        assert_eq!(again_bearer, "Bearer [REDACTED]");
        assert_eq!(bearer_hits, 0);
    }
}
