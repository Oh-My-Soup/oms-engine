//! Wire redaction and error/cooldown reason scrubbing for [`super::AuthBrokerService`]
//! (`R1`, RFC-0001 §3.2, `CS-55`).

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use super::StoredCredential;

/// Maximum byte length of sanitized cooldown/error reasons stored or returned over IPC (`CS-37`).
const MAX_AUTH_REASON_BYTES: usize = 256;

/// Minimum length of a stored secret literal scrubbed verbatim from error/cooldown strings.
const MIN_EXACT_LITERAL_SCRUB_LEN: usize = 4;

/// Minimum length of an individual PEM body line scrubbed when a private key is truncated.
const MIN_PEM_BODY_LINE_SCRUB_LEN: usize = 12;

const REDACTED_MARKER: &str = "[REDACTED]";
const MAX_ESCAPED_QUOTE_BACKSLASHES: usize = 7;
const MAX_QUOTED_KEY_BYTES: usize = 128;

/// Canonical sensitive field names strictly stripped by [`redact_for_wire`].
const FORBIDDEN_WIRE_KEYS: &[&str] = &[
    "refresh_token",
    "refreshtoken",
    "client_secret",
    "clientsecret",
    "dpop_private_key",
    "dpopprivatekey",
];

const SENSITIVE_REASON_KEYS: &[&str] = &[
    "proxy-authorization",
    "dpop_private_key",
    "dpop-private-key",
    "dpopprivatekey",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "access_token",
    "access-token",
    "accesstoken",
    "client_secret",
    "client-secret",
    "clientsecret",
    "authorization",
    "api_key",
    "api-key",
    "apikey",
    "password",
    "secret",
    "token",
];

static GENERIC_SECRET_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let patterns = [
        // Complete PEM private key blocks (raw or JSON-escaped).
        r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        // Truncated or unterminated PEM private key blocks (raw or JSON-escaped `\\n`).
        r#"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[^"'}\\]|\\[^"])*"#,
        r"\b(?:sk-[A-Za-z0-9_\-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|(?:AKIA|ASIA)[0-9A-Z]{16})\b",
    ];
    patterns
        .into_iter()
        .filter_map(|pat| Regex::new(pat).ok())
        .collect()
});

#[derive(Clone, Copy)]
enum QuoteStyle {
    Single(u8),
    EscapedDouble(usize),
}

fn is_forbidden_wire_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    FORBIDDEN_WIRE_KEYS
        .iter()
        .any(|&forbidden| lower == forbidden)
}

/// Recursively scrub `refresh_token`, `client_secret`, and `dpop_private_key` (in `snake_case`
/// or camelCase) from ANY JSON value before wire serialization (`R1`, RFC §3.2).
pub fn redact_for_wire(raw: &Value) -> Value {
    match raw {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => raw.clone(),
        Value::Array(items) => Value::Array(items.iter().map(redact_for_wire).collect()),
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (key, value) in map {
                if is_forbidden_wire_key(key) {
                    continue;
                }
                clean.insert(key.clone(), redact_for_wire(value));
            }
            Value::Object(clean)
        }
    }
}

fn collect_forbidden_json_strings<'a>(
    value: &'a Value,
    inside_forbidden: bool,
    out: &mut Vec<&'a str>,
) {
    match value {
        Value::String(text) if inside_forbidden && text.len() >= MIN_EXACT_LITERAL_SCRUB_LEN => {
            out.push(text.as_str());
        }
        Value::Array(items) => {
            for item in items {
                collect_forbidden_json_strings(item, inside_forbidden, out);
            }
        }
        Value::Object(map) => {
            for (key, val) in map {
                collect_forbidden_json_strings(
                    val,
                    inside_forbidden || is_forbidden_wire_key(key),
                    out,
                );
            }
        }
        _ => {}
    }
}

fn push_literal_variants(literal: &str, out: &mut Vec<String>) {
    if literal.len() < MIN_EXACT_LITERAL_SCRUB_LEN {
        return;
    }
    out.push(literal.to_owned());
    if let Ok(encoded) = serde_json::to_string(literal) {
        if let Some(inner) = encoded
            .strip_prefix('"')
            .and_then(|slice| slice.strip_suffix('"'))
        {
            if inner != literal && inner.len() >= MIN_EXACT_LITERAL_SCRUB_LEN {
                out.push(inner.to_owned());
                if let Ok(double_encoded) = serde_json::to_string(inner) {
                    if let Some(double_inner) = double_encoded
                        .strip_prefix('"')
                        .and_then(|slice| slice.strip_suffix('"'))
                    {
                        if double_inner != inner
                            && double_inner.len() >= MIN_EXACT_LITERAL_SCRUB_LEN
                        {
                            out.push(double_inner.to_owned());
                        }
                    }
                }
            }
        }
    }
    // Scrub individual base64 body lines of PEM private keys so truncated error excerpts cannot
    // leak partial private-key material even if the BEGIN header was clipped or escaped.
    if literal.contains("PRIVATE KEY") {
        for line in literal.lines() {
            let trimmed = line.trim();
            if trimmed.len() >= MIN_PEM_BODY_LINE_SCRUB_LEN
                && !trimmed.starts_with("-----")
                && !trimmed.ends_with("-----")
            {
                out.push(trimmed.to_owned());
            }
        }
    }
}

pub(super) fn sanitize_auth_reason(raw: &str, cred: &StoredCredential) -> String {
    let mut scrubbed = raw.to_owned();

    // 1. Scrub exact known secret literals (raw, JSON-escaped, double-escaped, and PEM body lines),
    //    longest first so shorter substrings do not leave prefix/suffix fragments behind.
    let mut raw_literals: Vec<&str> = Vec::new();
    for field in [
        cred.refresh_token.as_deref(),
        cred.client_secret.as_deref(),
        cred.dpop_private_key.as_deref(),
        cred.access_token.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if field.len() >= MIN_EXACT_LITERAL_SCRUB_LEN {
            raw_literals.push(field);
        }
    }
    collect_forbidden_json_strings(&cred.metadata, false, &mut raw_literals);
    let mut variants: Vec<String> = Vec::with_capacity(raw_literals.len().saturating_mul(2));
    for literal in raw_literals {
        push_literal_variants(literal, &mut variants);
    }
    variants.sort_by_key(|literal| std::cmp::Reverse(literal.len()));
    variants.dedup();
    for literal in variants {
        if scrubbed.contains(&literal) {
            scrubbed = scrubbed.replace(&literal, REDACTED_MARKER);
        }
    }

    // 2. Scrub generic secret/PEM/token patterns and sensitive key=value / JSON / escaped-JSON /
    //    single-quoted payloads so upstream error echoes cannot leak secrets.
    for regex in GENERIC_SECRET_PATTERNS.iter() {
        scrubbed = regex.replace_all(&scrubbed, REDACTED_MARKER).into_owned();
    }
    scrubbed = scrub_sensitive_assignments(&scrubbed);

    // 3. Collapse control characters and bound length (CS-37).
    let normalized: String = scrubbed
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = normalized.trim();
    if trimmed.len() <= MAX_AUTH_REASON_BYTES {
        return trimmed.to_owned();
    }
    let cut = trimmed.floor_char_boundary(MAX_AUTH_REASON_BYTES);
    trimmed.get(..cut).unwrap_or_default().to_owned()
}

fn scrub_sensitive_assignments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let Some(tail) = input.get(idx..) else {
            break;
        };
        if let Some((prefix_len, total_len)) = match_sensitive_assignment(input, idx) {
            if let Some(prefix) = tail.get(..prefix_len) {
                out.push_str(prefix);
            }
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(total_len);
            continue;
        }
        if let Some((prefix_len, total_len)) = match_auth_scheme(input, idx) {
            if let Some(prefix) = tail.get(..prefix_len) {
                out.push_str(prefix);
            }
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(total_len);
            continue;
        }
        if let Some(ch) = tail.chars().next() {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn match_auth_scheme(input: &str, idx: usize) -> Option<(usize, usize)> {
    if idx > 0 {
        let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
        if prev.is_ascii_alphanumeric() {
            return None;
        }
    }
    let tail = input.get(idx..)?;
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
        let mut token_start = scheme.len().saturating_add(ws_len);
        let quote = detect_quote(tail.get(token_start..).unwrap_or_default());
        if let Some((_, open_len)) = quote {
            token_start = token_start.saturating_add(open_len);
        }
        let token_tail = tail.get(token_start..)?;
        let token_len = match quote {
            Some((style, _)) => take_quoted_value_len(token_tail, style),
            None => take_unquoted_token_len(token_tail),
        };
        let token_slice = token_tail.get(..token_len)?;
        if token_slice == REDACTED_MARKER {
            return None;
        }
        if token_len >= 6 {
            return Some((token_start, token_start.saturating_add(token_len)));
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

fn detect_quote(slice: &str) -> Option<(QuoteStyle, usize)> {
    if let Some(bs_count) = detect_escaped_double_quote(slice) {
        return Some((
            QuoteStyle::EscapedDouble(bs_count),
            bs_count.saturating_add(1),
        ));
    }
    if slice.starts_with('"') {
        return Some((QuoteStyle::Single(b'"'), 1));
    }
    if slice.starts_with('\'') {
        return Some((QuoteStyle::Single(b'\''), 1));
    }
    None
}

fn has_exact_escaped_double_close(slice: &str, bs_count: usize) -> bool {
    let bytes = slice.as_bytes();
    bytes.len() > bs_count
        && bytes
            .get(..bs_count)
            .is_some_and(|prefix| prefix.iter().all(|&byte| byte == b'\\'))
        && bytes.get(bs_count) == Some(&b'"')
}

const fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn match_sensitive_assignment(input: &str, idx: usize) -> Option<(usize, usize)> {
    let tail = input.get(idx..)?;
    let key_quote = detect_quote(tail);
    let quote_offset = key_quote.map_or(0, |(_, open_len)| open_len);
    let after_quote = tail.get(quote_offset..)?;

    let (matched_key, mut cursor) = if let Some((style, _)) = key_quote {
        let key_len = after_quote
            .bytes()
            .take(MAX_QUOTED_KEY_BYTES.saturating_add(1))
            .take_while(|&byte| is_key_byte(byte))
            .count();
        if key_len == 0 || key_len > MAX_QUOTED_KEY_BYTES {
            return None;
        }
        let raw_key = after_quote.get(..key_len)?;
        let &matched = SENSITIVE_REASON_KEYS
            .iter()
            .find(|&&key| raw_key.eq_ignore_ascii_case(key))?;
        let close_pos = quote_offset.saturating_add(key_len);
        let after_close = match style {
            QuoteStyle::EscapedDouble(bs_count) => {
                if !has_exact_escaped_double_close(tail.get(close_pos..)?, bs_count) {
                    return None;
                }
                close_pos.saturating_add(bs_count).saturating_add(1)
            }
            QuoteStyle::Single(q_byte) => {
                if tail.as_bytes().get(close_pos).copied() != Some(q_byte) {
                    return None;
                }
                close_pos.saturating_add(1)
            }
        };
        (matched, after_close)
    } else {
        if idx > 0 {
            let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
            if is_key_byte(prev) {
                return None;
            }
        }
        let mut found = None;
        for &key in SENSITIVE_REASON_KEYS {
            if after_quote.len() < key.len() {
                continue;
            }
            if after_quote
                .get(..key.len())
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(key))
                && !after_quote
                    .as_bytes()
                    .get(key.len())
                    .copied()
                    .is_some_and(is_key_byte)
            {
                found = Some((key, key.len()));
                break;
            }
        }
        found?
    };

    let ws1 = tail
        .get(cursor..)?
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    cursor = cursor.saturating_add(ws1);
    let sep = tail.as_bytes().get(cursor).copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    cursor = cursor.saturating_add(1);
    let ws2 = tail
        .get(cursor..)?
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    cursor = cursor.saturating_add(ws2);

    let val_quote = detect_quote(tail.get(cursor..)?);
    if let Some((_, open_len)) = val_quote {
        cursor = cursor.saturating_add(open_len);
    }
    let val_start = cursor;
    let val_tail = tail.get(val_start..)?;
    let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
    let val_len = match val_quote {
        Some((style, _)) => take_quoted_value_len(val_tail, style),
        None if is_auth_header => take_auth_header_value_len(val_tail),
        None => take_unquoted_value_len(val_tail),
    };
    let val_slice = val_tail.get(..val_len)?;
    if val_len == 0 || val_slice.trim() == REDACTED_MARKER {
        return None;
    }
    Some((val_start, val_start.saturating_add(val_len)))
}

fn take_quoted_value_len(text: &str, style: QuoteStyle) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        match style {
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
    text.len()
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
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
            continue;
        }
        if matches!(byte, b'}' | b']' | b',' | b';') {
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

fn take_unquoted_token_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
            continue;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if !(byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'/' | b'='))
        {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn take_unquoted_value_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
            continue;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if byte.is_ascii_whitespace()
            || matches!(
                byte,
                b',' | b';' | b'}' | b']' | b')' | b'"' | b'\'' | b'\\'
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
    match rest.chars().next() {
        Some(ch) => next_idx.saturating_add(ch.len_utf8()),
        None => text.len(),
    }
}
