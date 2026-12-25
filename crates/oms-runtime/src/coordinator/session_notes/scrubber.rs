//! Generic credential/secret pattern scrubbing for compaction-surviving session notes (`CS-55`).

pub(super) const REDACTED_MARKER: &str = "[REDACTED]";

#[derive(Clone, Copy)]
enum QuoteStyle {
    Single(u8),
    Triple(u8),
    EscapedDouble(usize),
}

const MAX_QUOTED_KEY_BYTES: usize = 128;
const MAX_ESCAPED_QUOTE_BACKSLASHES: usize = 7;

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

/// Zero-dependency generic secret pattern scrubber for notes (`CS-55`):
/// scrubs PEM private key blocks, HTTP `Bearer`/`Basic` credentials, key=value, YAML block
/// scalars, triple-quoted strings, and single/multi-escaped JSON secret assignments, plus
/// well-known API/cloud token prefixes.
pub(super) fn scrub_generic_secret_patterns(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let Some(tail) = input.get(idx..) else {
            break;
        };

        if let Some(consumed) = match_pem_block(tail) {
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(consumed);
            continue;
        }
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
        if let Some(consumed) = match_known_token_prefix(input, idx) {
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(consumed);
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

fn match_pem_block(tail: &str) -> Option<usize> {
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const DASHES: &str = "-----";

    let after_begin = tail.strip_prefix(BEGIN_PREFIX)?;
    let line_limit = after_begin.find(['\n', '\r']).unwrap_or(after_begin.len());
    let header_segment = after_begin.get(..line_limit)?;
    let close_rel = header_segment.find(DASHES)?;
    let label = header_segment.get(..close_rel)?.trim();
    if !is_private_key_pem_label(label) {
        return None;
    }

    let header_len = BEGIN_PREFIX
        .len()
        .saturating_add(close_rel)
        .saturating_add(DASHES.len());
    let body_tail = tail.get(header_len..)?;
    let end_marker = format!("-----END {label}-----");
    if let Some(end_rel) = body_tail.find(&end_marker) {
        Some(
            header_len
                .saturating_add(end_rel)
                .saturating_add(end_marker.len()),
        )
    } else {
        // Unterminated or spoofed PEM private key block: redact through end of input (fail-closed).
        Some(tail.len())
    }
}

fn is_private_key_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label.contains("PRIVATE KEY")
        && label.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(byte, b' ' | b'-')
        })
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
        let head = tail.get(..scheme.len())?;
        if !head.eq_ignore_ascii_case(scheme) {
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
        let quote = detect_opening_quote(tail.get(token_start..).unwrap_or_default());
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

fn match_known_token_prefix(input: &str, idx: usize) -> Option<usize> {
    if idx > 0 {
        let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
        if prev.is_ascii_alphanumeric() {
            return None;
        }
    }
    let tail = input.get(idx..)?;
    let prefixes: &[(&str, usize)] = &[
        ("github_pat_", 20),
        ("ghp_", 16),
        ("gho_", 16),
        ("ghu_", 16),
        ("ghs_", 16),
        ("ghr_", 16),
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("sk-live-", 16),
        ("sk-test-", 16),
        ("sk-", 16),
        ("glpat-", 16),
        ("xai-", 16),
        ("gsk_", 16),
        ("AIza", 16),
        ("hf_", 16),
        ("AKIA", 20),
        ("ASIA", 20),
    ];
    for &(prefix, min_len) in prefixes {
        if tail.starts_with(prefix) {
            let len = tail.bytes().take_while(|&byte| is_token_byte(byte)).count();
            if len >= min_len {
                return Some(len);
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

fn detect_opening_quote(slice: &str) -> Option<(QuoteStyle, usize)> {
    if let Some(bs_count) = detect_escaped_double_quote(slice) {
        return Some((
            QuoteStyle::EscapedDouble(bs_count),
            bs_count.saturating_add(1),
        ));
    }
    if slice.starts_with("\"\"\"") {
        return Some((QuoteStyle::Triple(b'"'), 3));
    }
    if slice.starts_with("'''") {
        return Some((QuoteStyle::Triple(b'\''), 3));
    }
    if slice.starts_with('"') {
        return Some((QuoteStyle::Single(b'"'), 1));
    }
    if slice.starts_with('\'') {
        return Some((QuoteStyle::Single(b'\''), 1));
    }
    None
}

fn detect_key_quote(slice: &str) -> Option<(QuoteStyle, usize)> {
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

fn match_sensitive_assignment(input: &str, idx: usize) -> Option<(usize, usize)> {
    let tail = input.get(idx..)?;
    let key_quote = detect_key_quote(tail);

    let quote_offset = key_quote.map_or(0, |(_, open_len)| open_len);
    let after_quote = tail.get(quote_offset..)?;

    let (matched_key, mut cursor) =
        if let Some((style, _)) = key_quote {
            let key_len = after_quote
                .bytes()
                .take(MAX_QUOTED_KEY_BYTES.saturating_add(1))
                .take_while(|&byte| is_quoted_key_byte(byte))
                .count();
            if key_len == 0 || key_len > MAX_QUOTED_KEY_BYTES {
                return None;
            }
            let raw_key = after_quote.get(..key_len)?;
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
                QuoteStyle::Triple(_) => return None,
            };
            let matched = match_sensitive_key_suffix(raw_key)?;
            (matched, after_close)
        } else {
            let first_key_byte = after_quote.as_bytes().first().copied()?;
            if idx > 0 {
                let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
                let second = after_quote.as_bytes().get(1).copied();
                if !is_sensitive_prefix_boundary(prev, first_key_byte, second) {
                    return None;
                }
            }
            let mut found = None;
            for &key in SENSITIVE_ASSIGNMENT_KEYS {
                if after_quote.len() < key.len() {
                    continue;
                }
                let Some(candidate) = after_quote.get(..key.len()) else {
                    continue;
                };
                if !candidate.eq_ignore_ascii_case(key) {
                    continue;
                }
                if tail.as_bytes().get(key.len()).is_some_and(|next| {
                    next.is_ascii_alphanumeric() || *next == b'_' || *next == b'-'
                }) {
                    continue;
                }
                found = Some((key, key.len()));
                break;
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

    let key_indent = line_indent_before(input, idx);
    if sep == b':' {
        if let Some((block_start, block_end)) = match_yaml_block_scalar(tail, cursor, key_indent) {
            let block_slice = tail.get(block_start..block_end)?;
            if block_slice.trim() == REDACTED_MARKER {
                return None;
            }
            if block_slice.trim().len() >= 4 {
                return Some((block_start, block_end));
            }
            return None;
        }
    }

    let mut crossed_newline = false;
    let mut next_line_indent = 0usize;
    if let Some(after_nl) = skip_single_newline(tail.get(cursor..)?) {
        crossed_newline = true;
        cursor = cursor.saturating_add(after_nl);
        next_line_indent = tail
            .get(cursor..)?
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        cursor = cursor.saturating_add(next_line_indent);
    }

    let val_quote = detect_opening_quote(tail.get(cursor..)?);
    if let Some((_, open_len)) = val_quote {
        cursor = cursor.saturating_add(open_len);
    } else if crossed_newline
        && (sep != b':'
            || next_line_indent <= key_indent
            || looks_like_yaml_mapping_line(tail.get(cursor..)?))
    {
        return None;
    }
    let val_start = cursor;
    let val_tail = tail.get(val_start..)?;

    let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
    let val_len = match val_quote {
        Some((style, _)) => take_quoted_value_len(val_tail, style),
        None if is_auth_header => take_auth_header_value_len(val_tail),
        None => take_unquoted_assignment_len(val_tail),
    };
    let val_slice = val_tail.get(..val_len)?;
    if val_slice.trim() == REDACTED_MARKER {
        return None;
    }
    if val_len >= 4 {
        Some((val_start, val_start.saturating_add(val_len)))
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
                    idx = advance_escaped_char(text, idx);
                    continue;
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
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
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
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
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
    match rest.chars().next() {
        Some(ch) => next_idx.saturating_add(ch.len_utf8()),
        None => text.len(),
    }
}

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}
