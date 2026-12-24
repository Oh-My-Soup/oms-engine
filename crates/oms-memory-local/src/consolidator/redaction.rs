//! Secret redaction for consolidated memory files (`CS-55`, `CS-56`).
//!
//! Ensures credentials, API keys, bearer tokens, private keys, and caller-registered literals
//! never land in `MEMORY.md`, `learned.md`, or persisted rollout summaries.

/// Replacement sentinel written whenever sensitive material is scrubbed from memory output.
pub const MEMORY_REDACTION_SENTINEL: &str = "[REDACTED]";

/// Deterministic, zero-regex-backtracking secret redactor for memory text (`CS-55`).
#[derive(Debug, Clone, Default)]
pub struct MemorySecretRedactor {
    extra_literals: Vec<String>,
}

impl MemorySecretRedactor {
    /// Construct a redactor with built-in token/PEM/assignment patterns and optional extra literals.
    pub fn new(extra_literals: Vec<String>) -> Self {
        let mut filtered: Vec<String> = extra_literals
            .into_iter()
            .filter(|literal| literal.len() >= 4)
            .collect();
        filtered.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
        filtered.dedup();
        Self {
            extra_literals: filtered,
        }
    }

    /// Scrub sensitive tokens, PEM private keys, key-value secrets, and registered literals from
    /// `input`, returning `(redacted_text, redaction_count)`.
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

        // 2. PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` .. `-----END ... PRIVATE KEY-----`).
        let (after_pem, pem_hits) = redact_pem_private_keys(&working);
        working = after_pem;
        redactions = redactions.saturating_add(pem_hits);

        // 3. Line-by-line Bearer tokens, known API key prefixes, and `secret/token/password` assignments.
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
    const PRIVATE_KEY_SUFFIX: &str = "PRIVATE KEY-----";
    const END_MARKER: &str = "-----END ";

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut count = 0usize;

    while let Some(begin_pos) = rest.find(BEGIN_MARKER) {
        let before = rest.get(..begin_pos).unwrap_or_default();
        let from_begin = rest.get(begin_pos..).unwrap_or_default();
        let header_end = from_begin.find('\n').unwrap_or(from_begin.len());
        let header_line = from_begin.get(..header_end).unwrap_or_default();

        if !header_line.contains(PRIVATE_KEY_SUFFIX) {
            out.push_str(before);
            out.push_str(BEGIN_MARKER);
            rest = from_begin.get(BEGIN_MARKER.len()..).unwrap_or_default();
            continue;
        }

        out.push_str(before);
        out.push_str(MEMORY_REDACTION_SENTINEL);
        count = count.saturating_add(1);

        if let Some(end_rel) = from_begin.find(END_MARKER) {
            let after_end_start = from_begin.get(end_rel..).unwrap_or_default();
            let end_line_len = after_end_start.find('\n').unwrap_or(after_end_start.len());
            rest = after_end_start.get(end_line_len..).unwrap_or_default();
        } else {
            // Unterminated PEM private key: redact through end of input (fail-closed!).
            rest = "";
            break;
        }
    }

    out.push_str(rest);
    (out, count)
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
];

const SENSITIVE_ASSIGNMENT_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "client_secret",
    "private_key",
    "secret_key",
    "password",
    "passwd",
    "auth_token",
    "bearer_token",
];

fn redact_line_tokens(line: &str) -> (String, usize) {
    let mut out = String::with_capacity(line.len());
    let mut hits = 0usize;
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let remaining = line.get(pos..).unwrap_or_default();

        // Check `Bearer <token>` (case-insensitive).
        if remaining.len() > 7
            && remaining
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        {
            let after_bearer = remaining.get(7..).unwrap_or_default();
            let token_len = take_token_len(after_bearer);
            if token_len >= 8 {
                out.push_str(remaining.get(..7).unwrap_or("Bearer "));
                out.push_str(MEMORY_REDACTION_SENTINEL);
                hits = hits.saturating_add(1);
                pos = pos.saturating_add(7).saturating_add(token_len);
                continue;
            }
        }

        // Check sensitive `key=value` / `key: value` assignments.
        if let Some((prefix_len, secret_len)) = match_sensitive_assignment(remaining) {
            out.push_str(remaining.get(..prefix_len).unwrap_or_default());
            out.push_str(MEMORY_REDACTION_SENTINEL);
            hits = hits.saturating_add(1);
            pos = pos.saturating_add(prefix_len).saturating_add(secret_len);
            continue;
        }

        // Check well-known provider/cloud token prefixes at word boundary.
        let at_boundary = pos == 0
            || bytes
                .get(pos.saturating_sub(1))
                .is_none_or(|prev| !prev.is_ascii_alphanumeric() && *prev != b'_');
        if at_boundary {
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

fn match_known_secret_prefix(text: &str) -> Option<usize> {
    for &prefix in KNOWN_SECRET_PREFIXES {
        if text.starts_with(prefix) {
            let token_len = take_token_len(text);
            let min_len = if prefix == "AKIA" {
                20
            } else {
                prefix.len().saturating_add(8)
            };
            if token_len >= min_len {
                return Some(token_len);
            }
        }
    }
    None
}

fn match_sensitive_assignment(text: &str) -> Option<(usize, usize)> {
    let lower_prefix_cap = 32.min(text.len());
    let cut = text.floor_char_boundary(lower_prefix_cap);
    let head_lower = text.get(..cut)?.to_ascii_lowercase();

    for &key in SENSITIVE_ASSIGNMENT_KEYS {
        if !head_lower.starts_with(key) {
            continue;
        }
        let after_key = text.get(key.len()..)?;
        let mut consumed = key.len();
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

        let quote = trimmed_val_ws
            .as_bytes()
            .first()
            .copied()
            .filter(|byte| *byte == b'"' || *byte == b'\'');
        if quote.is_some() {
            consumed = consumed.saturating_add(1);
        }
        let val_start = text.get(consumed..)?;
        if val_start.starts_with(MEMORY_REDACTION_SENTINEL) {
            return None;
        }
        let val_len = match quote {
            Some(q_byte) => val_start
                .as_bytes()
                .iter()
                .position(|byte| *byte == q_byte)
                .unwrap_or_else(|| take_token_len(val_start)),
            None => take_token_len(val_start),
        };
        if val_len >= 4 {
            return Some((consumed, val_len));
        }
    }
    None
}

fn take_token_len(text: &str) -> usize {
    text.bytes()
        .take_while(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
        })
        .count()
}
