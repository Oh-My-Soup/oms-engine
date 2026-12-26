//! Wire redaction and error/cooldown reason scrubbing for [`super::AuthBrokerService`]
//! (`R1`, RFC-0001 §3.2, `CS-55`, `CS-85`).

use oms_security_runtime::{GENERIC_REDACTION_SENTINEL, scrub_generic_secret_patterns};
use serde_json::{Map, Value};

use super::StoredCredential;

/// Maximum byte length of sanitized cooldown/error reasons stored or returned over IPC (`CS-37`).
const MAX_AUTH_REASON_BYTES: usize = 256;

/// Minimum length of a stored secret literal scrubbed verbatim from error/cooldown strings.
const MIN_EXACT_LITERAL_SCRUB_LEN: usize = 4;

/// Minimum length of an individual PEM body line scrubbed when a private key is truncated.
const MIN_PEM_BODY_LINE_SCRUB_LEN: usize = 12;

/// Canonical sensitive field names strictly stripped by [`redact_for_wire`].
const FORBIDDEN_WIRE_KEYS: &[&str] = &[
    "refresh_token",
    "refreshtoken",
    "client_secret",
    "clientsecret",
    "dpop_private_key",
    "dpopprivatekey",
];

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
            scrubbed = scrubbed.replace(&literal, GENERIC_REDACTION_SENTINEL);
        }
    }

    // 2. Delegate generic secret/PEM/token/assignment/auth-scheme scrubbing to the single
    //    canonical `oms-security-runtime` implementation (`CS-85`).
    let (scrubbed, _) = scrub_generic_secret_patterns(&scrubbed);

    // 3. Collapse control characters and bound length (`CS-37`).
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
