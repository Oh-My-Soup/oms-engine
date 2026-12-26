//! Secret redaction for consolidated memory files (`CS-54`, `CS-55`, `CS-56`, `CS-85`).
//!
//! Ensures credentials, API keys, bearer/basic tokens, HTTP auth headers, JSON/TOML/YAML
//! secrets, private keys, and caller-registered literals never land in `MEMORY.md`, `learned.md`,
//! or persisted rollout summaries by combining longest-first literal scrubbing with the canonical
//! [`oms_security_runtime::scrub_generic_secret_patterns`] scanner.

use std::fmt;

use oms_security_runtime::{GENERIC_REDACTION_SENTINEL, scrub_generic_secret_patterns};

/// Replacement sentinel written whenever sensitive material is scrubbed from memory output.
pub const MEMORY_REDACTION_SENTINEL: &str = GENERIC_REDACTION_SENTINEL;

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
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemorySecretRedactor")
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

        // 2. Delegate canonical PEM, assignment, Bearer/Basic, and provider token scrubbing to
        //    `oms-security-runtime` so every persistence/wire boundary enforces identical rules.
        let (clean_text, generic_hits) = scrub_generic_secret_patterns(&working);
        (clean_text, redactions.saturating_add(generic_hits))
    }
}
