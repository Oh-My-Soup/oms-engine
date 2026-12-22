//! Bounded-literal streaming secret redactor (RFC-0001 §3.2, §7 Phase 1B/1D/2, R7, B5, Scenario 15).
//!
//! Core matching and bounded-delay streaming execution delegate directly to the Verus-verified
//! [`oms_redaction_kernel`] (`VerifiedMultiLiteralRedactor` and `redact_multi_whole_exec`),
//! guaranteeing three machine-checked properties over any finite set of bounded non-empty byte literals:
//! 1. **Prefix Safety**: No byte emitted by [`StreamingLiteralRedactor::push_chunk`] can ever be
//!    part of an unredacted secret or require revision under any future byte suffix.
//! 2. **Bounded-Delay Progress**: Held-back bytes after every `push_chunk` call never exceed
//!    `max_holdback_bytes()` (`max_literal_len - 1 <= max_pattern_bytes - 1`).
//! 3. **EOF Equivalence**: For every input and every arbitrary chunk partition,
//!    `concat(push_chunk(...), finish()) == redact_whole(secrets, full_input)` byte-for-byte.

use std::fmt;

use oms_redaction_kernel::{
    LiteralRule, RedactionKernelError, VerifiedMultiLiteralRedactor, redact_multi_whole_exec,
};
use thiserror::Error;

/// Default upper bound (in bytes) for any single protected literal pattern.
pub const DEFAULT_MAX_PATTERN_BYTES: usize = 256;

/// Shortest API key that callers should turn into a redaction rule.
///
/// Local servers often use a placeholder key such as `local`. Replacing every occurrence of such
/// a word would garble prompts, commands and approval text.
pub const MIN_REDACTED_KEY_BYTES: usize = 8;

/// Error returned when constructing or invoking a bounded-literal redactor with invalid secrets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RedactorError {
    /// A secret literal was empty (zero-length patterns are non-progressing and forbidden).
    #[error("protected secret '{secret_id}' must not have an empty literal")]
    EmptyLiteral { secret_id: String },

    /// A secret literal exceeded the configured `max_pattern_bytes` decision-delay bound.
    #[error(
        "protected secret '{secret_id}' literal length ({len} bytes) exceeds max_pattern_bytes ({max_pattern_bytes})"
    )]
    PatternTooLong {
        secret_id: String,
        len: usize,
        max_pattern_bytes: usize,
    },
}

/// A protected byte-literal secret and the replacement bytes emitted when it is matched.
///
/// Implements a custom [`fmt::Debug`] that **never** prints `literal` bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ProtectedSecret {
    pub id: String,
    pub literal: Vec<u8>,
    pub replacement: Vec<u8>,
}

impl ProtectedSecret {
    /// Convenience constructor for a [`ProtectedSecret`].
    pub fn new(
        id: impl Into<String>,
        literal: impl Into<Vec<u8>>,
        replacement: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            id: id.into(),
            literal: literal.into(),
            replacement: replacement.into(),
        }
    }
}

impl fmt::Debug for ProtectedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedSecret")
            .field("id", &self.id)
            .field("literal", &"<REDACTED>")
            .field("literal_len", &self.literal.len())
            .field("replacement_len", &self.replacement.len())
            .finish()
    }
}

/// Canonical whole-input reference redactor (RFC-0001 R7 / B5), delegating directly to the
/// Verus-verified [`oms_redaction_kernel::redact_multi_whole_exec`].
///
/// Semantics: greedy left-to-right scan. At the earliest match position, the longest matching
/// literal wins (tie-broken by earliest index in `secrets`), emitting `replacement` and advancing
/// past the matched literal. Non-matching positions emit the input byte verbatim and advance by 1.
pub fn redact_whole(secrets: &[ProtectedSecret], input: &[u8]) -> Result<Vec<u8>, RedactorError> {
    let mut rules = Vec::with_capacity(secrets.len());
    for secret in secrets {
        if secret.literal.is_empty() {
            return Err(RedactorError::EmptyLiteral {
                secret_id: secret.id.clone(),
            });
        }
        rules.push(LiteralRule::new(
            secret.literal.clone(),
            secret.replacement.clone(),
        ));
    }

    redact_multi_whole_exec(&rules, input).map_err(|err| match err {
        RedactionKernelError::EmptyPattern => RedactorError::EmptyLiteral {
            secret_id: secrets
                .iter()
                .find(|secret| secret.literal.is_empty())
                .map_or_default(|secret| secret.id.clone()),
        },
        RedactionKernelError::PatternTooLong | RedactionKernelError::InvalidMaxPatternLen => {
            RedactorError::PatternTooLong {
                secret_id: String::new(),
                len: rules
                    .iter()
                    .map(|rule| rule.pattern.len())
                    .max()
                    .unwrap_or(0),
                max_pattern_bytes: usize::MAX,
            }
        }
    })
}

/// Streaming bounded-literal secret redactor with Verus-verified prefix safety, bounded decision
/// delay, and exact byte-for-byte EOF equivalence with [`redact_whole`].
#[derive(Clone)]
pub struct StreamingLiteralRedactor {
    kernel: VerifiedMultiLiteralRedactor,
}

impl fmt::Debug for StreamingLiteralRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingLiteralRedactor")
            .field("secret_count", &self.kernel.rule_count())
            .field("max_pattern_bytes", &self.kernel.max_pattern_len())
            .field("max_holdback_bytes", &self.max_holdback_bytes())
            .field("buffered_len", &self.buffered_len())
            .field("buffer", &"<REDACTED>")
            .finish()
    }
}

impl StreamingLiteralRedactor {
    /// Construct a new streaming redactor enforcing bounded pattern length `max_pattern_bytes`.
    ///
    /// Rejects any empty literal or any literal with `literal.len() > max_pattern_bytes`.
    pub fn new(
        secrets: Vec<ProtectedSecret>,
        max_pattern_bytes: usize,
    ) -> Result<Self, RedactorError> {
        let mut rules = Vec::with_capacity(secrets.len());
        for secret in secrets {
            let len = secret.literal.len();
            if len == 0 {
                return Err(RedactorError::EmptyLiteral {
                    secret_id: secret.id,
                });
            }
            if len > max_pattern_bytes {
                return Err(RedactorError::PatternTooLong {
                    secret_id: secret.id,
                    len,
                    max_pattern_bytes,
                });
            }
            rules.push(LiteralRule::new(secret.literal, secret.replacement));
        }

        let kernel = VerifiedMultiLiteralRedactor::new(rules, max_pattern_bytes).map_err(
            |err| match err {
                RedactionKernelError::EmptyPattern => RedactorError::EmptyLiteral {
                    secret_id: String::new(),
                },
                RedactionKernelError::PatternTooLong
                | RedactionKernelError::InvalidMaxPatternLen => RedactorError::PatternTooLong {
                    secret_id: String::new(),
                    len: max_pattern_bytes.saturating_add(1),
                    max_pattern_bytes,
                },
            },
        )?;

        Ok(Self { kernel })
    }

    /// Construct a new streaming redactor using [`DEFAULT_MAX_PATTERN_BYTES`].
    pub fn with_default_limit(secrets: Vec<ProtectedSecret>) -> Result<Self, RedactorError> {
        Self::new(secrets, DEFAULT_MAX_PATTERN_BYTES)
    }

    /// Configured maximum literal length bound.
    pub fn max_pattern_bytes(&self) -> usize {
        self.kernel.max_pattern_len()
    }

    /// Maximum number of bytes that can ever remain held back between chunks
    /// (`max_literal_len - 1`, or `0` when no secrets are registered).
    pub fn max_holdback_bytes(&self) -> usize {
        self.kernel.max_holdback_bytes()
    }

    /// Number of undecided bytes currently held in the streaming lookahead buffer.
    pub fn buffered_len(&self) -> usize {
        self.kernel.buffered_len()
    }

    /// Push the next input chunk and return ONLY the provably safe prefix whose redaction
    /// cannot change under any future byte suffix.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        let out = self.kernel.push_chunk(chunk);
        debug_assert!(
            self.buffered_len() <= self.max_holdback_bytes(),
            "held-back tail {} exceeded max_holdback_bytes {}",
            self.buffered_len(),
            self.max_holdback_bytes()
        );
        out
    }

    /// Signal EOF, flushing all remaining buffered bytes cleanly according to [`redact_whole`]
    /// semantics.
    pub fn finish(self) -> Vec<u8> {
        self.kernel.finish()
    }

    /// One-shot redaction helper using this redactor's compiled secret set without mutating its
    /// internal streaming buffer.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        self.kernel.redact_bytes(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_redactor_delegates_step_for_step_to_verified_kernel() {
        let secrets = vec![
            ProtectedSecret::new("short", b"ab".to_vec(), b"[AB]".to_vec()),
            ProtectedSecret::new("long", b"abcde".to_vec(), b"[ABCDE]".to_vec()),
        ];
        let rules = vec![
            LiteralRule::new(b"ab".to_vec(), b"[AB]".to_vec()),
            LiteralRule::new(b"abcde".to_vec(), b"[ABCDE]".to_vec()),
        ];

        let payload = b"xxabcdexxabcdXxxab";
        assert_eq!(
            redact_whole(&secrets, payload).unwrap(),
            redact_multi_whole_exec(&rules, payload).unwrap()
        );

        let mut runtime_redactor = StreamingLiteralRedactor::new(secrets, 32).unwrap();
        let mut kernel_redactor = VerifiedMultiLiteralRedactor::new(rules, 32).unwrap();

        for chunk in payload.chunks(2) {
            assert_eq!(
                runtime_redactor.push_chunk(chunk),
                kernel_redactor.push_chunk(chunk)
            );
            assert_eq!(
                runtime_redactor.buffered_len(),
                kernel_redactor.buffered_len()
            );
        }

        assert_eq!(runtime_redactor.finish(), kernel_redactor.finish());
    }
}
