//! Bounded-literal streaming secret redactor (RFC-0001 §3.2, §7 Phase 1B/1D, R7, B5, Scenario 15).
//!
//! Guarantees three formal properties over any finite set of bounded non-empty byte literals:
//! 1. **Prefix Safety**: No byte emitted by [`StreamingLiteralRedactor::push_chunk`] can ever be
//!    part of an unredacted secret or require revision under any future byte suffix.
//! 2. **Bounded-Delay Progress**: Held-back bytes after every `push_chunk` call never exceed
//!    `max_holdback_bytes()` (`max_literal_len - 1 <= max_pattern_bytes - 1`).
//! 3. **EOF Equivalence**: For every input and every arbitrary chunk partition,
//!    `concat(push_chunk(...), finish()) == redact_whole(secrets, full_input)` byte-for-byte.

use std::cmp::Reverse;
use std::fmt;
use thiserror::Error;

/// Default upper bound (in bytes) for any single protected literal pattern.
pub const DEFAULT_MAX_PATTERN_BYTES: usize = 256;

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

/// Canonical whole-input reference redactor (RFC-0001 R7 / B5).
///
/// Semantics: greedy left-to-right scan. At the earliest match position, the longest matching
/// literal wins (tie-broken by earliest index in `secrets`), emitting `replacement` and advancing
/// past the matched literal. Non-matching positions emit the input byte verbatim and advance by 1.
pub fn redact_whole(secrets: &[ProtectedSecret], input: &[u8]) -> Result<Vec<u8>, RedactorError> {
    for secret in secrets {
        if secret.literal.is_empty() {
            return Err(RedactorError::EmptyLiteral {
                secret_id: secret.id.clone(),
            });
        }
    }

    if secrets.is_empty() || input.is_empty() {
        return Ok(input.to_vec());
    }

    let mut out = Vec::with_capacity(input.len());
    let mut pos = 0;

    while pos < input.len() {
        let rem = &input[pos..];
        let mut best: Option<(usize, usize)> = None; // (secret_index, literal_len)

        for (idx, secret) in secrets.iter().enumerate() {
            let lit = &secret.literal;
            if rem.starts_with(lit) {
                match best {
                    None => best = Some((idx, lit.len())),
                    Some((_, best_len)) if lit.len() > best_len => best = Some((idx, lit.len())),
                    // Equal length keeps the earlier secret index (tie-break rule).
                    Some(_) => {}
                }
            }
        }

        if let Some((idx, matched_len)) = best {
            out.extend_from_slice(&secrets[idx].replacement);
            pos += matched_len;
        } else {
            out.push(rem[0]);
            pos += 1;
        }
    }

    Ok(out)
}

/// Streaming bounded-literal secret redactor with provable prefix safety, bounded decision delay,
/// and exact byte-for-byte EOF equivalence with [`redact_whole`].
#[derive(Clone)]
pub struct StreamingLiteralRedactor {
    secrets: Vec<ProtectedSecret>,
    /// Secret indices grouped by first byte, pre-sorted by `(Reverse(literal.len()), secret_idx)`.
    by_first_byte: Box<[Vec<usize>; 256]>,
    max_pattern_bytes: usize,
    max_literal_len: usize,
    buffer: Vec<u8>,
}

impl fmt::Debug for StreamingLiteralRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingLiteralRedactor")
            .field("secret_count", &self.secrets.len())
            .field("max_pattern_bytes", &self.max_pattern_bytes)
            .field("max_holdback_bytes", &self.max_holdback_bytes())
            .field("buffered_len", &self.buffer.len())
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
        let mut max_literal_len = 0usize;
        let mut by_first_byte: Box<[Vec<usize>; 256]> =
            Box::new(std::array::from_fn(|_| Vec::new()));

        for (idx, secret) in secrets.iter().enumerate() {
            let len = secret.literal.len();
            if len == 0 {
                return Err(RedactorError::EmptyLiteral {
                    secret_id: secret.id.clone(),
                });
            }
            if len > max_pattern_bytes {
                return Err(RedactorError::PatternTooLong {
                    secret_id: secret.id.clone(),
                    len,
                    max_pattern_bytes,
                });
            }
            if len > max_literal_len {
                max_literal_len = len;
            }
            by_first_byte[secret.literal[0] as usize].push(idx);
        }

        for bucket in by_first_byte.iter_mut() {
            bucket.sort_unstable_by_key(|&idx| (Reverse(secrets[idx].literal.len()), idx));
        }

        Ok(Self {
            secrets,
            by_first_byte,
            max_pattern_bytes,
            max_literal_len,
            buffer: Vec::with_capacity(max_literal_len),
        })
    }

    /// Construct a new streaming redactor using [`DEFAULT_MAX_PATTERN_BYTES`].
    pub fn with_default_limit(secrets: Vec<ProtectedSecret>) -> Result<Self, RedactorError> {
        Self::new(secrets, DEFAULT_MAX_PATTERN_BYTES)
    }

    /// Configured maximum literal length bound.
    pub fn max_pattern_bytes(&self) -> usize {
        self.max_pattern_bytes
    }

    /// Maximum number of bytes that can ever remain held back between chunks
    /// (`max_literal_len - 1`, or `0` when no secrets are registered).
    pub fn max_holdback_bytes(&self) -> usize {
        self.max_literal_len.saturating_sub(1)
    }

    /// Number of undecided bytes currently held in the streaming lookahead buffer.
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Push the next input chunk and return ONLY the provably safe prefix whose redaction
    /// cannot change under any future byte suffix.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if !chunk.is_empty() {
            self.buffer.extend_from_slice(chunk);
        }
        if self.buffer.is_empty() {
            return Vec::new();
        }

        let (out, consumed) = self.scan_slice(&self.buffer, false);
        if consumed > 0 {
            self.buffer.drain(0..consumed);
        }
        debug_assert!(
            self.buffer.len() <= self.max_holdback_bytes(),
            "held-back tail {} exceeded max_holdback_bytes {}",
            self.buffer.len(),
            self.max_holdback_bytes()
        );
        out
    }

    /// Signal EOF, flushing all remaining buffered bytes cleanly according to [`redact_whole`]
    /// semantics.
    pub fn finish(mut self) -> Vec<u8> {
        if self.buffer.is_empty() {
            return Vec::new();
        }
        let (out, consumed) = self.scan_slice(&self.buffer, true);
        debug_assert_eq!(consumed, self.buffer.len());
        self.buffer.clear();
        out
    }

    /// One-shot redaction helper using this redactor's compiled secret set without mutating its
    /// internal streaming buffer.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        if self.secrets.is_empty() || input.is_empty() {
            return input.to_vec();
        }
        let (out, consumed) = self.scan_slice(input, true);
        debug_assert_eq!(consumed, input.len());
        out
    }

    /// Core prefix-safe scanner.
    ///
    /// At each cursor position `pos` in `data`:
    /// - `candidates = by_first_byte[data[pos]]` is sorted by `(Reverse(lit.len()), secret_idx)`.
    /// - All candidates with `lit.len() > rem.len()` appear before all candidates with
    ///   `lit.len() <= rem.len()`.
    /// - If `!is_eof` and ANY candidate with `lit.len() > rem.len()` starts with `rem`, then
    ///   `rem` is a strict prefix of a longer candidate whose match outcome depends on future
    ///   bytes; we MUST stop and hold `rem` (whose length is strictly `< max_literal_len`, so
    ///   `<= max_holdback_bytes()`).
    /// - Otherwise, NO candidate with `lit.len() > rem.len()` can ever match at `pos`, so the
    ///   first candidate with `lit.len() <= rem.len()` matching `rem` is provably the longest
    ///   earliest-index winner under ANY future suffix. If none match, `rem[0]` is provably
    ///   safe to emit literally.
    fn scan_slice(&self, data: &[u8], is_eof: bool) -> (Vec<u8>, usize) {
        let mut out = Vec::with_capacity(data.len());
        let mut pos = 0usize;

        while pos < data.len() {
            let rem = &data[pos..];
            let candidates = &self.by_first_byte[rem[0] as usize];
            if candidates.is_empty() {
                out.push(rem[0]);
                pos += 1;
                continue;
            }

            let mut hold = false;
            let mut matched: Option<usize> = None;

            for &idx in candidates {
                let lit = &self.secrets[idx].literal;
                if lit.len() > rem.len() {
                    if !is_eof && lit.starts_with(rem) {
                        hold = true;
                        break;
                    }
                } else if rem.starts_with(lit) {
                    matched = Some(idx);
                    break;
                }
            }

            if hold {
                break;
            }

            if let Some(idx) = matched {
                out.extend_from_slice(&self.secrets[idx].replacement);
                pos += self.secrets[idx].literal.len();
            } else {
                out.push(rem[0]);
                pos += 1;
            }
        }

        (out, pos)
    }
}
