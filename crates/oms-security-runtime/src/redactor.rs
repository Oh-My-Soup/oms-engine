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
//!
//! The rule set can grow at run time with [`StreamingLiteralRedactor::protect`]. Clones share it. A
//! stream that is already running applies a new rule to every byte it has not emitted yet, so the
//! properties above hold for the rules of each `push_chunk` call.

use std::{
    fmt, mem,
    sync::{Arc, PoisonError, RwLock},
};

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

/// Longest secret that [`StreamingLiteralRedactor::protect`] accepts, unless the redactor was built
/// with a higher limit. It leaves room for AWS session tokens and large JWTs.
pub const MAX_PROTECTED_SECRET_BYTES: usize = 16 * 1024;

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

/// Rules and their compiled form, which is never fed any input.
struct RuleSet {
    rules: Vec<LiteralRule>,
    compiled: VerifiedMultiLiteralRedactor,
}

impl RuleSet {
    fn compile(rules: Vec<LiteralRule>, max_pattern_bytes: usize) -> Result<Self, RedactorError> {
        let compiled = VerifiedMultiLiteralRedactor::new(rules.clone(), max_pattern_bytes)
            .map_err(|err| match err {
                RedactionKernelError::EmptyPattern => RedactorError::EmptyLiteral {
                    secret_id: String::new(),
                },
                RedactionKernelError::PatternTooLong
                | RedactionKernelError::InvalidMaxPatternLen => RedactorError::PatternTooLong {
                    secret_id: String::new(),
                    len: max_pattern_bytes.saturating_add(1),
                    max_pattern_bytes,
                },
            })?;
        Ok(Self { rules, compiled })
    }
}

/// Streaming bounded-literal secret redactor with Verus-verified prefix safety, bounded decision
/// delay, and exact byte-for-byte EOF equivalence with [`redact_whole`].
///
/// Clones share one rule set, which [`Self::protect`] extends. Each clone has its own stream.
#[derive(Clone)]
pub struct StreamingLiteralRedactor {
    shared: Arc<RwLock<Arc<RuleSet>>>,
    /// Rule set that `kernel` was started with.
    active: Arc<RuleSet>,
    kernel: VerifiedMultiLiteralRedactor,
    /// Input that `kernel` holds back, kept so that a new rule set can take it over.
    undecided: Vec<u8>,
}

impl fmt::Debug for StreamingLiteralRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingLiteralRedactor")
            .field("secret_count", &self.current_rules().compiled.rule_count())
            .field("max_pattern_bytes", &self.max_pattern_bytes())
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
            rules.push(literal_rule(secret, max_pattern_bytes)?);
        }

        let active = Arc::new(RuleSet::compile(rules, max_pattern_bytes)?);
        Ok(Self {
            shared: Arc::new(RwLock::new(Arc::clone(&active))),
            kernel: active.compiled.clone(),
            active,
            undecided: Vec::new(),
        })
    }

    /// Construct a new streaming redactor using [`DEFAULT_MAX_PATTERN_BYTES`].
    pub fn with_default_limit(secrets: Vec<ProtectedSecret>) -> Result<Self, RedactorError> {
        Self::new(secrets, DEFAULT_MAX_PATTERN_BYTES)
    }

    /// Protect one more secret in this redactor and all of its clones, for as long as they live.
    ///
    /// The pattern length limit grows to fit, up to [`MAX_PROTECTED_SECRET_BYTES`]. Protecting a
    /// known literal again changes nothing. Bytes that a stream has already emitted stay as they
    /// are, so call this before the secret is first used.
    pub fn protect(&self, secret: ProtectedSecret) -> Result<(), RedactorError> {
        self.protect_all([secret])
    }

    /// Protect all `secrets` atomically in this redactor and all of its clones.
    ///
    /// Validates every secret before mutating the shared rule set so a failure leaves the redactor
    /// untouched, and compiles the updated automaton once under a single lock (`CS-85`).
    pub fn protect_all(
        &self,
        secrets: impl IntoIterator<Item = ProtectedSecret>,
    ) -> Result<(), RedactorError> {
        let mut shared = self.shared.write().unwrap_or_else(PoisonError::into_inner);
        let current_limit = shared.compiled.max_pattern_len();
        let max_allowed = current_limit.max(MAX_PROTECTED_SECRET_BYTES);
        let mut pending = Vec::new();
        for secret in secrets {
            pending.push(literal_rule(secret, max_allowed)?);
        }
        let mut rules = shared.rules.clone();
        let mut limit = current_limit;
        let mut changed = false;
        for rule in pending {
            if rules.iter().any(|known| known.pattern == rule.pattern) {
                continue;
            }
            limit = limit.max(rule.pattern.len());
            rules.push(rule);
            changed = true;
        }
        if !changed {
            return Ok(());
        }
        *shared = Arc::new(RuleSet::compile(rules, limit)?);
        Ok(())
    }

    fn current_rules(&self) -> Arc<RuleSet> {
        Arc::clone(&self.shared.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Current maximum literal length bound. [`Self::protect`] can raise it.
    pub fn max_pattern_bytes(&self) -> usize {
        self.current_rules().compiled.max_pattern_len()
    }

    /// Maximum number of bytes that can ever remain held back between chunks
    /// (`max_literal_len - 1`, or `0` when no secrets are registered).
    pub fn max_holdback_bytes(&self) -> usize {
        self.current_rules().compiled.max_holdback_bytes()
    }

    /// Number of undecided bytes currently held in the streaming lookahead buffer.
    pub fn buffered_len(&self) -> usize {
        self.kernel.buffered_len()
    }

    /// Push the next input chunk and return ONLY the provably safe prefix whose redaction
    /// cannot change under any future byte suffix.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        let current = self.current_rules();
        let out = if Arc::ptr_eq(&current, &self.active) {
            self.undecided.extend_from_slice(chunk);
            self.kernel.push_chunk(chunk)
        } else {
            self.kernel = current.compiled.clone();
            self.active = current;
            let mut input = mem::take(&mut self.undecided);
            input.extend_from_slice(chunk);
            let out = self.kernel.push_chunk(&input);
            self.undecided = input;
            out
        };
        // The kernel holds back a suffix of its input.
        let decided = self
            .undecided
            .len()
            .saturating_sub(self.kernel.buffered_len());
        self.undecided.drain(..decided);
        debug_assert!(
            self.kernel.buffered_len() <= self.kernel.max_holdback_bytes(),
            "held-back tail {} exceeded max_holdback_bytes {}",
            self.kernel.buffered_len(),
            self.kernel.max_holdback_bytes()
        );
        out
    }

    /// Signal EOF, flushing all remaining buffered bytes cleanly according to [`redact_whole`]
    /// semantics.
    pub fn finish(mut self) -> Vec<u8> {
        // Moves the held-back bytes to the current rules first.
        let mut out = self.push_chunk(&[]);
        out.extend(self.kernel.finish());
        out
    }

    /// One-shot redaction helper using the current rules without touching the internal streaming
    /// buffer.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        self.current_rules().compiled.redact_bytes(input)
    }
}

fn literal_rule(
    secret: ProtectedSecret,
    max_pattern_bytes: usize,
) -> Result<LiteralRule, RedactorError> {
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
    Ok(LiteralRule::new(secret.literal, secret.replacement))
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

    fn secret(id: &str, literal: &[u8]) -> ProtectedSecret {
        ProtectedSecret::new(id, literal.to_vec(), b"[REDACTED]".to_vec())
    }

    #[test]
    fn a_secret_protected_later_is_hidden_by_every_clone_and_running_stream() {
        let session =
            StreamingLiteralRedactor::with_default_limit(vec![secret("first", b"first-key")])
                .unwrap();
        let mut stream = session.clone();
        // The trailing "f" can start "first-key", so it is held back.
        let mut out = stream.push_chunk(b"a f");
        assert_eq!(out, b"a ");

        let long_token = b"T".repeat(DEFAULT_MAX_PATTERN_BYTES * 8);
        let broker = session.clone();
        broker.protect(secret("late", b"fresh-key")).unwrap();
        broker.protect(secret("token", &long_token)).unwrap();

        for chunk in [b"resh-k".as_slice(), b"ey b first", b"-key c ", &long_token] {
            out.extend(stream.push_chunk(chunk));
        }
        out.extend(stream.finish());
        assert_eq!(out, b"a [REDACTED] b [REDACTED] c [REDACTED]");
        assert_eq!(session.redact_bytes(b"x fresh-key"), b"x [REDACTED]");
        assert_eq!(
            session.clone().redact_bytes(b"first-key fresh-key"),
            b"[REDACTED] [REDACTED]"
        );
    }

    #[test]
    fn rules_added_between_chunks_apply_to_held_back_bytes_at_the_end_of_input() {
        let session =
            StreamingLiteralRedactor::with_default_limit(vec![secret("long", b"abcdef")]).unwrap();
        let mut stream = session.clone();
        assert_eq!(stream.push_chunk(b"xabc"), b"x");
        session.protect(secret("short", b"abc")).unwrap();
        assert_eq!(stream.finish(), b"[REDACTED]");
    }

    #[test]
    fn protect_rejects_bad_literals_and_ignores_known_ones() {
        let session =
            StreamingLiteralRedactor::with_default_limit(vec![secret("key", b"first-key")])
                .unwrap();
        assert_eq!(
            session.protect(secret("empty", b"")),
            Err(RedactorError::EmptyLiteral {
                secret_id: "empty".to_owned()
            })
        );
        assert_eq!(
            session.protect(secret("huge", &b"A".repeat(MAX_PROTECTED_SECRET_BYTES + 1))),
            Err(RedactorError::PatternTooLong {
                secret_id: "huge".to_owned(),
                len: MAX_PROTECTED_SECRET_BYTES + 1,
                max_pattern_bytes: MAX_PROTECTED_SECRET_BYTES,
            })
        );
        session.protect(secret("again", b"first-key")).unwrap();
        assert_eq!(session.current_rules().rules.len(), 1);
        assert_eq!(session.max_pattern_bytes(), DEFAULT_MAX_PATTERN_BYTES);
        assert_eq!(session.redact_bytes(b"first-key"), b"[REDACTED]");
    }
}
