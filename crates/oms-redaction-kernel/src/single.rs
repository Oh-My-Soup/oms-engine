use vstd::prelude::*;

verus! {

/// Typed error surface for `oms-redaction-kernel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactionKernelError {
    /// A literal pattern was empty (zero-length patterns are non-progressing and forbidden).
    EmptyPattern,
    /// A literal pattern exceeded the configured `max_pattern_len` decision-delay bound.
    PatternTooLong,
    /// The configured `max_pattern_len` bound was zero when a non-empty pattern is required.
    InvalidMaxPatternLen,
}

/// Pure spec predicate: `haystack` starts with `needle`.
pub open spec fn seq_starts_with(haystack: Seq<u8>, needle: Seq<u8>) -> bool {
    needle.len() <= haystack.len() && haystack.subrange(0, needle.len() as int) =~= needle
}

/// Pure spec predicate: `prefix` is a prefix of `full`.
pub open spec fn seq_is_prefix(prefix: Seq<u8>, full: Seq<u8>) -> bool {
    prefix.len() <= full.len() && full.subrange(0, prefix.len() as int) =~= prefix
}

/// Pure spec predicate: `needle` occurs as a contiguous subrange inside `haystack`.
pub open spec fn seq_contains(haystack: Seq<u8>, needle: Seq<u8>) -> bool {
    exists|i: int|
        0 <= i && i + needle.len() <= haystack.len()
            && #[trigger] haystack.subrange(i, i + needle.len()) =~= needle
}

/// Pure spec predicate: `rep` is non-empty, does not contain `pat`, and its boundary delimiter bytes
/// (`rep[0]` and `rep[rep.len() - 1]`, e.g., `'['` and `']'` in `"[REDACTED]"`) do not appear in
/// `pat`. Under this condition, redaction never creates a spliced occurrence of `pat` across
/// replacement boundaries.
pub open spec fn replacement_is_delimited_for(pat: Seq<u8>, rep: Seq<u8>) -> bool {
    &&& rep.len() >= 1
    &&& !seq_contains(rep, pat)
    &&& (forall|i: int| 0 <= i < pat.len() ==> #[trigger] pat[i] != rep[0])
    &&& (forall|i: int| 0 <= i < pat.len() ==> #[trigger] pat[i] != rep[rep.len() - 1])
}

/// Canonical pure reference whole-input literal redactor (RFC-0001 §3.2, R7, B5).
///
/// Semantics: greedy left-to-right non-overlapping replacement. At position 0, if `input` starts
/// with `pat`, emit `rep` and advance by `pat.len()`; otherwise emit `input[0]` verbatim and
/// advance by 1.
pub open spec fn spec_redact_whole(pat: Seq<u8>, rep: Seq<u8>, input: Seq<u8>) -> Seq<u8>
    decreases input.len(),
{
    if pat.len() == 0 || input.len() == 0 {
        input
    } else if seq_starts_with(input, pat) {
        rep + spec_redact_whole(pat, rep, input.subrange(pat.len() as int, input.len() as int))
    } else {
        seq![input[0]] + spec_redact_whole(pat, rep, input.subrange(1, input.len() as int))
    }
}

/// Proof helper: when `rem` starts with `pat`, `spec_redact_whole` commits `rep` identically under
/// every finite suffix.
proof fn lemma_redact_step_match(pat: Seq<u8>, rep: Seq<u8>, rem: Seq<u8>, suffix: Seq<u8>)
    requires
        pat.len() >= 1,
        seq_starts_with(rem, pat),
    ensures
        spec_redact_whole(pat, rep, rem + suffix)
            =~= rep + spec_redact_whole(
                pat,
                rep,
                rem.subrange(pat.len() as int, rem.len() as int) + suffix,
            ),
{
    let full = rem + suffix;
    assert(pat.len() <= full.len());
    assert(full.subrange(0, pat.len() as int) =~= rem.subrange(0, pat.len() as int));
    assert(seq_starts_with(full, pat));
    assert(full.subrange(pat.len() as int, full.len() as int)
        =~= rem.subrange(pat.len() as int, rem.len() as int) + suffix);
}

/// Proof helper: when `rem.len() >= pat.len()` and `rem` does not start with `pat`,
/// `spec_redact_whole` emits `rem[0]` verbatim under every finite suffix.
proof fn lemma_redact_step_mismatch_full(
    pat: Seq<u8>,
    rep: Seq<u8>,
    rem: Seq<u8>,
    suffix: Seq<u8>,
)
    requires
        pat.len() >= 1,
        rem.len() >= pat.len(),
        !seq_starts_with(rem, pat),
    ensures
        spec_redact_whole(pat, rep, rem + suffix)
            =~= seq![rem[0]] + spec_redact_whole(
                pat,
                rep,
                rem.subrange(1, rem.len() as int) + suffix,
            ),
{
    let full = rem + suffix;
    assert(full.len() >= pat.len());
    assert(full.subrange(0, pat.len() as int) =~= rem.subrange(0, pat.len() as int));
    assert(!seq_starts_with(full, pat));
    assert(full[0] == rem[0]);
    assert(full.subrange(1, full.len() as int) =~= rem.subrange(1, rem.len() as int) + suffix);
}

/// Proof helper: when `1 <= rem.len() < pat.len()` and `rem` is NOT a prefix of `pat`,
/// no future suffix can ever make `rem + suffix` start with `pat`, so `rem[0]` is safe to emit.
proof fn lemma_redact_step_mismatch_short(
    pat: Seq<u8>,
    rep: Seq<u8>,
    rem: Seq<u8>,
    suffix: Seq<u8>,
)
    requires
        pat.len() >= 1,
        1 <= rem.len() < pat.len(),
        !seq_starts_with(pat, rem),
    ensures
        spec_redact_whole(pat, rep, rem + suffix)
            =~= seq![rem[0]] + spec_redact_whole(
                pat,
                rep,
                rem.subrange(1, rem.len() as int) + suffix,
            ),
{
    let full = rem + suffix;
    if seq_starts_with(full, pat) {
        assert(full.subrange(0, pat.len() as int) =~= pat);
        assert(pat.subrange(0, rem.len() as int) =~= full.subrange(0, rem.len() as int));
        assert(full.subrange(0, rem.len() as int) =~= rem);
        assert(seq_starts_with(pat, rem));
    }
    assert(!seq_starts_with(full, pat));
    assert(full[0] == rem[0]);
    assert(full.subrange(1, full.len() as int) =~= rem.subrange(1, rem.len() as int) + suffix);
}

/// Verified byte-slice prefix comparison at offset `pos`.
pub(crate) fn slice_starts_with_at(buf: &[u8], pos: usize, needle: &[u8]) -> (res: bool)
    requires
        pos <= buf.len(),
    ensures
        res == seq_starts_with(buf@.subrange(pos as int, buf@.len() as int), needle@),
{
    let rem_len = buf.len() - pos;
    if rem_len < needle.len() {
        return false;
    }
    let mut k: usize = 0;
    while k < needle.len()
        invariant
            pos <= buf.len(),
            rem_len == buf.len() - pos,
            needle.len() <= rem_len,
            0 <= k <= needle.len(),
            forall|j: int| 0 <= j < k ==> buf@[pos + j] == needle@[j],
        decreases needle.len() - k,
    {
        if buf[pos + k] != needle[k] {
            proof {
                let rem = buf@.subrange(pos as int, buf@.len() as int);
                assert(rem.subrange(0, needle@.len() as int)[k as int] == buf@[pos + k as int]);
                assert(rem.subrange(0, needle@.len() as int)[k as int] != needle@[k as int]);
            }
            return false;
        }
        k = k + 1;
    }
    proof {
        let rem = buf@.subrange(pos as int, buf@.len() as int);
        assert(rem.subrange(0, needle@.len() as int) =~= needle@);
    }
    true
}

/// Verified check whether the short tail `buf[pos..]` is a strict prefix of `pat`.
pub(crate) fn slice_is_prefix_of_pat(buf: &[u8], pos: usize, pat: &[u8]) -> (res: bool)
    requires
        pos <= buf.len(),
        buf.len() - pos < pat.len(),
    ensures
        res == seq_starts_with(pat@, buf@.subrange(pos as int, buf@.len() as int)),
{
    let rem_len = buf.len() - pos;
    let mut k: usize = 0;
    while k < rem_len
        invariant
            pos <= buf.len(),
            rem_len == buf.len() - pos,
            rem_len < pat.len(),
            0 <= k <= rem_len,
            forall|j: int| 0 <= j < k ==> buf@[pos + j] == pat@[j],
        decreases rem_len - k,
    {
        if buf[pos + k] != pat[k] {
            proof {
                let rem = buf@.subrange(pos as int, buf@.len() as int);
                assert(pat@.subrange(0, rem.len() as int)[k as int] == pat@[k as int]);
                assert(rem[k as int] == buf@[pos + k as int]);
                assert(pat@.subrange(0, rem.len() as int)[k as int] != rem[k as int]);
            }
            return false;
        }
        k = k + 1;
    }
    proof {
        let rem = buf@.subrange(pos as int, buf@.len() as int);
        assert(pat@.subrange(0, rem.len() as int) =~= rem);
    }
    true
}

/// Verified helper appending every byte of `src` to `dst`.
pub(crate) fn append_bytes(dst: &mut Vec<u8>, src: &[u8])
    ensures
        final(dst)@ =~= old(dst)@ + src@,
{
    let ghost orig = dst@;
    let mut k: usize = 0;
    while k < src.len()
        invariant
            0 <= k <= src.len(),
            dst@ =~= orig + src@.subrange(0, k as int),
        decreases src.len() - k,
    {
        dst.push(src[k]);
        assert(src@.subrange(0, (k + 1) as int) =~= src@.subrange(0, k as int).push(src@[k as int]));
        assert(dst@ =~= orig + src@.subrange(0, (k + 1) as int));
        k = k + 1;
    }
    assert(src@.subrange(0, src@.len() as int) =~= src@);
}

/// Verified helper copying `buf[pos..]` into a fresh `Vec<u8>`.
pub(crate) fn copy_tail_from(buf: &[u8], pos: usize) -> (tail: Vec<u8>)
    requires
        pos <= buf.len(),
    ensures
        tail@ =~= buf@.subrange(pos as int, buf@.len() as int),
{
    let mut tail: Vec<u8> = Vec::new();
    let mut i: usize = pos;
    while i < buf.len()
        invariant
            pos <= i <= buf.len(),
            tail@ =~= buf@.subrange(pos as int, i as int),
        decreases buf.len() - i,
    {
        tail.push(buf[i]);
        assert(buf@.subrange(pos as int, (i + 1) as int)
            =~= buf@.subrange(pos as int, i as int).push(buf@[i as int]));
        i = i + 1;
    }
    tail
}

/// Core streaming prefix-safe scanner over `buf`.
///
/// Emits all bytes whose redaction is invariant under every possible future byte suffix,
/// returning `(emitted, held_tail)` with `held_tail.len() < pat.len()`.
fn scan_streaming_buf(pat: &[u8], rep: &[u8], buf: &[u8]) -> (res: (Vec<u8>, Vec<u8>))
    requires
        pat.len() >= 1,
    ensures
        res.1@.len() < pat@.len(),
        res.1@.len() == 0 || seq_starts_with(pat@, res.1@),
        forall|suffix: Seq<u8>|
            #![trigger spec_redact_whole(pat@, rep@, buf@ + suffix)]
            spec_redact_whole(pat@, rep@, buf@ + suffix)
                =~= res.0@ + spec_redact_whole(pat@, rep@, res.1@ + suffix),
{
    let mut out: Vec<u8> = Vec::new();
    let mut pos: usize = 0;

    proof {
        assert forall|suffix: Seq<u8>|
            #![trigger spec_redact_whole(pat@, rep@, buf@ + suffix)]
            spec_redact_whole(pat@, rep@, buf@ + suffix)
                =~= out@ + spec_redact_whole(
                    pat@,
                    rep@,
                    buf@.subrange(0, buf@.len() as int) + suffix,
                )
        by {
            assert(buf@.subrange(0, buf@.len() as int) =~= buf@);
        };
    }

    while pos < buf.len()
        invariant
            pat.len() >= 1,
            0 <= pos <= buf.len(),
            forall|suffix: Seq<u8>|
                #![trigger spec_redact_whole(pat@, rep@, buf@ + suffix)]
                spec_redact_whole(pat@, rep@, buf@ + suffix)
                    =~= out@ + spec_redact_whole(
                        pat@,
                        rep@,
                        buf@.subrange(pos as int, buf@.len() as int) + suffix,
                    ),
        decreases buf.len() - pos,
    {
        let rem_len = buf.len() - pos;
        let ghost old_out = out@;
        let ghost rem = buf@.subrange(pos as int, buf@.len() as int);

        if rem_len >= pat.len() {
            if slice_starts_with_at(buf, pos, pat) {
                append_bytes(&mut out, rep);
                let next_pos = pos + pat.len();
                proof {
                    let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                    assert(rem.subrange(pat@.len() as int, rem.len() as int) =~= next_rem);
                    assert forall|suffix: Seq<u8>|
                        #![trigger spec_redact_whole(pat@, rep@, buf@ + suffix)]
                        spec_redact_whole(pat@, rep@, buf@ + suffix)
                            =~= out@ + spec_redact_whole(pat@, rep@, next_rem + suffix)
                    by {
                        lemma_redact_step_match(pat@, rep@, rem, suffix);
                        assert(spec_redact_whole(pat@, rep@, buf@ + suffix)
                            =~= old_out + spec_redact_whole(pat@, rep@, rem + suffix));
                        assert(old_out + (rep@ + spec_redact_whole(pat@, rep@, next_rem + suffix))
                            =~= (old_out + rep@) + spec_redact_whole(pat@, rep@, next_rem + suffix));
                    };
                }
                pos = next_pos;
            } else {
                out.push(buf[pos]);
                let next_pos = pos + 1;
                proof {
                    let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                    assert(rem[0] == buf@[pos as int]);
                    assert(rem.subrange(1, rem.len() as int) =~= next_rem);
                    assert(out@ =~= old_out + seq![rem[0]]);
                    assert forall|suffix: Seq<u8>|
                        #![trigger spec_redact_whole(pat@, rep@, buf@ + suffix)]
                        spec_redact_whole(pat@, rep@, buf@ + suffix)
                            =~= out@ + spec_redact_whole(pat@, rep@, next_rem + suffix)
                    by {
                        lemma_redact_step_mismatch_full(pat@, rep@, rem, suffix);
                        assert(spec_redact_whole(pat@, rep@, buf@ + suffix)
                            =~= old_out + spec_redact_whole(pat@, rep@, rem + suffix));
                        assert(old_out + (seq![rem[0]] + spec_redact_whole(pat@, rep@, next_rem + suffix))
                            =~= (old_out + seq![rem[0]]) + spec_redact_whole(pat@, rep@, next_rem + suffix));
                    };
                }
                pos = next_pos;
            }
        } else {
            if slice_is_prefix_of_pat(buf, pos, pat) {
                let tail = copy_tail_from(buf, pos);
                return (out, tail);
            } else {
                out.push(buf[pos]);
                let next_pos = pos + 1;
                proof {
                    let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                    assert(rem[0] == buf@[pos as int]);
                    assert(rem.subrange(1, rem.len() as int) =~= next_rem);
                    assert(out@ =~= old_out + seq![rem[0]]);
                    assert forall|suffix: Seq<u8>|
                        #![trigger spec_redact_whole(pat@, rep@, buf@ + suffix)]
                        spec_redact_whole(pat@, rep@, buf@ + suffix)
                            =~= out@ + spec_redact_whole(pat@, rep@, next_rem + suffix)
                    by {
                        lemma_redact_step_mismatch_short(pat@, rep@, rem, suffix);
                        assert(spec_redact_whole(pat@, rep@, buf@ + suffix)
                            =~= old_out + spec_redact_whole(pat@, rep@, rem + suffix));
                        assert(old_out + (seq![rem[0]] + spec_redact_whole(pat@, rep@, next_rem + suffix))
                            =~= (old_out + seq![rem[0]]) + spec_redact_whole(pat@, rep@, next_rem + suffix));
                    };
                }
                pos = next_pos;
            }
        }
    }

    let tail = copy_tail_from(buf, pos);
    (out, tail)
}

/// Core EOF scanner computing `spec_redact_whole(pat@, rep@, buf@)` exactly.
fn scan_eof_buf(pat: &[u8], rep: &[u8], buf: &[u8]) -> (out: Vec<u8>)
    requires
        pat.len() >= 1,
    ensures
        out@ =~= spec_redact_whole(pat@, rep@, buf@),
{
    let mut out: Vec<u8> = Vec::new();
    let mut pos: usize = 0;

    assert(buf@.subrange(0, buf@.len() as int) =~= buf@);

    while pos < buf.len()
        invariant
            pat.len() >= 1,
            0 <= pos <= buf.len(),
            spec_redact_whole(pat@, rep@, buf@)
                =~= out@ + spec_redact_whole(
                    pat@,
                    rep@,
                    buf@.subrange(pos as int, buf@.len() as int),
                ),
        decreases buf.len() - pos,
    {
        let ghost old_out = out@;
        let ghost rem = buf@.subrange(pos as int, buf@.len() as int);

        if slice_starts_with_at(buf, pos, pat) {
            append_bytes(&mut out, rep);
            let next_pos = pos + pat.len();
            proof {
                let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                assert(rem.subrange(pat@.len() as int, rem.len() as int) =~= next_rem);
                assert(spec_redact_whole(pat@, rep@, rem)
                    =~= rep@ + spec_redact_whole(pat@, rep@, next_rem));
                assert(old_out + (rep@ + spec_redact_whole(pat@, rep@, next_rem))
                    =~= (old_out + rep@) + spec_redact_whole(pat@, rep@, next_rem));
            }
            pos = next_pos;
        } else {
            out.push(buf[pos]);
            let next_pos = pos + 1;
            proof {
                let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                assert(rem[0] == buf@[pos as int]);
                assert(rem.subrange(1, rem.len() as int) =~= next_rem);
                assert(spec_redact_whole(pat@, rep@, rem)
                    =~= seq![rem[0]] + spec_redact_whole(pat@, rep@, next_rem));
                assert(out@ =~= old_out + seq![rem[0]]);
                assert(old_out + (seq![rem[0]] + spec_redact_whole(pat@, rep@, next_rem))
                    =~= (old_out + seq![rem[0]]) + spec_redact_whole(pat@, rep@, next_rem));
            }
            pos = next_pos;
        }
    }

    proof {
        let empty = buf@.subrange(buf@.len() as int, buf@.len() as int);
        assert(empty.len() == 0);
        assert(spec_redact_whole(pat@, rep@, empty) =~= Seq::<u8>::empty());
        assert(out@ + Seq::<u8>::empty() =~= out@);
    }
    out
}

/// Verified executable whole-input literal redactor matching `spec_redact_whole` byte-for-byte.
pub fn redact_whole_exec(
    pattern: &[u8],
    replacement: &[u8],
    input: &[u8],
) -> (res: Result<Vec<u8>, RedactionKernelError>)
    ensures
        pattern@.len() == 0 ==> res == Err::<Vec<u8>, RedactionKernelError>(RedactionKernelError::EmptyPattern),
        pattern@.len() >= 1 ==> (
            res.is_ok()
            && res.unwrap()@ =~= spec_redact_whole(pattern@, replacement@, input@)
        ),
{
    if pattern.len() == 0 {
        return Err(RedactionKernelError::EmptyPattern);
    }
    Ok(scan_eof_buf(pattern, replacement, input))
}

/// Verus-verified bounded-delay streaming literal redactor (RFC-0001 §3.2, R7, B5).
///
/// Guarantees:
/// 1. **Prefix Safety**: After every `push_chunk`, `emitted_ghost + out` is a prefix of
///    `spec_redact_whole(pat, rep, fed_ghost + chunk + suffix)` for EVERY finite `suffix: Seq<u8>`.
/// 2. **Bounded-Delay Progress**: After every `push_chunk`,
///    `self.tail.len() < self.pattern.len() <= self.max_pattern_len`.
/// 3. **EOF Equivalence**: `self.emitted_ghost + finish_out =~= spec_redact_whole(pat, rep, self.fed_ghost)`.
#[derive(Clone)]
pub struct VerifiedLiteralRedactor {
    pattern: Vec<u8>,
    replacement: Vec<u8>,
    max_pattern_len: usize,
    tail: Vec<u8>,
    #[allow(dead_code, reason = "only the proofs read this field")]
    fed_ghost: Ghost<Seq<u8>>,
    #[allow(dead_code, reason = "only the proofs read this field")]
    emitted_ghost: Ghost<Seq<u8>>,
}

impl VerifiedLiteralRedactor {
    pub closed spec fn pattern_spec(&self) -> Seq<u8> {
        self.pattern@
    }

    pub closed spec fn replacement_spec(&self) -> Seq<u8> {
        self.replacement@
    }

    pub closed spec fn max_pattern_len_spec(&self) -> usize {
        self.max_pattern_len
    }

    pub closed spec fn tail_spec(&self) -> Seq<u8> {
        self.tail@
    }

    pub closed spec fn fed_spec(&self) -> Seq<u8> {
        self.fed_ghost@
    }

    pub closed spec fn emitted_spec(&self) -> Seq<u8> {
        self.emitted_ghost@
    }

    /// Inductive state invariant preserved across `new` and every `push_chunk` call.
    pub open spec fn well_formed(&self) -> bool {
        &&& 1 <= self.pattern_spec().len()
        &&& self.pattern_spec().len() <= self.max_pattern_len_spec()
        &&& self.tail_spec().len() < self.pattern_spec().len()
        &&& (self.tail_spec().len() == 0 || seq_starts_with(self.pattern_spec(), self.tail_spec()))
        &&& (forall|suffix: Seq<u8>|
            #![trigger spec_redact_whole(self.pattern_spec(), self.replacement_spec(), self.fed_spec() + suffix)]
            spec_redact_whole(self.pattern_spec(), self.replacement_spec(), self.fed_spec() + suffix)
                =~= self.emitted_spec() + spec_redact_whole(
                    self.pattern_spec(),
                    self.replacement_spec(),
                    self.tail_spec() + suffix,
                ))
    }

    /// Construct a new verified bounded-delay streaming literal redactor.
    ///
    /// Rejects empty patterns (`EmptyPattern`), zero `max_pattern_len` (`InvalidMaxPatternLen`),
    /// or `pattern.len() > max_pattern_len` (`PatternTooLong`).
    pub fn new(
        pattern: Vec<u8>,
        replacement: Vec<u8>,
        max_pattern_len: usize,
    ) -> (res: Result<Self, RedactionKernelError>)
        ensures
            pattern@.len() == 0 ==> res.is_err() && res.err().unwrap() == RedactionKernelError::EmptyPattern,
            pattern@.len() > 0 && max_pattern_len == 0 ==> res.is_err() && res.err().unwrap() == RedactionKernelError::InvalidMaxPatternLen,
            pattern@.len() > 0 && max_pattern_len > 0 && pattern@.len() > max_pattern_len ==> res.is_err() && res.err().unwrap() == RedactionKernelError::PatternTooLong,
            1 <= pattern@.len() && pattern@.len() <= max_pattern_len ==> (
                res.is_ok()
                && res.unwrap().well_formed()
                && res.unwrap().pattern_spec() =~= pattern@
                && res.unwrap().replacement_spec() =~= replacement@
                && res.unwrap().max_pattern_len_spec() == max_pattern_len
                && res.unwrap().tail_spec() =~= Seq::<u8>::empty()
                && res.unwrap().fed_spec() =~= Seq::<u8>::empty()
                && res.unwrap().emitted_spec() =~= Seq::<u8>::empty()
            ),
    {
        if pattern.len() == 0 {
            return Err(RedactionKernelError::EmptyPattern);
        }
        if max_pattern_len == 0 {
            return Err(RedactionKernelError::InvalidMaxPatternLen);
        }
        if pattern.len() > max_pattern_len {
            return Err(RedactionKernelError::PatternTooLong);
        }

        let redactor = VerifiedLiteralRedactor {
            pattern,
            replacement,
            max_pattern_len,
            tail: Vec::new(),
            fed_ghost: Ghost(Seq::empty()),
            emitted_ghost: Ghost(Seq::empty()),
        };

        proof {
            assert forall|suffix: Seq<u8>|
                #![trigger spec_redact_whole(redactor.pattern@, redactor.replacement@, redactor.fed_ghost@ + suffix)]
                spec_redact_whole(redactor.pattern@, redactor.replacement@, redactor.fed_ghost@ + suffix)
                    =~= redactor.emitted_ghost@ + spec_redact_whole(
                        redactor.pattern@,
                        redactor.replacement@,
                        redactor.tail@ + suffix,
                    )
            by {
                assert(Seq::<u8>::empty() + suffix =~= suffix);
                assert(Seq::<u8>::empty() + spec_redact_whole(redactor.pattern@, redactor.replacement@, suffix)
                    =~= spec_redact_whole(redactor.pattern@, redactor.replacement@, suffix));
            };
        }

        Ok(redactor)
    }

    /// Configured pattern length in bytes (`1 <= len <= max_pattern_len`).
    pub fn pattern_len(&self) -> (res: usize)
        requires
            self.well_formed(),
        ensures
            res == self.pattern_spec().len(),
            1 <= res <= self.max_pattern_len_spec(),
    {
        self.pattern.len()
    }

    /// Configured maximum pattern length bound.
    pub fn max_pattern_len(&self) -> (res: usize)
        ensures
            res == self.max_pattern_len_spec(),
    {
        self.max_pattern_len
    }

    /// Tight upper bound on held-back undecided bytes (`pattern.len() - 1 < max_pattern_len`).
    pub fn max_holdback_bytes(&self) -> (res: usize)
        requires
            self.well_formed(),
        ensures
            res == self.pattern_spec().len() - 1,
            res < self.max_pattern_len_spec(),
    {
        self.pattern.len() - 1
    }

    /// Current number of held-back undecided bytes (`< pattern.len() <= max_pattern_len`).
    pub fn buffered_len(&self) -> (res: usize)
        requires
            self.well_formed(),
        ensures
            res == self.tail_spec().len(),
            res < self.pattern_spec().len(),
            res < self.max_pattern_len_spec(),
    {
        self.tail.len()
    }

    /// Feed an arbitrary input byte chunk and return ONLY provably prefix-safe output bytes.
    ///
    /// Proves:
    /// - **Prefix Safety**: `old(self).emitted_spec() + out@` is a prefix of
    ///   `spec_redact_whole(pat, rep, old(self).fed_spec() + chunk@ + suffix)` for ALL finite `suffix`.
    /// - **Bounded-Delay Progress**: `final(self).tail_spec().len() < pattern.len() <= max_pattern_len`.
    /// - **Invariant Preservation**: `final(self).well_formed()`.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> (out: Vec<u8>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).pattern_spec() =~= old(self).pattern_spec(),
            final(self).replacement_spec() =~= old(self).replacement_spec(),
            final(self).max_pattern_len_spec() == old(self).max_pattern_len_spec(),
            final(self).fed_spec() =~= old(self).fed_spec() + chunk@,
            final(self).emitted_spec() =~= old(self).emitted_spec() + out@,
            // Theorem 2 (Bounded-Delay Progress)
            final(self).tail_spec().len() < final(self).pattern_spec().len(),
            final(self).pattern_spec().len() <= final(self).max_pattern_len_spec(),
            // Theorem 1 (Prefix Safety over EVERY finite suffix)
            forall|suffix: Seq<u8>|
                #![trigger spec_redact_whole(
                    final(self).pattern_spec(),
                    final(self).replacement_spec(),
                    old(self).fed_spec() + chunk@ + suffix,
                )]
                seq_is_prefix(
                    old(self).emitted_spec() + out@,
                    spec_redact_whole(
                        final(self).pattern_spec(),
                        final(self).replacement_spec(),
                        old(self).fed_spec() + chunk@ + suffix,
                    ),
                ),
    {
        let ghost old_fed = self.fed_ghost@;
        let ghost old_emitted = self.emitted_ghost@;
        let ghost old_tail = self.tail@;

        let mut buf = copy_tail_from(&self.tail, 0);
        assert(buf@ =~= old_tail);
        append_bytes(&mut buf, chunk);
        assert(buf@ =~= old_tail + chunk@);

        let (out, new_tail) = scan_streaming_buf(&self.pattern, &self.replacement, &buf);

        self.tail = new_tail;
        self.fed_ghost = Ghost(old_fed + chunk@);
        self.emitted_ghost = Ghost(old_emitted + out@);

        proof {
            let pat = self.pattern_spec();
            let rep = self.replacement_spec();
            assert(old(self).pattern_spec() == pat);
            assert(old(self).replacement_spec() == rep);
            assert(old(self).fed_spec() == old_fed);
            assert(old(self).emitted_spec() == old_emitted);
            assert(old(self).tail_spec() == old_tail);
            assert(self.fed_spec() =~= old_fed + chunk@);
            assert(self.emitted_spec() =~= old_emitted + out@);
            assert(self.tail_spec() =~= self.tail@);
            assert forall|suffix: Seq<u8>|
                #![trigger spec_redact_whole(pat, rep, self.fed_spec() + suffix)]
                spec_redact_whole(pat, rep, self.fed_spec() + suffix)
                    =~= self.emitted_spec() + spec_redact_whole(pat, rep, self.tail_spec() + suffix)
            by {
                let s2 = chunk@ + suffix;
                assert(old(self).fed_spec() + s2 =~= self.fed_spec() + suffix);
                assert(old_tail + s2 =~= buf@ + suffix);
                assert(spec_redact_whole(
                    old(self).pattern_spec(),
                    old(self).replacement_spec(),
                    old(self).fed_spec() + s2,
                ) =~= old(self).emitted_spec() + spec_redact_whole(
                    old(self).pattern_spec(),
                    old(self).replacement_spec(),
                    old(self).tail_spec() + s2,
                ));
                assert(spec_redact_whole(pat, rep, buf@ + suffix)
                    =~= out@ + spec_redact_whole(pat, rep, self.tail@ + suffix));
                assert(old_emitted + (out@ + spec_redact_whole(pat, rep, self.tail@ + suffix))
                    =~= (old_emitted + out@) + spec_redact_whole(pat, rep, self.tail@ + suffix));
            };

            assert forall|suffix: Seq<u8>|
                #![trigger spec_redact_whole(pat, rep, old_fed + chunk@ + suffix)]
                seq_is_prefix(
                    old_emitted + out@,
                    spec_redact_whole(pat, rep, old_fed + chunk@ + suffix),
                )
            by {
                assert(self.fed_spec() + suffix =~= old_fed + chunk@ + suffix);
                let full = spec_redact_whole(pat, rep, self.fed_spec() + suffix);
                let pref = self.emitted_spec();
                let rest = spec_redact_whole(pat, rep, self.tail_spec() + suffix);
                assert(full =~= pref + rest);
                assert(pref.len() <= full.len());
                assert(full.subrange(0, pref.len() as int) =~= pref);
            };
        }

        out
    }

    /// Signal EOF and flush remaining buffered bytes.
    ///
    /// Proves **Theorem 3 (EOF Equivalence)**:
    /// `self.emitted_spec() + out@ =~= spec_redact_whole(self.pattern_spec(), self.replacement_spec(), self.fed_spec())`.
    pub fn finish(self) -> (out: Vec<u8>)
        requires
            self.well_formed(),
        ensures
            self.emitted_spec() + out@
                =~= spec_redact_whole(
                    self.pattern_spec(),
                    self.replacement_spec(),
                    self.fed_spec(),
                ),
    {
        let out = scan_eof_buf(&self.pattern, &self.replacement, &self.tail);
        proof {
            let empty = Seq::<u8>::empty();
            assert(self.fed_spec() + empty =~= self.fed_spec());
            assert(self.tail_spec() + empty =~= self.tail_spec());
            assert(spec_redact_whole(
                self.pattern_spec(),
                self.replacement_spec(),
                self.fed_spec() + empty,
            ) =~= self.emitted_spec() + spec_redact_whole(
                self.pattern_spec(),
                self.replacement_spec(),
                self.tail_spec() + empty,
            ));
            assert(self.emitted_spec() + out@
                =~= spec_redact_whole(self.pattern_spec(), self.replacement_spec(), self.fed_spec()));
        }
        out
    }
}

} // verus!
