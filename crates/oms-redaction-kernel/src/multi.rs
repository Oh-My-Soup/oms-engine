use vstd::prelude::*;

use crate::single::{
    RedactionKernelError, append_bytes, copy_tail_from, slice_is_prefix_of_pat,
    slice_starts_with_at,
};
#[cfg(verus_only)]
use crate::single::{seq_is_prefix, seq_starts_with};

verus! {

/// A single bounded non-empty literal secret rule `(pattern -> replacement)`.
#[derive(Clone)]
pub struct LiteralRule {
    pub pattern: Vec<u8>,
    pub replacement: Vec<u8>,
}

impl LiteralRule {
    pub open spec fn spec_pair(&self) -> (Seq<u8>, Seq<u8>) {
        (self.pattern@, self.replacement@)
    }

    pub fn new(pattern: Vec<u8>, replacement: Vec<u8>) -> (res: Self)
        ensures
            res.pattern@ =~= pattern@,
            res.replacement@ =~= replacement@,
    {
        LiteralRule { pattern, replacement }
    }
}

/// Convert an executable slice of `LiteralRule` into its pure spec representation.
pub open spec fn rules_to_spec(rules: Seq<LiteralRule>) -> Seq<(Seq<u8>, Seq<u8>)> {
    Seq::new(rules.len(), |i: int| (rules[i].pattern@, rules[i].replacement@))
}

/// Pure spec: longest-matching literal rule at the start of `input` among `rules[0..count]`,
/// tie-broken by earliest rule index (matching RFC-0001 R7 / B5 and `oms-security-runtime`).
pub open spec fn spec_best_match_prefix(
    rules: Seq<(Seq<u8>, Seq<u8>)>,
    input: Seq<u8>,
    count: nat,
) -> Option<int>
    decreases count,
{
    if count == 0 || count > rules.len() {
        None
    } else {
        let prev = spec_best_match_prefix(rules, input, (count - 1) as nat);
        let idx = (count - 1) as int;
        let pat = rules[idx].0;
        if pat.len() > 0 && seq_starts_with(input, pat) {
            match prev {
                None => Some(idx),
                Some(best_idx) => {
                    if pat.len() > rules[best_idx].0.len() {
                        Some(idx)
                    } else {
                        Some(best_idx)
                    }
                }
            }
        } else {
            prev
        }
    }
}

/// Pure spec: best matching rule index at position 0 of `input`.
pub open spec fn spec_best_match(
    rules: Seq<(Seq<u8>, Seq<u8>)>,
    input: Seq<u8>,
) -> Option<int> {
    spec_best_match_prefix(rules, input, rules.len())
}

/// Proof helper: any `Some(idx)` returned by `spec_best_match_prefix` is in bounds and matches `input`.
pub proof fn lemma_best_match_prefix_valid(
    rules: Seq<(Seq<u8>, Seq<u8>)>,
    input: Seq<u8>,
    count: nat,
)
    requires
        count <= rules.len(),
    ensures
        match spec_best_match_prefix(rules, input, count) {
            None => true,
            Some(idx) => 0 <= idx < count
                && rules[idx].0.len() > 0
                && seq_starts_with(input, rules[idx].0),
        },
    decreases count,
{
    if count > 0 {
        lemma_best_match_prefix_valid(rules, input, (count - 1) as nat);
    }
}

/// Canonical whole-input multi-literal reference redactor (RFC-0001 R7, B5).
///
/// Semantics: greedy left-to-right scan. At position 0, select the longest matching pattern
/// (earliest index breaks ties), emit its replacement, and advance by `pat.len()`. If no rule
/// matches, emit `input[0]` verbatim and advance by 1.
pub open spec fn spec_redact_multi_whole(
    rules: Seq<(Seq<u8>, Seq<u8>)>,
    input: Seq<u8>,
) -> Seq<u8>
    decreases input.len(),
{
    if input.len() == 0 {
        input
    } else {
        match spec_best_match(rules, input) {
            Some(idx) => {
                if 0 <= idx < rules.len() && rules[idx].0.len() > 0 && rules[idx].0.len() <= input.len() {
                    let pat_len = rules[idx].0.len() as int;
                    rules[idx].1 + spec_redact_multi_whole(rules, input.subrange(pat_len, input.len() as int))
                } else {
                    seq![input[0]] + spec_redact_multi_whole(rules, input.subrange(1, input.len() as int))
                }
            }
            None => {
                seq![input[0]] + spec_redact_multi_whole(rules, input.subrange(1, input.len() as int))
            }
        }
    }
}

/// Pure spec: no rule in `rules` has a longer pattern that starts with `rem`.
/// When this holds, no future suffix can change `spec_best_match(rules, rem + suffix)`.
pub open spec fn no_longer_rule_has_prefix(
    rules: Seq<(Seq<u8>, Seq<u8>)>,
    rem: Seq<u8>,
) -> bool {
    forall|i: int|
        0 <= i < rules.len() ==> !(#[trigger] rules[i].0.len() > rem.len() && seq_starts_with(rules[i].0, rem))
}

/// Proof helper: when no longer rule has `rem` as a strict prefix, every prefix match decision
/// on `rem + suffix` equals the match decision on `rem` for EVERY finite suffix.
proof fn lemma_best_match_prefix_suffix_invariant(
    rules: Seq<(Seq<u8>, Seq<u8>)>,
    rem: Seq<u8>,
    suffix: Seq<u8>,
    count: nat,
)
    requires
        count <= rules.len(),
        no_longer_rule_has_prefix(rules, rem),
    ensures
        spec_best_match_prefix(rules, rem + suffix, count)
            == spec_best_match_prefix(rules, rem, count),
    decreases count,
{
    if count > 0 {
        lemma_best_match_prefix_suffix_invariant(rules, rem, suffix, (count - 1) as nat);
        let idx = (count - 1) as int;
        let pat = rules[idx].0;
        let full = rem + suffix;
        if pat.len() <= rem.len() {
            assert(full.subrange(0, pat.len() as int) =~= rem.subrange(0, pat.len() as int));
            assert(seq_starts_with(full, pat) == seq_starts_with(rem, pat));
        } else {
            assert(!seq_starts_with(rem, pat));
            if seq_starts_with(full, pat) {
                assert(full.subrange(0, pat.len() as int) =~= pat);
                assert(pat.subrange(0, rem.len() as int) =~= full.subrange(0, rem.len() as int));
                assert(full.subrange(0, rem.len() as int) =~= rem);
                assert(seq_starts_with(pat, rem));
            }
            assert(!seq_starts_with(full, pat));
        }
    }
}

/// Proof helper: one multi-literal scanner step under arbitrary suffix when no longer rule can match.
proof fn lemma_multi_step_suffix_invariant(
    rules: Seq<(Seq<u8>, Seq<u8>)>,
    rem: Seq<u8>,
    suffix: Seq<u8>,
)
    requires
        rem.len() >= 1,
        no_longer_rule_has_prefix(rules, rem),
    ensures
        match spec_best_match(rules, rem) {
            Some(idx) => {
                0 <= idx < rules.len()
                    && rules[idx].0.len() > 0
                    && rules[idx].0.len() <= rem.len()
                    && spec_redact_multi_whole(rules, rem + suffix)
                        =~= rules[idx].1 + spec_redact_multi_whole(
                            rules,
                            rem.subrange(rules[idx].0.len() as int, rem.len() as int) + suffix,
                        )
            }
            None => {
                spec_redact_multi_whole(rules, rem + suffix)
                    =~= seq![rem[0]] + spec_redact_multi_whole(
                        rules,
                        rem.subrange(1, rem.len() as int) + suffix,
                    )
            }
        },
{
    lemma_best_match_prefix_suffix_invariant(rules, rem, suffix, rules.len());
    lemma_best_match_prefix_valid(rules, rem, rules.len());
    let full = rem + suffix;
    assert(full.len() >= 1);
    match spec_best_match(rules, rem) {
        Some(idx) => {
            let pat_len = rules[idx].0.len() as int;
            assert(0 <= idx < rules.len());
            assert(pat_len > 0 && pat_len <= rem.len());
            assert(full.subrange(pat_len, full.len() as int)
                =~= rem.subrange(pat_len, rem.len() as int) + suffix);
        }
        None => {
            assert(full[0] == rem[0]);
            assert(full.subrange(1, full.len() as int)
                =~= rem.subrange(1, rem.len() as int) + suffix);
        }
    }
}

/// Pure spec predicate for a valid bounded multi-literal rule table.
pub open spec fn rules_well_formed(
    rules: Seq<LiteralRule>,
    max_pattern_len: usize,
    max_literal_len: usize,
) -> bool {
    &&& max_literal_len <= max_pattern_len
    &&& (forall|i: int|
        0 <= i < rules.len() ==> (
            1 <= #[trigger] rules[i].pattern@.len()
            && rules[i].pattern@.len() <= max_literal_len
        ))
    &&& (rules.len() == 0 ==> max_literal_len == 0)
    &&& (rules.len() > 0 ==> max_literal_len >= 1)
}

/// Executable scan of `rules` at offset `pos` in `buf`.
///
/// Returns `(hold_needed, best_match_index)`:
/// - If `!is_eof` and some longer rule has `buf[pos..]` as a strict prefix, returns `(true, None)`
///   and proves `buf.len() - pos < max_literal_len`.
/// - Otherwise returns `(false, opt_idx)` with `opt_idx` matching `spec_best_match(rules_spec, rem)`.
fn decide_multi_at(
    rules: &[LiteralRule],
    _max_literal_len: usize,
    buf: &[u8],
    pos: usize,
    is_eof: bool,
) -> (res: (bool, Option<usize>))
    requires
        pos < buf.len(),
        forall|i: int|
            0 <= i < rules@.len() ==> (
                1 <= #[trigger] rules@[i].pattern@.len()
                && rules@[i].pattern@.len() <= _max_literal_len
            ),
    ensures
        res.0 ==> (!is_eof && (buf@.len() - pos) < _max_literal_len),
        !res.0 ==> (
            (!is_eof ==> no_longer_rule_has_prefix(
                rules_to_spec(rules@),
                buf@.subrange(pos as int, buf@.len() as int),
            ))
            && match res.1 {
                None => spec_best_match(
                    rules_to_spec(rules@),
                    buf@.subrange(pos as int, buf@.len() as int),
                ).is_none(),
                Some(idx) => idx < rules@.len()
                    && spec_best_match(
                        rules_to_spec(rules@),
                        buf@.subrange(pos as int, buf@.len() as int),
                    ) == Some(idx as int),
            }
        ),
{
    let ghost rspec = rules_to_spec(rules@);
    let ghost rem = buf@.subrange(pos as int, buf@.len() as int);
    let rem_len = buf.len() - pos;

    let mut best: Option<usize> = None;
    let mut best_len: usize = 0;
    let mut i: usize = 0;

    while i < rules.len()
        invariant
            pos < buf.len(),
            rem_len == buf.len() - pos,
            rspec =~= rules_to_spec(rules@),
            rem =~= buf@.subrange(pos as int, buf@.len() as int),
            0 <= i <= rules.len(),
            forall|k: int|
                0 <= k < rules@.len() ==> (
                    1 <= #[trigger] rules@[k].pattern@.len()
                    && rules@[k].pattern@.len() <= _max_literal_len
                ),
            !is_eof ==> forall|k: int|
                0 <= k < i ==> !(#[trigger] rspec[k].0.len() > rem.len() && seq_starts_with(rspec[k].0, rem)),
            match best {
                None => best_len == 0 && spec_best_match_prefix(rspec, rem, i as nat).is_none(),
                Some(bidx) => bidx < i
                    && best_len == rules@[bidx as int].pattern@.len()
                    && spec_best_match_prefix(rspec, rem, i as nat) == Some(bidx as int),
            },
        decreases rules.len() - i,
    {
        let pat = &rules[i].pattern;
        assert(rspec[i as int].0 =~= pat@);
        if pat.len() > rem_len {
            if !is_eof && slice_is_prefix_of_pat(buf, pos, pat) {
                assert(rem_len < pat.len() && pat.len() <= _max_literal_len);
                return (true, None);
            }
            proof {
                assert(!seq_starts_with(rem, pat@));
                assert(spec_best_match_prefix(rspec, rem, (i + 1) as nat)
                    == spec_best_match_prefix(rspec, rem, i as nat));
            }
        } else {
            let matches = slice_starts_with_at(buf, pos, pat);
            if matches {
                match best {
                    None => {
                        best = Some(i);
                        best_len = pat.len();
                    }
                    Some(bidx) => {
                        if pat.len() > best_len {
                            best = Some(i);
                            best_len = pat.len();
                        } else {
                            best = Some(bidx);
                        }
                    }
                }
            }
            proof {
                assert(rspec[i as int].0.len() <= rem.len());
                assert(spec_best_match_prefix(rspec, rem, (i + 1) as nat) == match best {
                    None => None,
                    Some(bidx) => Some(bidx as int),
                });
            }
        }
        i = i + 1;
    }

    (false, best)
}

/// Core multi-literal streaming prefix-safe scanner.
fn scan_multi_streaming_buf(
    rules: &[LiteralRule],
    max_literal_len: usize,
    buf: &[u8],
) -> (res: (Vec<u8>, Vec<u8>))
    requires
        forall|i: int|
            0 <= i < rules@.len() ==> (
                1 <= #[trigger] rules@[i].pattern@.len()
                && rules@[i].pattern@.len() <= max_literal_len
            ),
        rules@.len() == 0 ==> max_literal_len == 0,
    ensures
        rules@.len() == 0 ==> res.1@.len() == 0,
        rules@.len() > 0 ==> res.1@.len() < max_literal_len,
        forall|suffix: Seq<u8>|
            #![trigger spec_redact_multi_whole(rules_to_spec(rules@), buf@ + suffix)]
            spec_redact_multi_whole(rules_to_spec(rules@), buf@ + suffix)
                =~= res.0@ + spec_redact_multi_whole(rules_to_spec(rules@), res.1@ + suffix),
{
    let ghost rspec = rules_to_spec(rules@);
    let mut out: Vec<u8> = Vec::new();
    let mut pos: usize = 0;

    proof {
        assert forall|suffix: Seq<u8>|
            #![trigger spec_redact_multi_whole(rspec, buf@ + suffix)]
            spec_redact_multi_whole(rspec, buf@ + suffix)
                =~= out@ + spec_redact_multi_whole(
                    rspec,
                    buf@.subrange(0, buf@.len() as int) + suffix,
                )
        by {
            assert(buf@.subrange(0, buf@.len() as int) =~= buf@);
        };
    }

    while pos < buf.len()
        invariant
            rspec =~= rules_to_spec(rules@),
            0 <= pos <= buf.len(),
            forall|i: int|
                0 <= i < rules@.len() ==> (
                    1 <= #[trigger] rules@[i].pattern@.len()
                    && rules@[i].pattern@.len() <= max_literal_len
                ),
            rules@.len() == 0 ==> max_literal_len == 0,
            forall|suffix: Seq<u8>|
                #![trigger spec_redact_multi_whole(rspec, buf@ + suffix)]
                spec_redact_multi_whole(rspec, buf@ + suffix)
                    =~= out@ + spec_redact_multi_whole(
                        rspec,
                        buf@.subrange(pos as int, buf@.len() as int) + suffix,
                    ),
        decreases buf.len() - pos,
    {
        let (hold, best) = decide_multi_at(rules, max_literal_len, buf, pos, false);
        if hold {
            let tail = copy_tail_from(buf, pos);
            return (out, tail);
        }
        let ghost old_out = out@;
        let ghost rem = buf@.subrange(pos as int, buf@.len() as int);
        match best {
            Some(idx) => {
                proof {
                    lemma_best_match_prefix_valid(rspec, rem, rspec.len());
                    assert(rspec[idx as int].0 =~= rules@[idx as int].pattern@);
                    assert(rspec[idx as int].1 =~= rules@[idx as int].replacement@);
                    assert(rules@[idx as int].pattern@.len() <= rem.len());
                }
                let pat_len = rules[idx].pattern.len();
                append_bytes(&mut out, &rules[idx].replacement);
                let next_pos = pos + pat_len;
                proof {
                    let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                    assert(rem.subrange(pat_len as int, rem.len() as int) =~= next_rem);
                    assert forall|suffix: Seq<u8>|
                        #![trigger spec_redact_multi_whole(rspec, buf@ + suffix)]
                        spec_redact_multi_whole(rspec, buf@ + suffix)
                            =~= out@ + spec_redact_multi_whole(rspec, next_rem + suffix)
                    by {
                        lemma_multi_step_suffix_invariant(rspec, rem, suffix);
                        assert(spec_redact_multi_whole(rspec, buf@ + suffix)
                            =~= old_out + spec_redact_multi_whole(rspec, rem + suffix));
                        assert(old_out + (rspec[idx as int].1 + spec_redact_multi_whole(rspec, next_rem + suffix))
                            =~= (old_out + rspec[idx as int].1) + spec_redact_multi_whole(rspec, next_rem + suffix));
                    };
                }
                pos = next_pos;
            }
            None => {
                out.push(buf[pos]);
                let next_pos = pos + 1;
                proof {
                    let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                    assert(rem[0] == buf@[pos as int]);
                    assert(rem.subrange(1, rem.len() as int) =~= next_rem);
                    assert(out@ =~= old_out + seq![rem[0]]);
                    assert forall|suffix: Seq<u8>|
                        #![trigger spec_redact_multi_whole(rspec, buf@ + suffix)]
                        spec_redact_multi_whole(rspec, buf@ + suffix)
                            =~= out@ + spec_redact_multi_whole(rspec, next_rem + suffix)
                    by {
                        lemma_multi_step_suffix_invariant(rspec, rem, suffix);
                        assert(spec_redact_multi_whole(rspec, buf@ + suffix)
                            =~= old_out + spec_redact_multi_whole(rspec, rem + suffix));
                        assert(old_out + (seq![rem[0]] + spec_redact_multi_whole(rspec, next_rem + suffix))
                            =~= (old_out + seq![rem[0]]) + spec_redact_multi_whole(rspec, next_rem + suffix));
                    };
                }
                pos = next_pos;
            }
        }
    }

    let tail = copy_tail_from(buf, pos);
    proof {
        if rules@.len() > 0 {
            assert(1 <= rules@[0].pattern@.len() && rules@[0].pattern@.len() <= max_literal_len);
        }
    }
    (out, tail)
}

/// Core multi-literal EOF scanner computing `spec_redact_multi_whole` exactly.
fn scan_multi_eof_buf(
    rules: &[LiteralRule],
    max_literal_len: usize,
    buf: &[u8],
) -> (out: Vec<u8>)
    requires
        forall|i: int|
            0 <= i < rules@.len() ==> (
                1 <= #[trigger] rules@[i].pattern@.len()
                && rules@[i].pattern@.len() <= max_literal_len
            ),
    ensures
        out@ =~= spec_redact_multi_whole(rules_to_spec(rules@), buf@),
{
    let ghost rspec = rules_to_spec(rules@);
    let mut out: Vec<u8> = Vec::new();
    let mut pos: usize = 0;

    assert(buf@.subrange(0, buf@.len() as int) =~= buf@);

    while pos < buf.len()
        invariant
            rspec =~= rules_to_spec(rules@),
            0 <= pos <= buf.len(),
            forall|i: int|
                0 <= i < rules@.len() ==> (
                    1 <= #[trigger] rules@[i].pattern@.len()
                    && rules@[i].pattern@.len() <= max_literal_len
                ),
            spec_redact_multi_whole(rspec, buf@)
                =~= out@ + spec_redact_multi_whole(
                    rspec,
                    buf@.subrange(pos as int, buf@.len() as int),
                ),
        decreases buf.len() - pos,
    {
        let (_hold, best) = decide_multi_at(rules, max_literal_len, buf, pos, true);
        let ghost old_out = out@;
        let ghost rem = buf@.subrange(pos as int, buf@.len() as int);
        match best {
            Some(idx) => {
                proof {
                    lemma_best_match_prefix_valid(rspec, rem, rspec.len());
                    assert(rspec[idx as int].0 =~= rules@[idx as int].pattern@);
                    assert(rspec[idx as int].1 =~= rules@[idx as int].replacement@);
                    assert(rules@[idx as int].pattern@.len() <= rem.len());
                }
                let pat_len = rules[idx].pattern.len();
                append_bytes(&mut out, &rules[idx].replacement);
                let next_pos = pos + pat_len;
                proof {
                    let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                    assert(rem.subrange(pat_len as int, rem.len() as int) =~= next_rem);
                    assert(spec_redact_multi_whole(rspec, rem)
                        =~= rspec[idx as int].1 + spec_redact_multi_whole(rspec, next_rem));
                    assert(old_out + (rspec[idx as int].1 + spec_redact_multi_whole(rspec, next_rem))
                        =~= (old_out + rspec[idx as int].1) + spec_redact_multi_whole(rspec, next_rem));
                }
                pos = next_pos;
            }
            None => {
                out.push(buf[pos]);
                let next_pos = pos + 1;
                proof {
                    let next_rem = buf@.subrange(next_pos as int, buf@.len() as int);
                    assert(rem[0] == buf@[pos as int]);
                    assert(rem.subrange(1, rem.len() as int) =~= next_rem);
                    assert(spec_redact_multi_whole(rspec, rem)
                        =~= seq![rem[0]] + spec_redact_multi_whole(rspec, next_rem));
                    assert(out@ =~= old_out + seq![rem[0]]);
                    assert(old_out + (seq![rem[0]] + spec_redact_multi_whole(rspec, next_rem))
                        =~= (old_out + seq![rem[0]]) + spec_redact_multi_whole(rspec, next_rem));
                }
                pos = next_pos;
            }
        }
    }

    proof {
        let empty = buf@.subrange(buf@.len() as int, buf@.len() as int);
        assert(empty.len() == 0);
        assert(spec_redact_multi_whole(rspec, empty) =~= Seq::<u8>::empty());
        assert(out@ + Seq::<u8>::empty() =~= out@);
    }
    out
}

/// Verified executable whole-input multi-literal redactor matching `spec_redact_multi_whole`.
pub fn redact_multi_whole_exec(
    rules: &[LiteralRule],
    input: &[u8],
) -> (res: Result<Vec<u8>, RedactionKernelError>)
    ensures
        (exists|i: int| 0 <= i < rules@.len() && #[trigger] rules@[i].pattern@.len() == 0) ==> (
            res == Err::<Vec<u8>, RedactionKernelError>(RedactionKernelError::EmptyPattern)
        ),
        (forall|i: int| 0 <= i < rules@.len() ==> #[trigger] rules@[i].pattern@.len() >= 1) ==> (
            res.is_ok()
            && res.unwrap()@ =~= spec_redact_multi_whole(rules_to_spec(rules@), input@)
        ),
{
    let mut max_lit_len: usize = 0;
    let mut i: usize = 0;
    while i < rules.len()
        invariant
            0 <= i <= rules.len(),
            forall|k: int|
                0 <= k < i ==> (
                    1 <= #[trigger] rules@[k].pattern@.len()
                    && rules@[k].pattern@.len() <= max_lit_len
                ),
        decreases rules.len() - i,
    {
        let len = rules[i].pattern.len();
        if len == 0 {
            return Err(RedactionKernelError::EmptyPattern);
        }
        if len > max_lit_len {
            max_lit_len = len;
        }
        i = i + 1;
    }

    Ok(scan_multi_eof_buf(rules, max_lit_len, input))
}

/// Verus-verified bounded-delay multi-literal streaming redactor (RFC-0001 §3.2, R7, B5).
///
/// Directly mirrors `oms-security-runtime::StreamingLiteralRedactor` semantics (longest match,
/// earliest-index tie-break) with full machine-checked proofs of:
/// 1. **Prefix Safety** (invariant under every finite future byte suffix),
/// 2. **Bounded-Delay Progress** (`tail.len() <= max_holdback_bytes() < max_pattern_len` when non-empty, `0` when empty),
/// 3. **EOF Equivalence** (`emitted + finish_out =~= spec_redact_multi_whole(rules, fed)`).
#[derive(Clone)]
pub struct VerifiedMultiLiteralRedactor {
    rules: Vec<LiteralRule>,
    max_pattern_len: usize,
    max_literal_len: usize,
    tail: Vec<u8>,
    #[allow(dead_code, reason = "only the proofs read this field")]
    fed_ghost: Ghost<Seq<u8>>,
    #[allow(dead_code, reason = "only the proofs read this field")]
    emitted_ghost: Ghost<Seq<u8>>,
}

impl VerifiedMultiLiteralRedactor {
    pub closed spec fn rules_raw_spec(&self) -> Seq<LiteralRule> {
        self.rules@
    }

    pub open spec fn rules_spec(&self) -> Seq<(Seq<u8>, Seq<u8>)> {
        rules_to_spec(self.rules_raw_spec())
    }

    pub closed spec fn max_pattern_len_spec(&self) -> usize {
        self.max_pattern_len
    }

    pub closed spec fn max_literal_len_spec(&self) -> usize {
        self.max_literal_len
    }

    pub open spec fn max_holdback_spec(&self) -> nat {
        if self.max_literal_len_spec() == 0 {
            0
        } else {
            (self.max_literal_len_spec() - 1) as nat
        }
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

    pub open spec fn well_formed(&self) -> bool {
        &&& rules_well_formed(
            self.rules_raw_spec(),
            self.max_pattern_len_spec(),
            self.max_literal_len_spec(),
        )
        &&& self.tail_spec().len() <= self.max_holdback_spec()
        &&& (forall|suffix: Seq<u8>|
            #![trigger spec_redact_multi_whole(self.rules_spec(), self.fed_spec() + suffix)]
            spec_redact_multi_whole(self.rules_spec(), self.fed_spec() + suffix)
                =~= self.emitted_spec() + spec_redact_multi_whole(
                    self.rules_spec(),
                    self.tail_spec() + suffix,
                ))
    }

    /// Construct a new verified bounded-delay multi-literal streaming redactor.
    pub fn new(
        rules: Vec<LiteralRule>,
        max_pattern_len: usize,
    ) -> (res: Result<Self, RedactionKernelError>)
        ensures
            (exists|i: int| 0 <= i < rules@.len() && #[trigger] rules@[i].pattern@.len() == 0) ==> res.is_err(),
            (exists|i: int| 0 <= i < rules@.len() && #[trigger] rules@[i].pattern@.len() > max_pattern_len) ==> res.is_err(),
            (forall|i: int|
                0 <= i < rules@.len() ==> (
                    1 <= #[trigger] rules@[i].pattern@.len()
                    && rules@[i].pattern@.len() <= max_pattern_len
                )) ==> (
                res.is_ok()
                && res.unwrap().well_formed()
                && res.unwrap().rules_raw_spec() =~= rules@
                && res.unwrap().rules_spec() =~= rules_to_spec(rules@)
                && res.unwrap().max_pattern_len_spec() == max_pattern_len
                && (rules@.len() == 0 ==> res.unwrap().max_literal_len_spec() == 0)
                && (rules@.len() > 0 ==> exists|i: int|
                    0 <= i < rules@.len()
                        && #[trigger] rules@[i].pattern@.len() == res.unwrap().max_literal_len_spec())
                && res.unwrap().tail_spec() =~= Seq::<u8>::empty()
                && res.unwrap().fed_spec() =~= Seq::<u8>::empty()
                && res.unwrap().emitted_spec() =~= Seq::<u8>::empty()
            ),
    {
        let mut max_literal_len: usize = 0;
        let mut i: usize = 0;
        while i < rules.len()
            invariant
                0 <= i <= rules.len(),
                max_literal_len <= max_pattern_len,
                i == 0 ==> max_literal_len == 0,
                i > 0 ==> (
                    max_literal_len >= 1
                    && exists|m: int| 0 <= m < i && #[trigger] rules@[m].pattern@.len() == max_literal_len
                ),
                forall|k: int|
                    0 <= k < i ==> (
                        1 <= #[trigger] rules@[k].pattern@.len()
                        && rules@[k].pattern@.len() <= max_literal_len
                    ),
            decreases rules.len() - i,
        {
            let len = rules[i].pattern.len();
            if len == 0 {
                return Err(RedactionKernelError::EmptyPattern);
            }
            if len > max_pattern_len {
                return Err(RedactionKernelError::PatternTooLong);
            }
            if len > max_literal_len {
                max_literal_len = len;
                assert(rules@[i as int].pattern@.len() == max_literal_len);
            }
            i = i + 1;
        }

        let redactor = VerifiedMultiLiteralRedactor {
            rules,
            max_pattern_len,
            max_literal_len,
            tail: Vec::new(),
            fed_ghost: Ghost(Seq::empty()),
            emitted_ghost: Ghost(Seq::empty()),
        };

        proof {
            assert forall|suffix: Seq<u8>|
                #![trigger spec_redact_multi_whole(redactor.rules_spec(), redactor.fed_spec() + suffix)]
                spec_redact_multi_whole(redactor.rules_spec(), redactor.fed_spec() + suffix)
                    =~= redactor.emitted_spec() + spec_redact_multi_whole(
                        redactor.rules_spec(),
                        redactor.tail_spec() + suffix,
                    )
            by {
                assert(Seq::<u8>::empty() + suffix =~= suffix);
                assert(Seq::<u8>::empty() + spec_redact_multi_whole(redactor.rules_spec(), suffix)
                    =~= spec_redact_multi_whole(redactor.rules_spec(), suffix));
            };
        }

        Ok(redactor)
    }

    pub fn rule_count(&self) -> (res: usize)
        ensures
            res == self.rules_spec().len(),
    {
        self.rules.len()
    }

    pub fn max_pattern_len(&self) -> (res: usize)
        ensures
            res == self.max_pattern_len_spec(),
    {
        self.max_pattern_len
    }

    pub fn max_holdback_bytes(&self) -> (res: usize)
        requires
            self.well_formed(),
        ensures
            res as nat == self.max_holdback_spec(),
    {
        if self.max_literal_len == 0 {
            0
        } else {
            self.max_literal_len - 1
        }
    }

    pub fn buffered_len(&self) -> (res: usize)
        requires
            self.well_formed(),
        ensures
            res == self.tail_spec().len(),
            res as nat <= self.max_holdback_spec(),
    {
        self.tail.len()
    }

    /// Feed an arbitrary chunk and emit ONLY provably prefix-safe bytes.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> (out: Vec<u8>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).rules_spec() =~= old(self).rules_spec(),
            final(self).max_pattern_len_spec() == old(self).max_pattern_len_spec(),
            final(self).max_literal_len_spec() == old(self).max_literal_len_spec(),
            final(self).fed_spec() =~= old(self).fed_spec() + chunk@,
            final(self).emitted_spec() =~= old(self).emitted_spec() + out@,
            // Theorem 2 (Bounded-Delay Progress)
            final(self).tail_spec().len() <= final(self).max_holdback_spec(),
            // Theorem 1 (Prefix Safety over EVERY finite suffix)
            forall|suffix: Seq<u8>|
                #![trigger spec_redact_multi_whole(
                    final(self).rules_spec(),
                    old(self).fed_spec() + chunk@ + suffix,
                )]
                seq_is_prefix(
                    old(self).emitted_spec() + out@,
                    spec_redact_multi_whole(
                        final(self).rules_spec(),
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

        let (out, new_tail) = scan_multi_streaming_buf(&self.rules, self.max_literal_len, &buf);

        self.tail = new_tail;
        self.fed_ghost = Ghost(old_fed + chunk@);
        self.emitted_ghost = Ghost(old_emitted + out@);

        proof {
            let rspec = self.rules_spec();
            assert(old(self).rules_spec() =~= rspec);
            assert(old(self).fed_spec() == old_fed);
            assert(old(self).emitted_spec() == old_emitted);
            assert(old(self).tail_spec() == old_tail);
            assert(self.fed_spec() =~= old_fed + chunk@);
            assert(self.emitted_spec() =~= old_emitted + out@);
            assert(self.tail_spec() =~= self.tail@);
            assert forall|suffix: Seq<u8>|
                #![trigger spec_redact_multi_whole(rspec, self.fed_spec() + suffix)]
                spec_redact_multi_whole(rspec, self.fed_spec() + suffix)
                    =~= self.emitted_spec() + spec_redact_multi_whole(rspec, self.tail_spec() + suffix)
            by {
                let s2 = chunk@ + suffix;
                assert(old(self).fed_spec() + s2 =~= self.fed_spec() + suffix);
                assert(old_tail + s2 =~= buf@ + suffix);
                assert(spec_redact_multi_whole(
                    old(self).rules_spec(),
                    old(self).fed_spec() + s2,
                ) =~= old(self).emitted_spec() + spec_redact_multi_whole(
                    old(self).rules_spec(),
                    old(self).tail_spec() + s2,
                ));
                assert(spec_redact_multi_whole(rspec, buf@ + suffix)
                    =~= out@ + spec_redact_multi_whole(rspec, self.tail@ + suffix));
                assert(old_emitted + (out@ + spec_redact_multi_whole(rspec, self.tail@ + suffix))
                    =~= (old_emitted + out@) + spec_redact_multi_whole(rspec, self.tail@ + suffix));
            };

            assert forall|suffix: Seq<u8>|
                #![trigger spec_redact_multi_whole(rspec, old_fed + chunk@ + suffix)]
                seq_is_prefix(
                    old_emitted + out@,
                    spec_redact_multi_whole(rspec, old_fed + chunk@ + suffix),
                )
            by {
                assert(self.fed_spec() + suffix =~= old_fed + chunk@ + suffix);
                let full = spec_redact_multi_whole(rspec, self.fed_spec() + suffix);
                let pref = self.emitted_spec();
                let rest = spec_redact_multi_whole(rspec, self.tail_spec() + suffix);
                assert(full =~= pref + rest);
                assert(pref.len() <= full.len());
                assert(full.subrange(0, pref.len() as int) =~= pref);
            };
        }

        out
    }

    /// Signal EOF and flush remaining bytes with exact byte-for-byte equivalence to
    /// `spec_redact_multi_whole`.
    pub fn finish(self) -> (out: Vec<u8>)
        requires
            self.well_formed(),
        ensures
            self.emitted_spec() + out@
                =~= spec_redact_multi_whole(self.rules_spec(), self.fed_spec()),
    {
        let out = scan_multi_eof_buf(&self.rules, self.max_literal_len, &self.tail);
        proof {
            let empty = Seq::<u8>::empty();
            assert(self.fed_spec() + empty =~= self.fed_spec());
            assert(self.tail_spec() + empty =~= self.tail_spec());
            assert(spec_redact_multi_whole(
                self.rules_spec(),
                self.fed_spec() + empty,
            ) =~= self.emitted_spec() + spec_redact_multi_whole(
                self.rules_spec(),
                self.tail_spec() + empty,
            ));
            assert(self.emitted_spec() + out@
                =~= spec_redact_multi_whole(self.rules_spec(), self.fed_spec()));
        }
        out
    }

    /// One-shot whole-input redaction using this redactor's compiled rule set without mutating
    /// internal streaming state.
    pub fn redact_bytes(&self, input: &[u8]) -> (out: Vec<u8>)
        requires
            self.well_formed(),
        ensures
            out@ =~= spec_redact_multi_whole(self.rules_spec(), input@),
    {
        scan_multi_eof_buf(&self.rules, self.max_literal_len, input)
    }
}

} // verus!
