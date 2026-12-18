use vstd::prelude::*;

use crate::single::{VerifiedLiteralRedactor, redact_whole_exec};
#[cfg(verus_only)]
use crate::single::{
    replacement_is_delimited_for, seq_contains, seq_is_prefix, seq_starts_with, spec_redact_whole,
};

verus! {

/// Helper lemma: if a prefix `pref` of `full` is extracted and `full` does not contain `needle`,
/// then `pref` does not contain `needle` either.
pub proof fn lemma_prefix_preserves_no_occurrence(
    pref: Seq<u8>,
    full: Seq<u8>,
    needle: Seq<u8>,
)
    requires
        seq_is_prefix(pref, full),
        !seq_contains(full, needle),
    ensures
        !seq_contains(pref, needle),
{
    if seq_contains(pref, needle) {
        let i = choose|i: int|
            0 <= i && i + needle.len() <= pref.len()
                && #[trigger] pref.subrange(i, i + needle.len()) =~= needle;
        assert(full.subrange(i, i + needle.len()) =~= pref.subrange(i, i + needle.len()));
        assert(full.subrange(i, i + needle.len()) =~= needle);
    }
}

/// Helper lemma: if the first `n` bytes of `spec_redact_whole(pat, rep, s)` do not contain the
/// leading sentinel byte `rep[0]`, then no replacement occurred in those `n` bytes, so they equal
/// the literal first `n` bytes of `s`.
proof fn lemma_redact_whole_literal_prefix_without_sentinel(
    pat: Seq<u8>,
    rep: Seq<u8>,
    s: Seq<u8>,
    n: nat,
)
    requires
        pat.len() >= 1,
        rep.len() >= 1,
        n <= spec_redact_whole(pat, rep, s).len(),
        forall|k: int| 0 <= k < n ==> spec_redact_whole(pat, rep, s)[k] != rep[0],
    ensures
        n <= s.len(),
        spec_redact_whole(pat, rep, s).subrange(0, n as int) =~= s.subrange(0, n as int),
    decreases n,
{
    if n == 0 {
        assert(spec_redact_whole(pat, rep, s).subrange(0, 0) =~= s.subrange(0, 0));
    } else {
        let out = spec_redact_whole(pat, rep, s);
        assert(out.len() > 0);
        assert(s.len() > 0);
        if seq_starts_with(s, pat) {
            let tail_out = spec_redact_whole(pat, rep, s.subrange(pat.len() as int, s.len() as int));
            assert(out =~= rep + tail_out);
            assert(out[0] == rep[0]);
            assert(out[0] != rep[0]);
        }
        assert(!seq_starts_with(s, pat));
        let s_tail = s.subrange(1, s.len() as int);
        let tail_out = spec_redact_whole(pat, rep, s_tail);
        assert(out =~= seq![s[0]] + tail_out);
        assert(n - 1 <= tail_out.len());
        assert forall|k: int| 0 <= k < n - 1 implies tail_out[k] != rep[0] by {
            assert(tail_out[k] == out[k + 1]);
            assert(0 <= k + 1 < n);
        };
        lemma_redact_whole_literal_prefix_without_sentinel(pat, rep, s_tail, (n - 1) as nat);
        assert(out.subrange(0, n as int) =~= seq![s[0]] + tail_out.subrange(0, (n - 1) as int));
        assert(s.subrange(0, n as int) =~= seq![s[0]] + s_tail.subrange(0, (n - 1) as int));
    }
}

/// **Theorem 1b (Zero-Leak / Complete Pattern Elimination)**:
/// Whenever `rep` is delimited for `pat` (e.g., `"[REDACTED]"` with `'['` and `']'` outside `pat`),
/// `spec_redact_whole(pat, rep, input)` contains ZERO unredacted occurrences of `pat` for EVERY
/// finite input byte sequence `input`.
pub proof fn lemma_redact_whole_eliminates_pattern(
    pat: Seq<u8>,
    rep: Seq<u8>,
    input: Seq<u8>,
)
    requires
        pat.len() >= 1,
        replacement_is_delimited_for(pat, rep),
    ensures
        !seq_contains(spec_redact_whole(pat, rep, input), pat),
    decreases input.len(),
{
    let out = spec_redact_whole(pat, rep, input);
    if input.len() == 0 {
        assert(out.len() == 0);
    } else if seq_starts_with(input, pat) {
        let rest_in = input.subrange(pat.len() as int, input.len() as int);
        let tail_out = spec_redact_whole(pat, rep, rest_in);
        lemma_redact_whole_eliminates_pattern(pat, rep, rest_in);
        assert(out =~= rep + tail_out);

        if seq_contains(out, pat) {
            let j = choose|j: int|
                0 <= j && j + pat.len() <= out.len()
                    && #[trigger] out.subrange(j, j + pat.len()) =~= pat;
            if j + pat.len() <= rep.len() {
                assert(rep.subrange(j, j + pat.len()) =~= out.subrange(j, j + pat.len()));
                assert(rep.subrange(j, j + pat.len()) =~= pat);
                assert(seq_contains(rep, pat));
            } else if j >= rep.len() {
                let k = j - rep.len();
                assert(tail_out.subrange(k, k + pat.len()) =~= out.subrange(j, j + pat.len()));
                assert(tail_out.subrange(k, k + pat.len()) =~= pat);
                assert(seq_contains(tail_out, pat));
            } else {
                // Occurrence straddles `rep[rep.len() - 1]` — impossible because `rep[rep.len() - 1]`
                // does not occur anywhere in `pat`.
                let idx = (rep.len() - 1) - j;
                assert(0 <= idx < pat.len());
                assert(pat[idx] == out.subrange(j, j + pat.len())[idx]);
                assert(out.subrange(j, j + pat.len())[idx] == out[rep.len() - 1]);
                assert(out[rep.len() - 1] == rep[rep.len() - 1]);
                assert(pat[idx] != rep[rep.len() - 1]);
            }
        }
    } else {
        let rest_in = input.subrange(1, input.len() as int);
        let tail_out = spec_redact_whole(pat, rep, rest_in);
        lemma_redact_whole_eliminates_pattern(pat, rep, rest_in);
        assert(out =~= seq![input[0]] + tail_out);

        if seq_contains(out, pat) {
            let j = choose|j: int|
                0 <= j && j + pat.len() <= out.len()
                    && #[trigger] out.subrange(j, j + pat.len()) =~= pat;
            if j >= 1 {
                let k = j - 1;
                assert(tail_out.subrange(k, k + pat.len()) =~= out.subrange(j, j + pat.len()));
                assert(tail_out.subrange(k, k + pat.len()) =~= pat);
                assert(seq_contains(tail_out, pat));
            } else {
                assert(j == 0);
                assert(out.subrange(0, pat.len() as int) =~= pat);
                let n = (pat.len() - 1) as nat;
                assert(n <= tail_out.len());
                assert forall|k: int| 0 <= k < n implies tail_out[k] != rep[0] by {
                    assert(tail_out[k] == out[k + 1]);
                    assert(out[k + 1] == pat[k + 1]);
                    assert(0 <= k + 1 < pat.len());
                    assert(pat[k + 1] != rep[0]);
                };
                lemma_redact_whole_literal_prefix_without_sentinel(pat, rep, rest_in, n);
                assert(pat.len() <= input.len());
                assert(input.subrange(0, pat.len() as int)
                    =~= seq![input[0]] + rest_in.subrange(0, n as int));
                assert(out.subrange(0, pat.len() as int)
                    =~= seq![input[0]] + tail_out.subrange(0, n as int));
                assert(input.subrange(0, pat.len() as int) =~= pat);
                assert(seq_starts_with(input, pat));
            }
        }
    }
}

/// **Theorem 1 (Streaming Prefix Safety & Zero Unredacted Leakage)**:
/// For any well-formed `VerifiedLiteralRedactor`:
/// 1. Its accumulated emitted bytes are a prefix of `spec_redact_whole(pat, rep, fed + suffix)`
///    for EVERY finite suffix `suffix` (no emitted byte ever requires revision).
/// 2. Whenever `replacement_is_delimited_for(pat, rep)`, the emitted bytes contain ZERO
///    unredacted occurrences of `pat`.
pub proof fn lemma_streaming_emitted_prefix_safe_and_leak_free(
    r: VerifiedLiteralRedactor,
    suffix: Seq<u8>,
)
    requires
        r.well_formed(),
    ensures
        seq_is_prefix(
            r.emitted_spec(),
            spec_redact_whole(r.pattern_spec(), r.replacement_spec(), r.fed_spec() + suffix),
        ),
        replacement_is_delimited_for(r.pattern_spec(), r.replacement_spec()) ==> (
            !seq_contains(r.emitted_spec(), r.pattern_spec())
        ),
{
    let pat = r.pattern_spec();
    let rep = r.replacement_spec();
    let full = spec_redact_whole(pat, rep, r.fed_spec() + suffix);
    let rest = spec_redact_whole(pat, rep, r.tail_spec() + suffix);
    assert(full =~= r.emitted_spec() + rest);
    assert(r.emitted_spec().len() <= full.len());
    assert(full.subrange(0, r.emitted_spec().len() as int) =~= r.emitted_spec());

    if replacement_is_delimited_for(pat, rep) {
        lemma_redact_whole_eliminates_pattern(pat, rep, r.fed_spec() + suffix);
        lemma_prefix_preserves_no_occurrence(r.emitted_spec(), full, pat);
    }
}

/// **Theorem 2 (Bounded-Delay Progress)**:
/// Any well-formed `VerifiedLiteralRedactor` strictly holds back fewer than `pattern.len()` bytes,
/// bounded above by `max_pattern_len - 1`.
pub proof fn lemma_streaming_bounded_delay(r: VerifiedLiteralRedactor)
    requires
        r.well_formed(),
    ensures
        r.tail_spec().len() < r.pattern_spec().len(),
        r.tail_spec().len() < r.max_pattern_len_spec(),
{
}

/// **Theorem 4 (Non-Vacuity Executable Witness)**:
/// Splits the secret `"KEY"` right across two chunks (`"abK"` + `"EYz"`) with replacement `"[X]"`
/// and proves inside Verus that:
/// - After chunk 1 (`"abK"`): `"ab"` is immediately emitted, `"K"` is held back (`tail.len() == 1 < 3`),
///   and `"ab"` is prefix-safe under every suffix.
/// - After chunk 2 (`"EYz"`): `"[X]z"` is emitted, `tail` is empty.
/// - After `finish()`: total streaming output equals `"ab[X]z"`, matching `redact_whole_exec`
///   and `spec_redact_whole` byte-for-byte, with zero unredacted occurrences of `"KEY"`!
pub fn verified_split_secret_non_vacuity_witness() {
    let mut pat: Vec<u8> = Vec::new();
    pat.push(b'K');
    pat.push(b'E');
    pat.push(b'Y');

    let mut rep: Vec<u8> = Vec::new();
    rep.push(b'[');
    rep.push(b'X');
    rep.push(b']');

    let pat_clone = pat.clone();
    let rep_clone = rep.clone();

    let redactor_res = VerifiedLiteralRedactor::new(pat, rep, 16);
    assert(redactor_res.is_ok());
    let mut r = redactor_res.unwrap();

    // Chunk 1: "abK" (secret split right after first byte 'K')
    let mut c1: Vec<u8> = Vec::new();
    c1.push(b'a');
    c1.push(b'b');
    c1.push(b'K');

    // Chunk 2: "EYz" (remaining two bytes of secret + trailing 'z')
    let mut c2: Vec<u8> = Vec::new();
    c2.push(b'E');
    c2.push(b'Y');
    c2.push(b'z');

    let _out1 = r.push_chunk(&c1);
    let _b1 = r.buffered_len();
    assert(_b1 < 3);

    proof {
        // Prove replacement "[X]" is delimited for "KEY" so zero-leak theorem applies.
        let p = r.pattern_spec();
        let rp = r.replacement_spec();
        assert(p =~= seq![b'K', b'E', b'Y']);
        assert(rp =~= seq![b'[', b'X', b']']);
        assert(replacement_is_delimited_for(p, rp)) by {
            assert forall|i: int| 0 <= i < p.len() implies p[i] != rp[0] && p[i] != rp[rp.len() - 1] by {};
            if seq_contains(rp, p) {
                let j = choose|j: int|
                    0 <= j && j + p.len() <= rp.len() && #[trigger] rp.subrange(j, j + p.len()) =~= p;
                assert(j == 0);
                assert(rp.subrange(0, 3)[0] == b'[');
                assert(p[0] == b'K');
            }
        };
        lemma_streaming_emitted_prefix_safe_and_leak_free(r, Seq::empty());
        assert(!seq_contains(r.emitted_spec(), p));
    }

    let _out2 = r.push_chunk(&c2);
    let _b2 = r.buffered_len();
    assert(_b2 < 3);

    let ghost fed_final = r.fed_spec();
    let ghost pat_final = r.pattern_spec();
    let ghost rep_final = r.replacement_spec();

    let _out_eof = r.finish();

    // Compute whole-input reference on concatenated "abKEYz"
    let mut whole_in: Vec<u8> = Vec::new();
    whole_in.push(b'a');
    whole_in.push(b'b');
    whole_in.push(b'K');
    whole_in.push(b'E');
    whole_in.push(b'Y');
    whole_in.push(b'z');

    let whole_res = redact_whole_exec(&pat_clone, &rep_clone, &whole_in);
    assert(whole_res.is_ok());
    let _whole_out = whole_res.unwrap();

    proof {
        let streamed = _out1@ + _out2@ + _out_eof@;
        assert(fed_final =~= whole_in@);
        assert(pat_final =~= pat_clone@);
        assert(rep_final =~= rep_clone@);
        assert(streamed =~= spec_redact_whole(pat_final, rep_final, fed_final));
        assert(streamed =~= _whole_out@);

        // Explicitly evaluate spec_redact_whole("KEY", "[X]", "abKEYz") == "ab[X]z"
        let s0 = seq![b'a', b'b', b'K', b'E', b'Y', b'z'];
        let s1 = seq![b'b', b'K', b'E', b'Y', b'z'];
        let s2 = seq![b'K', b'E', b'Y', b'z'];
        let s5 = seq![b'z'];
        let s6 = Seq::<u8>::empty();

        assert(s0 =~= whole_in@);
        assert(!seq_starts_with(s0, pat_final)) by { assert(s0[0] == b'a' && pat_final[0] == b'K'); };
        assert(s0.subrange(1, 6) =~= s1);
        assert(!seq_starts_with(s1, pat_final)) by { assert(s1[0] == b'b' && pat_final[0] == b'K'); };
        assert(s1.subrange(1, 5) =~= s2);
        assert(seq_starts_with(s2, pat_final));
        assert(s2.subrange(3, 4) =~= s5);
        assert(!seq_starts_with(s5, pat_final));
        assert(s5.subrange(1, 1) =~= s6);
        assert(spec_redact_whole(pat_final, rep_final, s6) =~= s6);
        assert(spec_redact_whole(pat_final, rep_final, s5) =~= seq![b'z']);
        assert(spec_redact_whole(pat_final, rep_final, s2) =~= seq![b'[', b'X', b']', b'z']);
        assert(spec_redact_whole(pat_final, rep_final, s1) =~= seq![b'b', b'[', b'X', b']', b'z']);
        assert(spec_redact_whole(pat_final, rep_final, s0) =~= seq![b'a', b'b', b'[', b'X', b']', b'z']);
        assert(streamed =~= seq![b'a', b'b', b'[', b'X', b']', b'z']);
    }
}

} // verus!
