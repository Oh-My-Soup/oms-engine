use vstd::prelude::*;

use crate::multi::{LiteralRule, VerifiedMultiLiteralRedactor, redact_multi_whole_exec};
#[cfg(verus_only)]
use crate::multi::{
    rules_to_spec, spec_best_match, spec_best_match_prefix, spec_redact_multi_whole,
};
#[cfg(verus_only)]
use crate::single::{seq_is_prefix, seq_starts_with};

verus! {

/// **Multi-Literal Theorem 1 (Prefix Safety)**:
/// Accumulated emitted output is a prefix of `spec_redact_multi_whole(rules, fed + suffix)`
/// for EVERY finite future byte suffix.
pub proof fn lemma_multi_streaming_prefix_safe(
    r: VerifiedMultiLiteralRedactor,
    suffix: Seq<u8>,
)
    requires
        r.well_formed(),
    ensures
        seq_is_prefix(
            r.emitted_spec(),
            spec_redact_multi_whole(r.rules_spec(), r.fed_spec() + suffix),
        ),
{
    let full = spec_redact_multi_whole(r.rules_spec(), r.fed_spec() + suffix);
    let rest = spec_redact_multi_whole(r.rules_spec(), r.tail_spec() + suffix);
    assert(full =~= r.emitted_spec() + rest);
    assert(r.emitted_spec().len() <= full.len());
    assert(full.subrange(0, r.emitted_spec().len() as int) =~= r.emitted_spec());
}

/// **Multi-Literal Theorem 2 (Bounded-Delay Progress)**:
/// Held-back lookahead tail never exceeds `max_holdback_spec()` (`<= max_pattern_len - 1` when
/// non-empty, `0` when no rules exist).
pub proof fn lemma_multi_streaming_bounded_delay(r: VerifiedMultiLiteralRedactor)
    requires
        r.well_formed(),
    ensures
        r.tail_spec().len() <= r.max_holdback_spec(),
        r.rules_spec().len() > 0 ==> r.tail_spec().len() < r.max_pattern_len_spec(),
{
}

/// **Multi-Literal Non-Vacuity Witness (Longest-Match Overlap Across Chunk Boundary)**:
/// Rules: `("AB" -> "[1]")` and `("ABCD" -> "[2]")`.
/// Input split across chunks `"xAB"` + `"CDy"`.
/// Proves that `"AB"` is NOT prematurely replaced at the end of chunk 1 (because `"ABCD"` is a
/// longer candidate sharing prefix `"AB"`!), and after chunk 2 + finish the streamed output
/// equals `"x[2]y"` — matching `redact_multi_whole_exec` and `spec_redact_multi_whole`!
pub fn verified_multi_overlap_split_witness() {
    let mut p1: Vec<u8> = Vec::new();
    p1.push(b'A');
    p1.push(b'B');
    let mut r1: Vec<u8> = Vec::new();
    r1.push(b'[');
    r1.push(b'1');
    r1.push(b']');

    let mut p2: Vec<u8> = Vec::new();
    p2.push(b'A');
    p2.push(b'B');
    p2.push(b'C');
    p2.push(b'D');
    let mut r2: Vec<u8> = Vec::new();
    r2.push(b'[');
    r2.push(b'2');
    r2.push(b']');

    let mut rules: Vec<LiteralRule> = Vec::new();
    rules.push(LiteralRule::new(p1, r1));
    rules.push(LiteralRule::new(p2, r2));

    let rules_clone = rules.clone();

    let redactor_res = VerifiedMultiLiteralRedactor::new(rules, 16);
    assert(redactor_res.is_ok());
    let mut r = redactor_res.unwrap();

    proof {
        assert(r.rules_raw_spec().len() == 2);
        assert(r.rules_raw_spec()[0].pattern@.len() == 2);
        assert(r.rules_raw_spec()[1].pattern@.len() == 4);
        assert(r.max_literal_len_spec() == 4);
        assert(r.max_holdback_spec() == 3);
    }

    let mut c1: Vec<u8> = Vec::new();
    c1.push(b'x');
    c1.push(b'A');
    c1.push(b'B');

    let mut c2: Vec<u8> = Vec::new();
    c2.push(b'C');
    c2.push(b'D');
    c2.push(b'y');

    let _out1 = r.push_chunk(&c1);
    let _b1 = r.buffered_len();
    assert(_b1 <= 3);
    let _out2 = r.push_chunk(&c2);
    let _b2 = r.buffered_len();
    assert(_b2 <= 3);

    let ghost fed_final = r.fed_spec();
    let ghost rspec = r.rules_spec();
    let _out_eof = r.finish();

    let mut whole_in: Vec<u8> = Vec::new();
    whole_in.push(b'x');
    whole_in.push(b'A');
    whole_in.push(b'B');
    whole_in.push(b'C');
    whole_in.push(b'D');
    whole_in.push(b'y');

    let whole_res = redact_multi_whole_exec(&rules_clone, &whole_in);
    assert(whole_res.is_ok());
    let _whole_out = whole_res.unwrap();

    proof {
        let streamed = _out1@ + _out2@ + _out_eof@;
        assert(fed_final =~= whole_in@);
        assert(rspec =~= rules_to_spec(rules_clone@));
        assert(streamed =~= spec_redact_multi_whole(rspec, fed_final));
        assert(streamed =~= _whole_out@);

        // Verify exact longest-match output "x[2]y"
        let s0 = seq![b'x', b'A', b'B', b'C', b'D', b'y'];
        assert(s0 =~= fed_final);
        let s1 = seq![b'A', b'B', b'C', b'D', b'y'];
        let s5 = seq![b'y'];
        let s6 = Seq::<u8>::empty();

        assert(rspec.len() == 2);
        assert(rspec[0].0 =~= seq![b'A', b'B']);
        assert(rspec[0].1 =~= seq![b'[', b'1', b']']);
        assert(rspec[1].0 =~= seq![b'A', b'B', b'C', b'D']);
        assert(rspec[1].1 =~= seq![b'[', b'2', b']']);

        assert(!seq_starts_with(s0, rspec[0].0)) by { assert(s0[0] == b'x'); };
        assert(!seq_starts_with(s0, rspec[1].0)) by { assert(s0[0] == b'x'); };
        assert(spec_best_match_prefix(rspec, s0, 0).is_none());
        assert(spec_best_match_prefix(rspec, s0, 1).is_none());
        assert(spec_best_match_prefix(rspec, s0, 2).is_none());
        assert(spec_best_match(rspec, s0).is_none());
        assert(s0.subrange(1, 6) =~= s1);

        assert(seq_starts_with(s1, rspec[0].0));
        assert(seq_starts_with(s1, rspec[1].0));
        assert(spec_best_match_prefix(rspec, s1, 0).is_none());
        assert(spec_best_match_prefix(rspec, s1, 1) == Some(0int));
        assert(spec_best_match_prefix(rspec, s1, 2) == Some(1int));
        assert(spec_best_match(rspec, s1) == Some(1int));
        assert(s1.subrange(4, 5) =~= s5);

        assert(!seq_starts_with(s5, rspec[0].0));
        assert(!seq_starts_with(s5, rspec[1].0));
        assert(spec_best_match_prefix(rspec, s5, 0).is_none());
        assert(spec_best_match_prefix(rspec, s5, 1).is_none());
        assert(spec_best_match_prefix(rspec, s5, 2).is_none());
        assert(spec_best_match(rspec, s5).is_none());
        assert(s5.subrange(1, 1) =~= s6);

        assert(spec_redact_multi_whole(rspec, s6) =~= s6);
        assert(spec_redact_multi_whole(rspec, s5) =~= seq![b'y']);
        assert(spec_redact_multi_whole(rspec, s1) =~= seq![b'[', b'2', b']', b'y']);
        assert(spec_redact_multi_whole(rspec, s0) =~= seq![b'x', b'[', b'2', b']', b'y']);
        assert(streamed =~= seq![b'x', b'[', b'2', b']', b'y']);
    }
}

} // verus!
