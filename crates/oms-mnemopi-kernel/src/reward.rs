use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

pub use crate::types::MnemopiKernelError;

verus! {

/// Basis-point full-scale constant (`10_000 bp == 1.0000`).
pub const SCORE_SCALE: u64 = 10_000;

/// Integer scale factor for 5-Voice Polyphonic Reciprocal Rank Fusion (`1_000_000 == 1.0`).
pub const RRF_SCALE: u64 = 1_000_000;

/// Standard Mnemopi RRF smoothing denominator constant (`k = 60`).
pub const DEFAULT_RRF_K: u64 = 60;

/// Maximum per-voice basis-point weight (`100_000 bp == 10.0x`), supporting standard `0..=10_000`
/// basis points and up to `10x` voice boosting with zero overflow.
pub const MAX_VOICE_WEIGHT_BP: u64 = 100_000;

/// Number of polyphonic recall voices fused by Mnemopi (`FTS`, `Vector`, `Graph`, `Fact`, `Temporal`).
pub const NUM_POLYPHONIC_VOICES: usize = 5;

// ============================================================================
// Arithmetic Lemmas for Scaled Integer Division
// ============================================================================

/// When `0 < den` and `num <= den`, `(num * scale) / den <= scale`.
pub proof fn lemma_div_bounded_by_scale(num: nat, den: nat, scale: nat)
    requires
        den > 0,
        num <= den,
    ensures
        (num * scale) / den <= scale,
{
    assert(num * scale <= den * scale) by (nonlinear_arith)
        requires
            num <= den;
    assert((num * scale) / den <= scale) by (nonlinear_arith)
        requires
            den > 0,
            num * scale <= den * scale;
}

/// Integer floor division is antitone in a positive denominator (`0 < d1 <= d2 ==> num / d2 <= num / d1`).
pub proof fn lemma_div_antitone_in_denom(num: nat, d1: nat, d2: nat)
    requires
        0 < d1,
        d1 <= d2,
    ensures
        num / d2 <= num / d1,
{
    let q2: nat = num / d2;
    assert(q2 * d2 <= num) by (nonlinear_arith)
        requires
            d2 > 0,
            q2 == num / d2;
    assert(q2 * d1 <= num) by (nonlinear_arith)
        requires
            d1 <= d2,
            q2 * d2 <= num;
    assert(q2 <= num / d1) by (nonlinear_arith)
        requires
            d1 > 0,
            q2 * d1 <= num;
}

/// Laplace-smoothed empirical rate `(a * scale) / b` (with `a <= b`, `b > 0`) never decreases
/// when recording one additional helpful observation (`a -> a + 1`, `b -> b + 1`).
pub proof fn lemma_laplace_rate_monotonic_in_helpful(a: nat, b: nat, scale: nat)
    requires
        b > 0,
        a <= b,
    ensures
        (a * scale) / b <= ((a + 1) * scale) / (b + 1),
{
    let q: nat = (a * scale) / b;
    assert(q * b <= a * scale) by (nonlinear_arith)
        requires
            b > 0,
            q == (a * scale) / b;
    lemma_div_bounded_by_scale(a, b, scale);
    assert(q <= scale);
    assert(q * (b + 1) <= (a + 1) * scale) by (nonlinear_arith)
        requires
            q * b <= a * scale,
            q <= scale;
    assert(q <= ((a + 1) * scale) / (b + 1)) by (nonlinear_arith)
        requires
            b + 1 > 0,
            q * (b + 1) <= (a + 1) * scale;
}

// ============================================================================
// Verified Integer-Scaled RewardLedger Counter & Conservative Lower-Bound Scorer
// ============================================================================

/// Checked feedback accumulator for an episode or procedural memory trace.
#[derive(Debug, Clone, Copy)]
pub struct RewardCounter {
    pub helpful: u64,
    pub harmful: u64,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for RewardCounter {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for RewardCounter {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.helpful == other.helpful && self.harmful == other.harmful
    }
}

impl Eq for RewardCounter {}

/// Pure specification of valid prior + margin parameters for reward scoring.
pub open spec fn valid_reward_params_spec(
    helpful: nat,
    harmful: nat,
    prior_helpful: nat,
    prior_total: nat,
    safety_margin_bp: nat,
) -> bool {
    &&& prior_helpful <= prior_total
    &&& safety_margin_bp <= (SCORE_SCALE as nat)
    &&& helpful + harmful + prior_total > 0
}

/// Pure specification of the Laplace-smoothed empirical helpful rate in basis points (`0..=10_000`):
/// `((helpful + prior_helpful) * SCORE_SCALE) / (helpful + harmful + prior_total)`.
pub open spec fn smoothed_empirical_rate_bp_spec(
    helpful: nat,
    harmful: nat,
    prior_helpful: nat,
    prior_total: nat,
) -> nat {
    let num: nat = helpful + prior_helpful;
    let den: nat = helpful + harmful + prior_total;
    if den == 0 {
        0
    } else {
        (num * (SCORE_SCALE as nat)) / den
    }
}

/// Pure specification of sample-size-decaying uncertainty penalty in basis points:
/// `(safety_margin_bp * max(prior_total, 1)) / (helpful + harmful + prior_total)`.
pub open spec fn uncertainty_penalty_bp_spec(
    helpful: nat,
    harmful: nat,
    prior_total: nat,
    safety_margin_bp: nat,
) -> nat {
    let den: nat = helpful + harmful + prior_total;
    let prior_weight: nat = if prior_total == 0 { 1 } else { prior_total };
    if den == 0 {
        0
    } else {
        (safety_margin_bp * prior_weight) / den
    }
}

/// Pure specification of the conservative reward lower-bound score in basis points (`0..=10_000`).
pub open spec fn conservative_reward_score_bp_spec(
    helpful: nat,
    harmful: nat,
    prior_helpful: nat,
    prior_total: nat,
    safety_margin_bp: nat,
) -> nat {
    let rate = smoothed_empirical_rate_bp_spec(helpful, harmful, prior_helpful, prior_total);
    let penalty = uncertainty_penalty_bp_spec(helpful, harmful, prior_total, safety_margin_bp);
    if rate >= penalty {
        (rate - penalty) as nat
    } else {
        0
    }
}

impl RewardCounter {
    /// Construct a fresh zero-initialized [`RewardCounter`].
    pub const fn new() -> (res: Self)
        ensures
            res.helpful == 0,
            res.harmful == 0,
    {
        RewardCounter {
            helpful: 0,
            harmful: 0,
        }
    }

    /// Construct a [`RewardCounter`] from explicit `(helpful, harmful)` counts.
    pub const fn from_counts(helpful: u64, harmful: u64) -> (res: Self)
        ensures
            res.helpful == helpful,
            res.harmful == harmful,
    {
        RewardCounter { helpful, harmful }
    }

    /// Record one helpful feedback observation without `u64` wraparound.
    pub fn record_helpful(&mut self) -> (res: Result<u64, MnemopiKernelError>)
        ensures
            old(self).helpful == u64::MAX ==> (
                res == Err::<u64, MnemopiKernelError>(MnemopiKernelError::CounterOverflow)
                && *final(self) == *old(self)
            ),
            old(self).helpful < u64::MAX ==> (
                res == Ok::<u64, MnemopiKernelError>((old(self).helpful + 1) as u64)
                && final(self).helpful == (old(self).helpful + 1) as u64
                && final(self).harmful == old(self).harmful
            ),
    {
        if self.helpful == u64::MAX {
            Err(MnemopiKernelError::CounterOverflow)
        } else {
            self.helpful = self.helpful + 1;
            Ok(self.helpful)
        }
    }

    /// Record one harmful feedback observation without `u64` wraparound.
    pub fn record_harmful(&mut self) -> (res: Result<u64, MnemopiKernelError>)
        ensures
            old(self).harmful == u64::MAX ==> (
                res == Err::<u64, MnemopiKernelError>(MnemopiKernelError::CounterOverflow)
                && *final(self) == *old(self)
            ),
            old(self).harmful < u64::MAX ==> (
                res == Ok::<u64, MnemopiKernelError>((old(self).harmful + 1) as u64)
                && final(self).harmful == (old(self).harmful + 1) as u64
                && final(self).helpful == old(self).helpful
            ),
    {
        if self.harmful == u64::MAX {
            Err(MnemopiKernelError::CounterOverflow)
        } else {
            self.harmful = self.harmful + 1;
            Ok(self.harmful)
        }
    }

    /// Compute the Laplace-smoothed empirical helpful rate
    /// `((helpful + prior_helpful) * 10_000) / (helpful + harmful + prior_total)`
    /// via widened `u128` arithmetic with zero overflow and guaranteed `[0, 10_000]` range.
    pub fn smoothed_empirical_rate_bp(
        &self,
        prior_helpful: u64,
        prior_total: u64,
    ) -> (res: Result<u64, MnemopiKernelError>)
        ensures
            (prior_helpful > prior_total
                || (self.helpful as nat) + (self.harmful as nat) + (prior_total as nat) == 0)
                ==> res == Err::<u64, MnemopiKernelError>(MnemopiKernelError::InvalidPriorParameters),
            (prior_helpful <= prior_total
                && (self.helpful as nat) + (self.harmful as nat) + (prior_total as nat) > 0)
                ==> {
                    &&& res.is_ok()
                    &&& res.unwrap() <= SCORE_SCALE
                    &&& (res.unwrap() as nat) == smoothed_empirical_rate_bp_spec(
                        self.helpful as nat,
                        self.harmful as nat,
                        prior_helpful as nat,
                        prior_total as nat,
                    )
                },
    {
        if prior_helpful > prior_total {
            return Err(MnemopiKernelError::InvalidPriorParameters);
        }
        let h128: u128 = self.helpful as u128;
        let m128: u128 = self.harmful as u128;
        let ph128: u128 = prior_helpful as u128;
        let pt128: u128 = prior_total as u128;

        let den128: u128 = h128 + m128 + pt128;
        if den128 == 0 {
            return Err(MnemopiKernelError::InvalidPriorParameters);
        }
        let num128: u128 = h128 + ph128;
        proof {
            assert((num128 as nat) * (SCORE_SCALE as nat) <= (u128::MAX as nat)) by (nonlinear_arith)
                requires
                    (num128 as nat) <= 2 * (u64::MAX as nat);
        }
        let scaled128: u128 = num128 * (SCORE_SCALE as u128);
        let rate128: u128 = scaled128 / den128;

        proof {
            lemma_div_bounded_by_scale(
                num128 as nat,
                den128 as nat,
                SCORE_SCALE as nat,
            );
            assert((rate128 as nat) == ((num128 as nat) * (SCORE_SCALE as nat)) / (den128 as nat));
            assert((rate128 as nat) <= (SCORE_SCALE as nat));
        }

        Ok(rate128 as u64)
    }

    /// Compute the verified conservative lower-bound reward score in basis points (`0..=10_000`)
    /// using widened `u128` arithmetic:
    /// - Zero integer overflow across all `u64` inputs,
    /// - Guaranteed bounded output `0 <= score <= 10_000`,
    /// - Monotonically non-decreasing under `record_helpful` (`helpful -> helpful + 1`).
    pub fn conservative_reward_score_bp(
        &self,
        prior_helpful: u64,
        prior_total: u64,
        safety_margin_bp: u64,
    ) -> (res: Result<u64, MnemopiKernelError>)
        ensures
            !valid_reward_params_spec(
                self.helpful as nat,
                self.harmful as nat,
                prior_helpful as nat,
                prior_total as nat,
                safety_margin_bp as nat,
            ) ==> res == Err::<u64, MnemopiKernelError>(MnemopiKernelError::InvalidPriorParameters),
            valid_reward_params_spec(
                self.helpful as nat,
                self.harmful as nat,
                prior_helpful as nat,
                prior_total as nat,
                safety_margin_bp as nat,
            ) ==> {
                &&& res.is_ok()
                &&& res.unwrap() <= SCORE_SCALE
                &&& (res.unwrap() as nat) == conservative_reward_score_bp_spec(
                    self.helpful as nat,
                    self.harmful as nat,
                    prior_helpful as nat,
                    prior_total as nat,
                    safety_margin_bp as nat,
                )
            },
    {
        if prior_helpful > prior_total || safety_margin_bp > SCORE_SCALE {
            return Err(MnemopiKernelError::InvalidPriorParameters);
        }
        let h128: u128 = self.helpful as u128;
        let m128: u128 = self.harmful as u128;
        let ph128: u128 = prior_helpful as u128;
        let pt128: u128 = prior_total as u128;
        let margin128: u128 = safety_margin_bp as u128;

        let den128: u128 = h128 + m128 + pt128;
        if den128 == 0 {
            return Err(MnemopiKernelError::InvalidPriorParameters);
        }

        let num128: u128 = h128 + ph128;
        let prior_weight128: u128 = if prior_total == 0 { 1u128 } else { pt128 };
        proof {
            assert((num128 as nat) * (SCORE_SCALE as nat) <= (u128::MAX as nat)) by (nonlinear_arith)
                requires
                    (num128 as nat) <= 2 * (u64::MAX as nat);
            assert((margin128 as nat) * (prior_weight128 as nat) <= (u128::MAX as nat)) by (nonlinear_arith)
                requires
                    (margin128 as nat) <= (SCORE_SCALE as nat),
                    (prior_weight128 as nat) <= (u64::MAX as nat);
        }
        let rate128: u128 = (num128 * (SCORE_SCALE as u128)) / den128;
        let penalty128: u128 = (margin128 * prior_weight128) / den128;

        proof {
            lemma_div_bounded_by_scale(
                num128 as nat,
                den128 as nat,
                SCORE_SCALE as nat,
            );
            assert((rate128 as nat) <= (SCORE_SCALE as nat));
        }

        let score128: u128 = if rate128 >= penalty128 {
            rate128 - penalty128
        } else {
            0u128
        };

        Ok(score128 as u64)
    }
}

// ============================================================================
// Verified 5-Voice Polyphonic Reciprocal Rank Fusion (RRF) Ranker
// ============================================================================

/// Pure specification of a single voice's weighted RRF contribution:
/// `floor((weight_bp * RRF_SCALE) / ((k + rank_1based) * SCORE_SCALE))`.
pub open spec fn rrf_term_spec(weight_bp: nat, k: nat, rank_1based: nat) -> nat {
    if rank_1based == 0 {
        0
    } else {
        (weight_bp * (RRF_SCALE as nat)) / ((k + rank_1based) * (SCORE_SCALE as nat))
    }
}

/// Pure specification of a single optional voice contribution (`0` when `None`).
pub open spec fn rrf_optional_voice_spec(weight_bp: nat, k: nat, rank_opt: Option<u64>) -> nat {
    match rank_opt {
        None => 0,
        Some(r) => rrf_term_spec(weight_bp, k, r as nat),
    }
}

/// Pure specification of 5-voice Reciprocal Rank Fusion across all 5 Mnemopi recall channels.
pub open spec fn fuse_five_voices_spec(
    weights_bp: [u64; 5],
    ranks: [Option<u64>; 5],
    k: u64,
) -> nat {
    rrf_optional_voice_spec(weights_bp[0] as nat, k as nat, ranks[0])
        + rrf_optional_voice_spec(weights_bp[1] as nat, k as nat, ranks[1])
        + rrf_optional_voice_spec(weights_bp[2] as nat, k as nat, ranks[2])
        + rrf_optional_voice_spec(weights_bp[3] as nat, k as nat, ranks[3])
        + rrf_optional_voice_spec(weights_bp[4] as nat, k as nat, ranks[4])
}

/// Pure specification of parameter validity for `fuse_five_voices`.
pub open spec fn valid_five_voice_inputs_spec(
    weights_bp: [u64; 5],
    ranks: [Option<u64>; 5],
) -> bool {
    &&& weights_bp[0] <= MAX_VOICE_WEIGHT_BP
    &&& weights_bp[1] <= MAX_VOICE_WEIGHT_BP
    &&& weights_bp[2] <= MAX_VOICE_WEIGHT_BP
    &&& weights_bp[3] <= MAX_VOICE_WEIGHT_BP
    &&& weights_bp[4] <= MAX_VOICE_WEIGHT_BP
    &&& (match ranks[0] { None => true, Some(r) => r >= 1 })
    &&& (match ranks[1] { None => true, Some(r) => r >= 1 })
    &&& (match ranks[2] { None => true, Some(r) => r >= 1 })
    &&& (match ranks[3] { None => true, Some(r) => r >= 1 })
    &&& (match ranks[4] { None => true, Some(r) => r >= 1 })
}

/// Upper bound lemma for `rrf_term_spec`.
pub proof fn lemma_rrf_term_upper_bound(weight_bp: nat, k: nat, rank_1based: nat)
    requires
        weight_bp <= (MAX_VOICE_WEIGHT_BP as nat),
        rank_1based >= 1,
    ensures
        rrf_term_spec(weight_bp, k, rank_1based) <= 10 * (RRF_SCALE as nat),
        weight_bp <= (SCORE_SCALE as nat) ==> rrf_term_spec(weight_bp, k, rank_1based) <= (RRF_SCALE as nat),
{
    let num: nat = weight_bp * (RRF_SCALE as nat);
    let d1: nat = SCORE_SCALE as nat;
    let d2: nat = (k + rank_1based) * (SCORE_SCALE as nat);
    assert(d2 >= d1) by (nonlinear_arith)
        requires
            rank_1based >= 1,
            d1 == (SCORE_SCALE as nat),
            d2 == (k + rank_1based) * (SCORE_SCALE as nat);
    lemma_div_antitone_in_denom(num, d1, d2);
    assert(num / d1 <= 10 * (RRF_SCALE as nat)) by (nonlinear_arith)
        requires
            weight_bp <= 100_000,
            num == weight_bp * 1_000_000,
            d1 == 10_000;
    if weight_bp <= (SCORE_SCALE as nat) {
        assert(num / d1 <= (RRF_SCALE as nat)) by (nonlinear_arith)
            requires
                weight_bp <= 10_000,
                num == weight_bp * 1_000_000,
                d1 == 10_000;
    }
}

/// Compute a single voice's weighted Reciprocal Rank Fusion term in widened `u128` arithmetic:
/// `((weight_bp * 1_000_000) / ((k + rank_1based) * 10_000))`.
pub fn rrf_term(
    weight_bp: u64,
    k: u64,
    rank_1based: u64,
) -> (res: Result<u64, MnemopiKernelError>)
    ensures
        (rank_1based == 0 || weight_bp > MAX_VOICE_WEIGHT_BP) ==>
            res == Err::<u64, MnemopiKernelError>(MnemopiKernelError::InvalidRrfParameter),
        (rank_1based >= 1 && weight_bp <= MAX_VOICE_WEIGHT_BP) ==> {
            &&& res.is_ok()
            &&& (res.unwrap() as nat) == rrf_term_spec(weight_bp as nat, k as nat, rank_1based as nat)
            &&& res.unwrap() <= 10 * RRF_SCALE
            &&& (weight_bp <= SCORE_SCALE ==> res.unwrap() <= RRF_SCALE)
        },
{
    if rank_1based == 0 || weight_bp > MAX_VOICE_WEIGHT_BP {
        return Err(MnemopiKernelError::InvalidRrfParameter);
    }

    let rank_sum128: u128 = (k as u128) + (rank_1based as u128);
    proof {
        assert((weight_bp as nat) * (RRF_SCALE as nat) <= (u128::MAX as nat)) by (nonlinear_arith)
            requires
                (weight_bp as nat) <= (MAX_VOICE_WEIGHT_BP as nat);
        assert((rank_sum128 as nat) * (SCORE_SCALE as nat) > 0
            && (rank_sum128 as nat) * (SCORE_SCALE as nat) <= (u128::MAX as nat)) by (nonlinear_arith)
            requires
                1 <= (rank_sum128 as nat),
                (rank_sum128 as nat) <= 2 * (u64::MAX as nat);
    }
    let num128: u128 = (weight_bp as u128) * (RRF_SCALE as u128);
    let den128: u128 = rank_sum128 * (SCORE_SCALE as u128);
    let term128: u128 = num128 / den128;

    proof {
        lemma_rrf_term_upper_bound(weight_bp as nat, k as nat, rank_1based as nat);
        assert((term128 as nat) == rrf_term_spec(weight_bp as nat, k as nat, rank_1based as nat));
    }

    Ok(term128 as u64)
}

/// Fuse 5 polyphonic recall voices (`FTS`, `Vector`, `Graph`, `Fact`, `Temporal`) via checked
/// Reciprocal Rank Fusion with zero overflow.
pub fn fuse_five_voices(
    weights_bp: [u64; 5],
    ranks: [Option<u64>; 5],
    k: u64,
) -> (res: Result<u64, MnemopiKernelError>)
    ensures
        !valid_five_voice_inputs_spec(weights_bp, ranks) ==>
            res == Err::<u64, MnemopiKernelError>(MnemopiKernelError::InvalidRrfParameter),
        valid_five_voice_inputs_spec(weights_bp, ranks) ==> {
            &&& res.is_ok()
            &&& (res.unwrap() as nat) == fuse_five_voices_spec(weights_bp, ranks, k)
            &&& res.unwrap() <= 50 * RRF_SCALE
            &&& ((weights_bp[0] <= SCORE_SCALE
                && weights_bp[1] <= SCORE_SCALE
                && weights_bp[2] <= SCORE_SCALE
                && weights_bp[3] <= SCORE_SCALE
                && weights_bp[4] <= SCORE_SCALE)
                ==> res.unwrap() <= 5 * RRF_SCALE)
        },
{
    if weights_bp[0] > MAX_VOICE_WEIGHT_BP
        || weights_bp[1] > MAX_VOICE_WEIGHT_BP
        || weights_bp[2] > MAX_VOICE_WEIGHT_BP
        || weights_bp[3] > MAX_VOICE_WEIGHT_BP
        || weights_bp[4] > MAX_VOICE_WEIGHT_BP
    {
        return Err(MnemopiKernelError::InvalidRrfParameter);
    }

    let t0: u64 = match ranks[0] {
        None => 0u64,
        Some(r) => match rrf_term(weights_bp[0], k, r) {
            Ok(v) => v,
            Err(e) => return Err(e),
        },
    };
    let t1: u64 = match ranks[1] {
        None => 0u64,
        Some(r) => match rrf_term(weights_bp[1], k, r) {
            Ok(v) => v,
            Err(e) => return Err(e),
        },
    };
    let t2: u64 = match ranks[2] {
        None => 0u64,
        Some(r) => match rrf_term(weights_bp[2], k, r) {
            Ok(v) => v,
            Err(e) => return Err(e),
        },
    };
    let t3: u64 = match ranks[3] {
        None => 0u64,
        Some(r) => match rrf_term(weights_bp[3], k, r) {
            Ok(v) => v,
            Err(e) => return Err(e),
        },
    };
    let t4: u64 = match ranks[4] {
        None => 0u64,
        Some(r) => match rrf_term(weights_bp[4], k, r) {
            Ok(v) => v,
            Err(e) => return Err(e),
        },
    };

    let total: u64 = t0 + t1 + t2 + t3 + t4;
    Ok(total)
}

} // verus!
