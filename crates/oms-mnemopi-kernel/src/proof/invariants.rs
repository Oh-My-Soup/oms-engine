use vstd::prelude::*;

use crate::belief::{
    BeliefEpoch, BeliefId, BeliefLedgerState, MAX_CONFIDENCE_BP, SubjectSlotHash,
};
#[cfg(verus_only)]
use crate::belief::BeliefStatus;
use crate::reward::{DEFAULT_RRF_K, RewardCounter, fuse_five_voices, rrf_term};
#[cfg(verus_only)]
use crate::reward::{
    MAX_VOICE_WEIGHT_BP, RRF_SCALE, SCORE_SCALE, conservative_reward_score_bp_spec,
    fuse_five_voices_spec, lemma_div_antitone_in_denom, lemma_laplace_rate_monotonic_in_helpful,
    rrf_optional_voice_spec, rrf_term_spec, smoothed_empirical_rate_bp_spec,
    uncertainty_penalty_bp_spec, valid_five_voice_inputs_spec, valid_reward_params_spec,
};
use crate::types::MnemopiKernelError;

verus! {

/// Sum type enumerating every mutating transition of [`BeliefLedgerState`] for universal
/// inductive step verification (`Inv && Step ==> Inv`).
#[derive(Debug, Clone, Copy)]
pub enum BeliefTransitionStep {
    AdvanceEpoch,
    AssertSuperseding {
        subject_slot: SubjectSlotHash,
        confidence_bp: u16,
    },
    AssertContradicting {
        contradicted_id: BeliefId,
        subject_slot: SubjectSlotHash,
        confidence_bp: u16,
    },
    Retract {
        target_id: BeliefId,
    },
}

// ============================================================================
// Theorem 1 — Inductive Invariant & Acyclic Supersession/Contradiction Chains
// ============================================================================

/// **Theorem 1a (`Init ==> Inv`)**:
/// Constructing an empty [`BeliefLedgerState`] establishes `inv()`.
pub fn theorem_1_init_establishes_inv(initial_epoch: BeliefEpoch) -> (res: BeliefLedgerState)
    ensures
        res.inv(),
        res.current_epoch == initial_epoch,
        res.entries@.len() == 0,
{
    BeliefLedgerState::new(initial_epoch)
}

/// **Theorem 1b (`Inv && Step ==> Inv` and Clock/Length Monotonicity)**:
/// Executing ANY mutating transition on [`BeliefLedgerState`] preserves `inv()`,
/// never decreases `current_epoch`, and never shrinks `entries.len()`.
pub fn theorem_1_step_preserves_inv_and_monotonicity(
    ledger: &mut BeliefLedgerState,
    step: BeliefTransitionStep,
) -> (res: Result<(), MnemopiKernelError>)
    requires
        old(ledger).inv(),
    ensures
        final(ledger).inv(),
        final(ledger).current_epoch.0 >= old(ledger).current_epoch.0,
        final(ledger).entries@.len() >= old(ledger).entries@.len(),
        res.is_err() ==> *final(ledger) == *old(ledger),
{
    match step {
        BeliefTransitionStep::AdvanceEpoch => match ledger.advance_epoch() {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
        BeliefTransitionStep::AssertSuperseding {
            subject_slot,
            confidence_bp,
        } => match ledger.assert_superseding_belief(subject_slot, confidence_bp) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
        BeliefTransitionStep::AssertContradicting {
            contradicted_id,
            subject_slot,
            confidence_bp,
        } => match ledger.assert_contradicting_belief(contradicted_id, subject_slot, confidence_bp)
        {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
        BeliefTransitionStep::Retract { target_id } => match ledger.retract_belief(target_id) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
    }
}

/// Pure specification of a valid causal successor chain `chain[0] -> chain[1] -> ... -> chain[n-1]`
/// where every `chain[m]` exists in `ledger` and is `Superseded` or `Contradicted` by `chain[m + 1]`.
pub open spec fn is_causal_successor_chain_spec(
    ledger: &BeliefLedgerState,
    chain: Seq<BeliefId>,
) -> bool {
    &&& chain.len() >= 2
    &&& forall|m: int| #![trigger chain[m]]
        0 <= m < chain.len() - 1 ==> {
            let id = chain[m];
            let next_id = chain[m + 1];
            &&& 1 <= (id.0 as int) <= ledger.entries@.len()
            &&& ledger.entries@[(id.0 - 1) as int].status.successor_id_spec() == Some(next_id)
        }
}

/// **Theorem 1c (Impossibility of Belief Supersession / Contradiction Cycles)**:
/// Under `ledger.inv()`, any causal chain `chain[0] -> ... -> chain[n-1]` (`n >= 2`) of
/// `Superseded` / `Contradicted` links has strictly increasing IDs `chain[0].0 < chain[n-1].0`,
/// proving `chain[0] != chain[n - 1]` (zero cycles of any length!).
pub proof fn lemma_theorem_1_no_supersession_cycles(
    ledger: &BeliefLedgerState,
    chain: Seq<BeliefId>,
)
    requires
        ledger.inv(),
        is_causal_successor_chain_spec(ledger, chain),
    ensures
        chain[0].0 < chain[chain.len() - 1].0,
        chain[0] != chain[chain.len() - 1],
    decreases chain.len(),
{
    let n = chain.len();
    assert(0 <= 0 < n - 1);
    let first = chain[0];
    let second = chain[1];
    let first_idx = (first.0 - 1) as int;
    assert(BeliefLedgerState::entry_inv_at(
        ledger.entries@[first_idx],
        first_idx,
        ledger.entries@.len(),
        ledger.current_epoch,
    ));
    assert(first.0 < second.0);

    if n > 2 {
        let tail = chain.subrange(1, n as int);
        assert(tail.len() == n - 1);
        assert forall|m: int| #![trigger tail[m]]
            0 <= m < tail.len() - 1 implies {
                let id = tail[m];
                let next_id = tail[m + 1];
                &&& 1 <= (id.0 as int) <= ledger.entries@.len()
                &&& ledger.entries@[(id.0 - 1) as int].status.successor_id_spec() == Some(next_id)
            } by
        {
            assert(tail[m] == chain[m + 1]);
            assert(tail[m + 1] == chain[m + 2]);
            assert(0 <= m + 1 < chain.len() - 1);
        };
        lemma_theorem_1_no_supersession_cycles(ledger, tail);
        assert(tail[0] == second);
        assert(tail[tail.len() - 1] == chain[n - 1]);
    }
}

// ============================================================================
// Theorem 2 — Single Active Uncontested Slot Invariant
// ============================================================================

/// **Theorem 2a (At Most One Active Belief Per `SubjectSlotHash`)**:
/// In any `ledger.inv()` state, any two `Active` entries sharing `subject_slot` have the same
/// index and the same `BeliefId`.
pub proof fn lemma_theorem_2_at_most_one_active_per_slot(
    ledger: &BeliefLedgerState,
    slot: SubjectSlotHash,
    i: int,
    j: int,
)
    requires
        ledger.inv(),
        0 <= i < ledger.entries@.len(),
        0 <= j < ledger.entries@.len(),
        ledger.entries@[i].subject_slot == slot,
        ledger.entries@[j].subject_slot == slot,
        ledger.entries@[i].status.is_active_spec(),
        ledger.entries@[j].status.is_active_spec(),
    ensures
        i == j,
        ledger.entries@[i].id == ledger.entries@[j].id,
{
    if i < j {
        assert(!(ledger.entries@[i].status.is_active_spec()
            && ledger.entries@[j].status.is_active_spec()));
    } else if j < i {
        assert(!(ledger.entries@[j].status.is_active_spec()
            && ledger.entries@[i].status.is_active_spec()));
    }
}

/// **Theorem 2b (Executable Supersession Replaces Prior Active Claim on Slot)**:
/// Asserting a new belief on `slot` supersedes any prior active belief on `slot` and guarantees
/// `active_belief_for_slot(slot)` uniquely returns the newly inserted belief.
pub fn verified_theorem_2_supersession_replaces_prior_active(
    ledger: &mut BeliefLedgerState,
    slot: SubjectSlotHash,
    confidence_bp: u16,
) -> (res: Result<BeliefId, MnemopiKernelError>)
    requires
        old(ledger).inv(),
    ensures
        final(ledger).inv(),
        res.is_ok() ==> {
            let new_id = res.unwrap();
            let active_opt = final(ledger).entries@[(new_id.0 - 1) as int];
            &&& active_opt.id == new_id
            &&& active_opt.subject_slot == slot
            &&& active_opt.status == BeliefStatus::Active
            &&& (forall|i: int| #![trigger final(ledger).entries@[i]]
                0 <= i < final(ledger).entries@.len()
                    && final(ledger).entries@[i].subject_slot == slot
                    && final(ledger).entries@[i].status.is_active_spec()
                    ==> final(ledger).entries@[i].id == new_id)
        },
{
    let id = match ledger.assert_superseding_belief(slot, confidence_bp) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let _looked_up = ledger.active_belief_for_slot(slot);
    assert(_looked_up.is_some());
    assert(_looked_up.unwrap().id == id);
    Ok(id)
}

// ============================================================================
// Theorem 3 — Contradiction, Supersession & Retraction Recall Suppression
// ============================================================================

/// **Theorem 3 (Zero Non-Active Leak Into Recall)**:
/// Every `BeliefId` returned by `filter_recallable_belief_ids` is strictly `BeliefStatus::Active`;
/// zero `Contradicted`, `Superseded`, or `Retracted` beliefs ever appear in the output.
pub fn verified_theorem_3_recall_suppression_sound_and_complete(
    ledger: &BeliefLedgerState,
) -> (res: Vec<BeliefId>)
    requires
        ledger.inv(),
    ensures
        forall|p: int| #![trigger res@[p]]
            0 <= p < res@.len() ==> {
                let idx = (res@[p].0 - 1) as int;
                &&& 0 <= idx < ledger.entries@.len()
                &&& ledger.entries@[idx].status == BeliefStatus::Active
                &&& !ledger.entries@[idx].status.is_contradicted_spec()
                &&& !ledger.entries@[idx].status.is_superseded_spec()
                &&& !ledger.entries@[idx].status.is_retracted_spec()
            },
        forall|i: int| #![trigger ledger.entries@[i]]
            0 <= i < ledger.entries@.len() && !ledger.entries@[i].status.is_active_spec()
                ==> !res@.contains(ledger.entries@[i].id),
        forall|i: int| #![trigger ledger.entries@[i]]
            0 <= i < ledger.entries@.len() && ledger.entries@[i].status.is_active_spec()
                ==> res@.contains(ledger.entries@[i].id),
{
    let out = ledger.filter_recallable_belief_ids();
    proof {
        assert forall|i: int| #![trigger ledger.entries@[i]]
            0 <= i < ledger.entries@.len() && !ledger.entries@[i].status.is_active_spec()
            implies !out@.contains(ledger.entries@[i].id) by
        {
            assert(BeliefLedgerState::entry_inv_at(
                ledger.entries@[i],
                i,
                ledger.entries@.len(),
                ledger.current_epoch,
            ));
            if out@.contains(ledger.entries@[i].id) {
                let p = choose|p: int| 0 <= p < out@.len() && out@[p] == ledger.entries@[i].id;
                assert((out@[p].0 - 1) as int == i);
                assert(ledger.entries@[i].status == BeliefStatus::Active);
            }
        };
    }
    out
}

// ============================================================================
// Theorem 4 — Reward Ledger Bounds & Helpful-Feedback Monotonicity
// ============================================================================

/// **Theorem 4a (Helpful-Feedback Monotonicity of Smoothed Rate & Conservative Score)**:
/// Recording one additional helpful outcome (`helpful -> helpful + 1`) with fixed `harmful`,
/// `prior_helpful <= prior_total`, and `safety_margin_bp <= 10_000`:
/// 1. Never decreases `smoothed_empirical_rate_bp_spec`,
/// 2. Never increases `uncertainty_penalty_bp_spec`,
/// 3. Never decreases `conservative_reward_score_bp_spec`,
/// 4. Keeps all scores bounded in `0..=SCORE_SCALE` (`10_000`).
pub proof fn lemma_theorem_4_helpful_feedback_monotonicity(
    helpful: nat,
    harmful: nat,
    prior_helpful: nat,
    prior_total: nat,
    safety_margin_bp: nat,
)
    requires
        valid_reward_params_spec(helpful, harmful, prior_helpful, prior_total, safety_margin_bp),
    ensures
        valid_reward_params_spec(
            helpful + 1,
            harmful,
            prior_helpful,
            prior_total,
            safety_margin_bp,
        ),
        smoothed_empirical_rate_bp_spec(helpful, harmful, prior_helpful, prior_total)
            <= smoothed_empirical_rate_bp_spec(helpful + 1, harmful, prior_helpful, prior_total),
        uncertainty_penalty_bp_spec(helpful + 1, harmful, prior_total, safety_margin_bp)
            <= uncertainty_penalty_bp_spec(helpful, harmful, prior_total, safety_margin_bp),
        conservative_reward_score_bp_spec(
            helpful,
            harmful,
            prior_helpful,
            prior_total,
            safety_margin_bp,
        ) <= conservative_reward_score_bp_spec(
            helpful + 1,
            harmful,
            prior_helpful,
            prior_total,
            safety_margin_bp,
        ),
        conservative_reward_score_bp_spec(
            helpful + 1,
            harmful,
            prior_helpful,
            prior_total,
            safety_margin_bp,
        ) <= (SCORE_SCALE as nat),
{
    let a: nat = helpful + prior_helpful;
    let b: nat = helpful + harmful + prior_total;
    assert(b > 0);
    assert(a <= b);
    lemma_laplace_rate_monotonic_in_helpful(a, b, SCORE_SCALE as nat);

    let prior_weight: nat = if prior_total == 0 { 1 } else { prior_total };
    lemma_div_antitone_in_denom(safety_margin_bp * prior_weight, b, b + 1);

    let r1 = smoothed_empirical_rate_bp_spec(helpful + 1, harmful, prior_helpful, prior_total);
    assert(((a + 1) * (SCORE_SCALE as nat)) <= ((b + 1) * (SCORE_SCALE as nat))) by (nonlinear_arith)
        requires
            a + 1 <= b + 1;
    assert(r1 <= (SCORE_SCALE as nat)) by (nonlinear_arith)
        requires
            b + 1 > 0,
            r1 == ((a + 1) * (SCORE_SCALE as nat)) / (b + 1),
            ((a + 1) * (SCORE_SCALE as nat)) <= ((b + 1) * (SCORE_SCALE as nat));
}

/// **Theorem 4b (Executable Helpful-Feedback Monotonicity)**:
/// Computing `(rate_before, score_before)`, calling `record_helpful()`, and computing
/// `(rate_after, score_after)` guarantees `rate_after >= rate_before` and
/// `score_after >= score_before` with `0 <= score_after <= 10_000`.
pub fn verified_theorem_4_exec_helpful_monotonicity(
    counter: &mut RewardCounter,
    prior_helpful: u64,
    prior_total: u64,
    safety_margin_bp: u64,
) -> (res: Result<(u64, u64, u64, u64), MnemopiKernelError>)
    ensures
        (old(counter).helpful < u64::MAX
            && valid_reward_params_spec(
                old(counter).helpful as nat,
                old(counter).harmful as nat,
                prior_helpful as nat,
                prior_total as nat,
                safety_margin_bp as nat,
            )) ==> res.is_ok(),
        res.is_ok() ==> {
            let (rate_before, rate_after, score_before, score_after) = res.unwrap();
            &&& rate_before <= rate_after
            &&& rate_after <= SCORE_SCALE
            &&& score_before <= score_after
            &&& score_after <= SCORE_SCALE
        },
{
    let rate_before = match counter.smoothed_empirical_rate_bp(prior_helpful, prior_total) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let score_before =
        match counter.conservative_reward_score_bp(prior_helpful, prior_total, safety_margin_bp) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
    let ghost h_old = counter.helpful as nat;
    let ghost m_old = counter.harmful as nat;
    match counter.record_helpful() {
        Ok(_) => {}
        Err(e) => return Err(e),
    }
    proof {
        lemma_theorem_4_helpful_feedback_monotonicity(
            h_old,
            m_old,
            prior_helpful as nat,
            prior_total as nat,
            safety_margin_bp as nat,
        );
    }
    let rate_after = match counter.smoothed_empirical_rate_bp(prior_helpful, prior_total) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let score_after =
        match counter.conservative_reward_score_bp(prior_helpful, prior_total, safety_margin_bp) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
    Ok((rate_before, rate_after, score_before, score_after))
}

// ============================================================================
// Theorem 5 — 5-Voice Polyphonic RRF Rank & Voice-Inclusion Monotonicity
// ============================================================================

/// **Theorem 5a (RRF Rank Monotonicity)**:
/// Better (smaller) 1-based rank never produces a lower RRF term:
/// `1 <= r1 <= r2 ==> rrf_term_spec(weight_bp, k, r1) >= rrf_term_spec(weight_bp, k, r2)`.
pub proof fn lemma_theorem_5_rrf_rank_monotonicity(
    weight_bp: nat,
    k: nat,
    r1: nat,
    r2: nat,
)
    requires
        1 <= r1 <= r2,
    ensures
        rrf_term_spec(weight_bp, k, r1) >= rrf_term_spec(weight_bp, k, r2),
{
    let num: nat = weight_bp * (RRF_SCALE as nat);
    let d1: nat = (k + r1) * (SCORE_SCALE as nat);
    let d2: nat = (k + r2) * (SCORE_SCALE as nat);
    assert(0 < d1) by (nonlinear_arith)
        requires
            r1 >= 1,
            d1 == (k + r1) * 10_000;
    assert(d1 <= d2) by (nonlinear_arith)
        requires
            r1 <= r2,
            d1 == (k + r1) * 10_000,
            d2 == (k + r2) * 10_000;
    lemma_div_antitone_in_denom(num, d1, d2);
}

/// Executable verified wrapper for **RRF Rank Monotonicity**.
pub fn verified_theorem_5_exec_rrf_rank_monotonicity(
    weight_bp: u64,
    k: u64,
    r1: u64,
    r2: u64,
) -> (res: Result<(u64, u64), MnemopiKernelError>)
    requires
        1 <= r1 <= r2,
        weight_bp <= MAX_VOICE_WEIGHT_BP,
    ensures
        res.is_ok(),
        res.unwrap().0 >= res.unwrap().1,
{
    let t1 = rrf_term(weight_bp, k, r1)?;
    let t2 = rrf_term(weight_bp, k, r2)?;
    proof {
        lemma_theorem_5_rrf_rank_monotonicity(
            weight_bp as nat,
            k as nat,
            r1 as nat,
            r2 as nat,
        );
    }
    Ok((t1, t2))
}

/// Per-voice inclusion/rank dominance predicate: `opt_more` either adds a valid rank where
/// `opt_less` was `None`, or matches/improves the rank of `opt_less` (`1 <= r_more <= r_less`).
pub open spec fn voice_rank_dominates_spec(
    opt_less: Option<u64>,
    opt_more: Option<u64>,
) -> bool {
    match (opt_less, opt_more) {
        (None, None) => true,
        (None, Some(r_more)) => r_more >= 1,
        (Some(_), None) => false,
        (Some(r_less), Some(r_more)) => 1 <= r_more && r_more <= r_less,
    }
}

/// Helper lemma: single optional voice dominance implies non-decreasing RRF contribution.
pub proof fn lemma_optional_voice_monotonic(
    weight_bp: nat,
    k: nat,
    opt_less: Option<u64>,
    opt_more: Option<u64>,
)
    requires
        voice_rank_dominates_spec(opt_less, opt_more),
    ensures
        rrf_optional_voice_spec(weight_bp, k, opt_less)
            <= rrf_optional_voice_spec(weight_bp, k, opt_more),
{
    match (opt_less, opt_more) {
        (None, _) => {}
        (Some(r_less), Some(r_more)) => {
            lemma_theorem_5_rrf_rank_monotonicity(weight_bp, k, r_more as nat, r_less as nat);
        }
        (Some(_), None) => {}
    }
}

/// **Theorem 5b (Voice Inclusion & Rank Dominance Monotonicity)**:
/// Appearing in any additional recall voice (or improving rank in any voice) NEVER lowers
/// the fused 5-voice RRF score.
pub proof fn lemma_theorem_5_voice_inclusion_and_rank_dominance(
    weights_bp: [u64; 5],
    ranks_less: [Option<u64>; 5],
    ranks_more: [Option<u64>; 5],
    k: u64,
)
    requires
        valid_five_voice_inputs_spec(weights_bp, ranks_less),
        valid_five_voice_inputs_spec(weights_bp, ranks_more),
        voice_rank_dominates_spec(ranks_less[0], ranks_more[0]),
        voice_rank_dominates_spec(ranks_less[1], ranks_more[1]),
        voice_rank_dominates_spec(ranks_less[2], ranks_more[2]),
        voice_rank_dominates_spec(ranks_less[3], ranks_more[3]),
        voice_rank_dominates_spec(ranks_less[4], ranks_more[4]),
    ensures
        fuse_five_voices_spec(weights_bp, ranks_less, k)
            <= fuse_five_voices_spec(weights_bp, ranks_more, k),
{
    lemma_optional_voice_monotonic(weights_bp[0] as nat, k as nat, ranks_less[0], ranks_more[0]);
    lemma_optional_voice_monotonic(weights_bp[1] as nat, k as nat, ranks_less[1], ranks_more[1]);
    lemma_optional_voice_monotonic(weights_bp[2] as nat, k as nat, ranks_less[2], ranks_more[2]);
    lemma_optional_voice_monotonic(weights_bp[3] as nat, k as nat, ranks_less[3], ranks_more[3]);
    lemma_optional_voice_monotonic(weights_bp[4] as nat, k as nat, ranks_less[4], ranks_more[4]);
}

/// Executable verified wrapper for **Voice Inclusion Monotonicity**:
/// Adding a 1-based rank `new_rank >= 1` on a previously-absent voice `voice_idx < 5`
/// never lowers `fuse_five_voices`.
pub fn verified_theorem_5_exec_voice_inclusion_monotonicity(
    weights_bp: [u64; 5],
    ranks: [Option<u64>; 5],
    voice_idx: usize,
    new_rank: u64,
    k: u64,
) -> (res: Result<(u64, u64), MnemopiKernelError>)
    requires
        valid_five_voice_inputs_spec(weights_bp, ranks),
        voice_idx < 5,
        ranks[voice_idx as int].is_none(),
        new_rank >= 1,
    ensures
        res.is_ok(),
        res.unwrap().1 >= res.unwrap().0,
{
    let base_score = fuse_five_voices(weights_bp, ranks, k)?;
    let mut expanded = ranks;
    expanded[voice_idx] = Some(new_rank);
    let expanded_score = fuse_five_voices(weights_bp, expanded, k)?;
    proof {
        lemma_theorem_5_voice_inclusion_and_rank_dominance(weights_bp, ranks, expanded, k);
    }
    Ok((base_score, expanded_score))
}

// ============================================================================
// Theorem 6 — Non-Vacuity End-to-End Executable Proof Trace
// ============================================================================

/// **Theorem 6 (Non-Vacuity: End-to-End Mnemopi Belief, Reward & 5-Voice RRF Trace)**:
/// Machine-checked concrete witness exercising supersession, contradiction, retraction,
/// recall suppression, conservative reward lower-bound progression, and 5-voice RRF fusion.
pub fn verified_theorem_6_non_vacuity_mnemopi_end_to_end() {
    let mut ledger = BeliefLedgerState::new(BeliefEpoch::new(100));
    assert(ledger.inv());

    let slot_db = SubjectSlotHash::new(0xDB01);
    let slot_port = SubjectSlotHash::new(0x8080);
    let slot_temp = SubjectSlotHash::new(0x9999);

    // 1. Assert initial beliefs on 3 distinct slots
    let _b1 = ledger.assert_superseding_belief(slot_db, 8_500);
    assert(_b1 == Ok::<BeliefId, MnemopiKernelError>(BeliefId(1)));
    let _b2 = ledger.assert_superseding_belief(slot_port, 9_000);
    assert(_b2 == Ok::<BeliefId, MnemopiKernelError>(BeliefId(2)));
    let _b3 = ledger.assert_superseding_belief(slot_temp, MAX_CONFIDENCE_BP);
    assert(_b3 == Ok::<BeliefId, MnemopiKernelError>(BeliefId(3)));
    assert(ledger.inv());

    // 2. Supersede slot_db -> BeliefId(1) becomes Superseded by BeliefId(4)
    let _b4 = ledger.assert_superseding_belief(slot_db, 9_500);
    assert(_b4 == Ok::<BeliefId, MnemopiKernelError>(BeliefId(4)));
    assert(ledger.entries@[0].status == BeliefStatus::Superseded {
        by_belief: BeliefId(4),
        at_epoch: BeliefEpoch(104),
    });

    // 3. Contradict BeliefId(2) on slot_port -> BeliefId(2) becomes Contradicted by BeliefId(5)
    let _b5 = ledger.assert_contradicting_belief(BeliefId(2), slot_port, 9_800);
    assert(_b5 == Ok::<BeliefId, MnemopiKernelError>(BeliefId(5)));
    assert(ledger.entries@[1].status == BeliefStatus::Contradicted {
        by_belief: BeliefId(5),
        at_epoch: BeliefEpoch(105),
    });

    // 4. Retract BeliefId(3) on slot_temp -> BeliefId(3) becomes Retracted
    let _r3 = ledger.retract_belief(BeliefId(3));
    assert(_r3 == Ok::<BeliefEpoch, MnemopiKernelError>(BeliefEpoch(106)));
    assert(ledger.entries@[2].status == BeliefStatus::Retracted {
        at_epoch: BeliefEpoch(106),
    });
    assert(ledger.inv());

    // 5. Recall filter suppresses BeliefId(1), BeliefId(2), BeliefId(3), returning only Active IDs
    assert(ledger.entries@[3].status == BeliefStatus::Active);
    assert(ledger.entries@[4].status == BeliefStatus::Active);
    let _recallable = verified_theorem_3_recall_suppression_sound_and_complete(&ledger);
    assert(!_recallable@.contains(BeliefId(1)));
    assert(!_recallable@.contains(BeliefId(2)));
    assert(!_recallable@.contains(BeliefId(3)));
    assert(_recallable@.contains(BeliefId(4)));
    assert(_recallable@.contains(BeliefId(5)));

    // 6. Reward progression with conservative lower bound
    let mut reward = RewardCounter::new();
    let step1 = verified_theorem_4_exec_helpful_monotonicity(&mut reward, 1, 2, 1_500);
    assert(step1.is_ok());
    let (_r0, _r1, _s0, _s1) = step1.unwrap();
    assert(_r0 <= _r1 && _r1 <= SCORE_SCALE);
    assert(_s0 <= _s1 && _s1 <= SCORE_SCALE);

    // 7. 5-Voice Polyphonic RRF Rank & Voice Inclusion Monotonicity
    let weights: [u64; 5] = [3_000, 3_000, 1_500, 1_500, 1_000];
    let ranks_two: [Option<u64>; 5] = [Some(1), Some(3), None, None, None];
    let _inc = verified_theorem_5_exec_voice_inclusion_monotonicity(
        weights,
        ranks_two,
        2,
        2,
        DEFAULT_RRF_K,
    );
    assert(_inc.is_ok());
    assert(_inc.unwrap().1 >= _inc.unwrap().0);
}

} // verus!
