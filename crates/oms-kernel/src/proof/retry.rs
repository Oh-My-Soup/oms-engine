use vstd::prelude::*;

#[cfg(verus_only)]
use crate::retry::{RetryStatus, lex_lt};
use crate::{
    ids::{CandidateId, KernelError},
    retry::RetryController,
};

verus! {

/// Proves `lex_lt` is a strict partial order (irreflexive and transitive) on `(nat, nat)`.
pub proof fn lemma_lex_lt_strict_order(a: (nat, nat), b: (nat, nat), c: (nat, nat))
    ensures
        !lex_lt(a, a),
        (lex_lt(a, b) && lex_lt(b, c)) ==> lex_lt(a, c),
{
}

/// Proves well-foundedness of `lex_lt`: no infinite descending chain exists in `(nat, nat)`,
/// witnessed directly by Verus's well-founded lexicographic `decreases r.0, r.1` recursion.
pub proof fn lemma_lex_well_founded_no_infinite_descent(
    rank_at: spec_fn(nat) -> (nat, nat),
    start: nat,
) -> (end_step: nat)
    requires
        // Every step either stops (at a fixed point / terminal step) or strictly decreases.
        forall|k: nat| lex_lt(rank_at(k + 1), #[trigger] rank_at(k)) || rank_at(k + 1) == rank_at(k),
    ensures
        end_step >= start,
        rank_at(end_step + 1) == rank_at(end_step),
    decreases rank_at(start).0, rank_at(start).1,
{
    if rank_at(start + 1) == rank_at(start) {
        start
    } else {
        assert(lex_lt(rank_at(start + 1), rank_at(start)));
        lemma_lex_well_founded_no_infinite_descent(rank_at, start + 1)
    }
}

/// Verified executable non-vacuity trace demonstrating strictly decreasing lexicographic rank
/// across candidate failover, budget retry, round reset, and terminal exhaustion.
pub fn verified_retry_controller_trace() -> (res: Result<RetryController, KernelError>)
    ensures
        res.is_ok(),
        res.unwrap().well_formed(),
        res.unwrap().status_spec() == RetryStatus::Exhausted,
        res.unwrap().retry_rank() == (0nat, 0nat),
{
    let mut cands: Vec<CandidateId> = Vec::new();
    cands.push(CandidateId::new(10));
    cands.push(CandidateId::new(20));

    let mut ctrl = match RetryController::new(cands, 1) {
        Ok(c) => c,
        Err(e) => return Err(e),
    };
    // Initial rank: (1, 2)
    assert(ctrl.retry_rank() == (1nat, 2nat));

    let _a1 = ctrl.try_next_candidate();
    assert(_a1.is_ok());
    // Rank strictly decreased: (1, 1) <lex (1, 2)
    assert(ctrl.retry_rank() == (1nat, 1nat));

    let _a2 = ctrl.try_next_candidate();
    assert(_a2.is_ok());
    // Rank strictly decreased: (1, 0) <lex (1, 1)
    assert(ctrl.retry_rank() == (1nat, 0nat));

    // Start next round consuming 1 budget unit: rank (0, 1) <lex (1, 0)!
    let _r1 = ctrl.start_next_round_with_budget();
    assert(_r1.is_ok());
    assert(ctrl.retry_rank() == (0nat, 1nat));

    // Try remaining candidate in final round: rank (0, 0) <lex (0, 1)!
    let _r2 = ctrl.try_next_candidate();
    assert(_r2.is_ok());
    assert(ctrl.retry_rank() == (0nat, 0nat));

    // Exhausted!
    let _ex = ctrl.try_next_candidate();
    assert(_ex.is_err());
    assert(ctrl.status_spec() == RetryStatus::Exhausted);

    Ok(ctrl)
}

} // verus!
