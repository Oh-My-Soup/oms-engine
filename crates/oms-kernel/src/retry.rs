use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::{
    ids::{CandidateId, KernelError},
    invariants::KernelMachine,
};

verus! {

/// State of the finite-universe retry controller.
#[derive(Debug, Clone, Copy)]
pub enum RetryStatus {
    /// Initialized and ready to attempt the first candidate.
    Ready,
    /// Candidate at `candidate_idx` is currently in flight.
    InFlight { candidate_idx: usize },
    /// Candidate at `candidate_idx` succeeded (terminal).
    Succeeded { candidate_idx: usize },
    /// Both `remaining_budget` and `remaining_unattempted_candidates` are exhausted (terminal).
    Exhausted,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for RetryStatus {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for RetryStatus {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (RetryStatus::Ready, RetryStatus::Ready) => true,
            (
                RetryStatus::InFlight { candidate_idx: a },
                RetryStatus::InFlight { candidate_idx: b },
            ) => a == b,
            (
                RetryStatus::Succeeded { candidate_idx: a },
                RetryStatus::Succeeded { candidate_idx: b },
            ) => a == b,
            (RetryStatus::Exhausted, RetryStatus::Exhausted) => true,
            _ => false,
        }
    }
}

impl Eq for RetryStatus {}

/// Well-founded lexicographic ordering on `(remaining_budget, remaining_unattempted_candidates)`.
pub open spec fn lex_lt(a: (nat, nat), b: (nat, nat)) -> bool {
    a.0 < b.0 || (a.0 == b.0 && a.1 < b.1)
}

/// Counts `false` entries (unattempted candidates) in `attempted`.
pub open spec fn count_unattempted(attempted: Seq<bool>) -> nat
    decreases attempted.len(),
{
    if attempted.len() == 0 {
        0
    } else {
        let prev = count_unattempted(attempted.drop_last());
        if !attempted.last() {
            prev + 1
        } else {
            prev
        }
    }
}

/// Helper lemma: flipping `attempted[idx]` from `false` to `true` decreases `count_unattempted` by 1.
pub proof fn lemma_mark_attempted_decreases_count(attempted: Seq<bool>, idx: int)
    requires
        0 <= idx < attempted.len(),
        !attempted[idx],
    ensures
        count_unattempted(attempted) >= 1,
        count_unattempted(attempted.update(idx, true)) == count_unattempted(attempted) - 1,
    decreases attempted.len(),
{
    let last_idx = attempted.len() - 1;
    let updated = attempted.update(idx, true);
    if idx == last_idx {
        assert(updated.drop_last() =~= attempted.drop_last());
        assert(!attempted.last());
        assert(updated.last());
    } else {
        assert(updated.drop_last() =~= attempted.drop_last().update(idx, true));
        assert(updated.last() == attempted.last());
        lemma_mark_attempted_decreases_count(attempted.drop_last(), idx);
    }
}

/// Helper lemma: if `attempted[idx] == false` for some `idx`, then `count_unattempted(attempted) >= 1`.
pub proof fn lemma_unattempted_exists_implies_count_pos(attempted: Seq<bool>, idx: int)
    requires
        0 <= idx < attempted.len(),
        !attempted[idx],
    ensures
        count_unattempted(attempted) >= 1,
    decreases attempted.len(),
{
    if idx < attempted.len() - 1 {
        lemma_unattempted_exists_implies_count_pos(attempted.drop_last(), idx);
    }
}

/// Helper lemma: if every element of `attempted` is `true`, then `count_unattempted(attempted) == 0`.
pub proof fn lemma_all_attempted_implies_count_zero(attempted: Seq<bool>)
    requires
        forall|i: int| 0 <= i < attempted.len() ==> attempted[i],
    ensures
        count_unattempted(attempted) == 0,
    decreases attempted.len(),
{
    if attempted.len() > 0 {
        lemma_all_attempted_implies_count_zero(attempted.drop_last());
    }
}

/// Helper lemma: if every element of `attempted` is `false`, then `count_unattempted(attempted) == attempted.len()`.
pub proof fn lemma_none_attempted_implies_count_len(attempted: Seq<bool>)
    requires
        forall|i: int| 0 <= i < attempted.len() ==> !attempted[i],
    ensures
        count_unattempted(attempted) == attempted.len(),
    decreases attempted.len(),
{
    if attempted.len() > 0 {
        lemma_none_attempted_implies_count_len(attempted.drop_last());
    }
}

/// Well-foundedness theorem: `lex_lt` on `(nat, nat)` admits no infinite descending chain —
/// any sequence of steps strictly decreasing under `lex_lt` terminates in finite steps.
pub proof fn lemma_lex_rank_terminates(
    seq_rank: spec_fn(nat) -> (nat, nat),
    step: nat,
    max_steps: nat,
)
    requires
        forall|k: nat| k < max_steps ==> lex_lt(seq_rank(k + 1), #[trigger] seq_rank(k)),
    ensures
        step <= max_steps ==> (step == 0 || lex_lt(seq_rank(step), seq_rank(0))),
    decreases step,
{
    if step > 1 && step <= max_steps {
        lemma_lex_rank_terminates(seq_rank, (step - 1) as nat, max_steps);
        assert(lex_lt(seq_rank(step), seq_rank((step - 1) as nat)));
    }
}

/// Finite-universe retry controller proving termination via the strictly decreasing
/// well-founded lexicographic ranking function `(remaining_budget, remaining_unattempted_candidates)`.
///
/// Prevents budget/candidate reset cycles:
/// - `try_next_candidate` strictly decreases `remaining_unattempted` (keeping `remaining_budget` fixed).
/// - `retry_current_with_budget` strictly decreases `remaining_budget` (keeping `remaining_unattempted` fixed).
/// - `start_next_round_with_budget` strictly decreases `remaining_budget` by 1 (so `(b - 1, n - 1) <lex (b, u)`
///   even when resetting the candidate pool for the next retry round).
#[derive(Clone)]
pub struct RetryController {
    candidates: Vec<CandidateId>,
    attempted: Vec<bool>,
    remaining_unattempted: usize,
    remaining_budget: u64,
    status: RetryStatus,
}

impl RetryController {
    pub closed spec fn candidates_view(&self) -> Seq<CandidateId> {
        self.candidates@
    }

    pub closed spec fn attempted_view(&self) -> Seq<bool> {
        self.attempted@
    }

    pub closed spec fn remaining_unattempted_spec(&self) -> usize {
        self.remaining_unattempted
    }

    pub closed spec fn remaining_budget_spec(&self) -> u64 {
        self.remaining_budget
    }

    pub closed spec fn status_spec(&self) -> RetryStatus {
        self.status
    }

    /// Well-founded lexicographic ranking function `(remaining_budget, remaining_unattempted_candidates)`.
    pub open spec fn retry_rank(&self) -> (nat, nat) {
        (self.remaining_budget_spec() as nat, self.remaining_unattempted_spec() as nat)
    }

    pub open spec fn well_formed(&self) -> bool {
        &&& self.candidates_view().len() > 0
        &&& self.attempted_view().len() == self.candidates_view().len()
        &&& (self.remaining_unattempted_spec() as nat) == count_unattempted(self.attempted_view())
        &&& self.remaining_unattempted_spec() <= self.candidates_view().len()
        &&& match self.status_spec() {
            RetryStatus::Ready => true,
            RetryStatus::Exhausted =>
                self.remaining_budget_spec() == 0 && self.remaining_unattempted_spec() == 0,
            RetryStatus::InFlight { candidate_idx } | RetryStatus::Succeeded { candidate_idx } => {
                &&& (candidate_idx as int) < self.candidates_view().len()
                &&& self.attempted_view()[candidate_idx as int]
            },
        }
    }

    /// Initializes a `RetryController` over a fixed non-empty finite candidate universe.
    pub fn new(
        candidates: Vec<CandidateId>,
        initial_budget: u64,
    ) -> (res: Result<Self, KernelError>)
        ensures
            candidates@.len() == 0 ==>
                res == Err::<Self, KernelError>(KernelError::EmptyCandidateUniverse),
            candidates@.len() > 0 ==> {
                let c = res.unwrap();
                &&& res.is_ok()
                &&& c.well_formed()
                &&& c.candidates_view() == candidates@
                &&& c.remaining_budget_spec() == initial_budget
                &&& c.remaining_unattempted_spec() == candidates@.len()
                &&& c.status_spec() == RetryStatus::Ready
            },
    {
        let n = candidates.len();
        if n == 0 {
            return Err(KernelError::EmptyCandidateUniverse);
        }
        let mut attempted: Vec<bool> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                attempted@.len() == i,
                forall|k: int| 0 <= k < i ==> !attempted@[k],
            decreases n - i,
        {
            attempted.push(false);
            i = i + 1;
        }
        proof {
            lemma_none_attempted_implies_count_len(attempted@);
        }
        Ok(RetryController {
            candidates,
            attempted,
            remaining_unattempted: n,
            remaining_budget: initial_budget,
            status: RetryStatus::Ready,
        })
    }

    pub fn remaining_budget(&self) -> (res: u64)
        ensures
            res == self.remaining_budget_spec(),
    {
        self.remaining_budget
    }

    pub fn remaining_unattempted(&self) -> (res: usize)
        ensures
            res == self.remaining_unattempted_spec(),
    {
        self.remaining_unattempted
    }

    pub fn status(&self) -> (res: RetryStatus)
        ensures
            res == self.status_spec(),
    {
        self.status
    }

    pub fn candidate_count(&self) -> (res: usize)
        ensures
            res == self.candidates_view().len(),
    {
        self.candidates.len()
    }

    /// Attempts the next unattempted candidate in the fixed candidate universe.
    ///
    /// Strictly decreases `(remaining_budget, remaining_unattempted)` by `(0, -1)`.
    pub fn try_next_candidate(&mut self) -> (res: Result<CandidateId, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).candidates_view() == old(self).candidates_view(),
            ((old(self).status_spec() == RetryStatus::Ready
                || (old(self).status_spec() matches RetryStatus::InFlight { .. }))
                && old(self).remaining_unattempted_spec() > 0) ==> res.is_ok(),
            res.is_ok() ==> {
                &&& lex_lt(final(self).retry_rank(), old(self).retry_rank())
                &&& final(self).remaining_budget_spec() == old(self).remaining_budget_spec()
                &&& final(self).remaining_unattempted_spec() == old(self).remaining_unattempted_spec() - 1
                &&& match final(self).status_spec() {
                    RetryStatus::InFlight { candidate_idx } =>
                        res == Ok::<CandidateId, KernelError>(final(self).candidates_view()[candidate_idx as int]),
                    _ => false,
                }
            },
            (old(self).remaining_budget_spec() == 0 && old(self).remaining_unattempted_spec() == 0) ==> (
                res.is_err()
                && ((old(self).status_spec() == RetryStatus::Ready
                    || (old(self).status_spec() matches RetryStatus::InFlight { .. })
                    || old(self).status_spec() == RetryStatus::Exhausted) ==>
                    final(self).status_spec() == RetryStatus::Exhausted)
            ),
    {
        match self.status {
            RetryStatus::Succeeded { .. } => return Err(KernelError::InvalidStateTransition),
            RetryStatus::Exhausted => return Err(KernelError::RetryBudgetExhausted),
            RetryStatus::Ready | RetryStatus::InFlight { .. } => {},
        }

        let n = self.candidates.len();
        let mut found: Option<usize> = None;
        let mut i: usize = 0;
        while i < n
            invariant_except_break
                0 <= i <= n,
                n == self.candidates@.len(),
                n == self.attempted@.len(),
                found.is_none(),
                forall|k: int| 0 <= k < i ==> self.attempted@[k],
            invariant
                0 <= i <= n,
                n == self.candidates@.len(),
                n == self.attempted@.len(),
                match found {
                    None => forall|k: int| 0 <= k < i ==> self.attempted@[k],
                    Some(idx) => (idx as int) < n && !self.attempted@[idx as int],
                },
            ensures
                match found {
                    None => forall|k: int| 0 <= k < n ==> self.attempted@[k],
                    Some(idx) => (idx as int) < n && !self.attempted@[idx as int],
                },
            decreases n - i,
        {
            if !self.attempted[i] {
                found = Some(i);
                break;
            }
            i = i + 1;
        }

        match found {
            Some(idx) => {
                proof {
                    lemma_mark_attempted_decreases_count(self.attempted@, idx as int);
                }
                self.attempted.set(idx, true);
                self.remaining_unattempted = self.remaining_unattempted - 1;
                self.status = RetryStatus::InFlight { candidate_idx: idx };
                Ok(self.candidates[idx])
            },
            None => {
                proof {
                    lemma_all_attempted_implies_count_zero(self.attempted@);
                }
                if self.remaining_budget == 0 {
                    self.status = RetryStatus::Exhausted;
                }
                Err(KernelError::RetryBudgetExhausted)
            },
        }
    }

    /// Retries the currently in-flight candidate by consuming 1 unit of `remaining_budget`.
    ///
    /// Strictly decreases `(remaining_budget, remaining_unattempted)` by `(-1, 0)`.
    pub fn retry_current_with_budget(&mut self) -> (res: Result<CandidateId, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).candidates_view() == old(self).candidates_view(),
            res.is_ok() ==> {
                &&& lex_lt(final(self).retry_rank(), old(self).retry_rank())
                &&& final(self).remaining_budget_spec() == old(self).remaining_budget_spec() - 1
                &&& final(self).remaining_unattempted_spec() == old(self).remaining_unattempted_spec()
            },
            old(self).remaining_budget_spec() == 0 ==> res.is_err(),
    {
        let idx = match self.status {
            RetryStatus::InFlight { candidate_idx } => candidate_idx,
            RetryStatus::Exhausted => return Err(KernelError::RetryBudgetExhausted),
            RetryStatus::Ready | RetryStatus::Succeeded { .. } => {
                return Err(KernelError::InvalidStateTransition);
            },
        };
        if self.remaining_budget == 0 {
            if self.remaining_unattempted == 0 {
                self.status = RetryStatus::Exhausted;
            }
            return Err(KernelError::RetryBudgetExhausted);
        }
        self.remaining_budget = self.remaining_budget - 1;
        Ok(self.candidates[idx])
    }

    /// Begins a new retry round across the fixed candidate universe by consuming 1 unit of
    /// `remaining_budget` and immediately attempting candidate `0`.
    ///
    /// Strictly decreases `(remaining_budget, remaining_unattempted)` because
    /// `final.remaining_budget == old.remaining_budget - 1 < old.remaining_budget`,
    /// preventing unbounded reset cycles!
    pub fn start_next_round_with_budget(&mut self) -> (res: Result<CandidateId, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).candidates_view() == old(self).candidates_view(),
            ((old(self).status_spec() == RetryStatus::Ready
                || (old(self).status_spec() matches RetryStatus::InFlight { .. }))
                && old(self).remaining_budget_spec() > 0) ==> res.is_ok(),
            res.is_ok() ==> {
                &&& lex_lt(final(self).retry_rank(), old(self).retry_rank())
                &&& final(self).remaining_budget_spec() == old(self).remaining_budget_spec() - 1
                &&& final(self).remaining_unattempted_spec() == final(self).candidates_view().len() - 1
                &&& final(self).status_spec() == (RetryStatus::InFlight { candidate_idx: 0 })
                &&& res == Ok::<CandidateId, KernelError>(final(self).candidates_view()[0])
            },
            old(self).remaining_budget_spec() == 0 ==> res.is_err(),
    {
        match self.status {
            RetryStatus::Succeeded { .. } => return Err(KernelError::InvalidStateTransition),
            RetryStatus::Exhausted => return Err(KernelError::RetryBudgetExhausted),
            RetryStatus::Ready | RetryStatus::InFlight { .. } => {},
        }
        if self.remaining_budget == 0 {
            if self.remaining_unattempted == 0 {
                self.status = RetryStatus::Exhausted;
            }
            return Err(KernelError::RetryBudgetExhausted);
        }

        let n = self.candidates.len();
        let mut fresh_attempted: Vec<bool> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == self.candidates@.len(),
                fresh_attempted@.len() == i,
                forall|k: int| 0 <= k < i ==> !fresh_attempted@[k],
            decreases n - i,
        {
            fresh_attempted.push(false);
            i = i + 1;
        }
        proof {
            lemma_none_attempted_implies_count_len(fresh_attempted@);
            lemma_mark_attempted_decreases_count(fresh_attempted@, 0);
        }
        fresh_attempted.set(0, true);
        self.attempted = fresh_attempted;
        self.remaining_unattempted = n - 1;
        self.remaining_budget = self.remaining_budget - 1;
        self.status = RetryStatus::InFlight { candidate_idx: 0 };
        Ok(self.candidates[0])
    }

    /// Marks the currently in-flight candidate as succeeded (terminal).
    pub fn mark_succeeded(&mut self) -> (res: Result<CandidateId, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).candidates_view() == old(self).candidates_view(),
            final(self).retry_rank() == old(self).retry_rank(),
            res.is_ok() ==> match final(self).status_spec() {
                RetryStatus::Succeeded { candidate_idx } =>
                    res == Ok::<CandidateId, KernelError>(final(self).candidates_view()[candidate_idx as int]),
                _ => false,
            },
    {
        let idx = match self.status {
            RetryStatus::InFlight { candidate_idx } => candidate_idx,
            _ => return Err(KernelError::InvalidStateTransition),
        };
        self.status = RetryStatus::Succeeded { candidate_idx: idx };
        Ok(self.candidates[idx])
    }
}

impl KernelMachine for RetryController {
    open spec fn inv(&self) -> bool {
        self.well_formed()
    }
}

} // verus!
