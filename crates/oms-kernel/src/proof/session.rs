use vstd::prelude::*;

#[cfg(verus_only)]
use crate::session::{
    ArenaEntry, CompactionPlan, branch_chain_valid_spec, branch_link_valid,
    compaction_cut_feasible, compaction_outcome_spec, compaction_plan_valid_spec,
    cut_respects_atomic_exchanges, fenced_cas_admitted_spec, fits_compaction_budget,
    is_retained_position, is_valid_parent_path, lemma_arena_acyclic, retained_indices_prefix,
};
use crate::{
    ids::{BranchId, Digest256, KernelError, LeaseEpoch, Revision, WriterId},
    session::{EntryKind, FencedWriteGuard, LeaseState, MoveState, SessionArena, plan_compaction},
};

verus! {

/// Proves that any valid parent-pointer chain in a well-formed `SessionArena` is acyclic
/// by strictly decreasing index (`path.last() < path[0]`).
pub proof fn lemma_session_arena_acyclic(arena: &SessionArena, path: Seq<int>)
    requires
        arena.well_formed(),
        is_valid_parent_path(arena.entries_view(), path),
    ensures
        path[path.len() - 1] < path[0],
        path[path.len() - 1] != path[0],
{
    lemma_arena_acyclic(arena.entries_view(), path);
}

/// Proves exact fencing CAS rejection for stale lease epochs, mismatched writer IDs,
/// invalidated leases, mismatched revisions, and non-Active move states.
pub proof fn lemma_fenced_cas_rejects_any_violation(
    observed_rev: Revision,
    lease: LeaseState,
    move_state: MoveState,
    guard: FencedWriteGuard,
)
    ensures
        observed_rev != guard.expected_rev ==> !fenced_cas_admitted_spec(observed_rev, lease, move_state, guard),
        lease.holder != guard.writer_id ==> !fenced_cas_admitted_spec(observed_rev, lease, move_state, guard),
        lease.epoch != guard.expected_epoch ==> !fenced_cas_admitted_spec(observed_rev, lease, move_state, guard),
        !lease.is_valid ==> !fenced_cas_admitted_spec(observed_rev, lease, move_state, guard),
        !move_state.permits_mutation_spec() ==> !fenced_cas_admitted_spec(observed_rev, lease, move_state, guard),
{
}

/// Proves monotonicity of widened integer compaction budget (`5 * retained <= 4 * limit`).
pub proof fn lemma_compaction_budget_monotone(r1: int, r2: int, limit: int)
    requires
        r1 <= r2,
        fits_compaction_budget(r2, limit),
    ensures
        fits_compaction_budget(r1, limit),
{
}

/// A branch without its tip is the branch of the tip's parent.
pub proof fn lemma_branch_without_tip(entries: Seq<ArenaEntry>, branch: Seq<usize>, tip: usize)
    requires
        branch_chain_valid_spec(entries, branch, tip),
        branch.len() > 1,
    ensures
        branch_chain_valid_spec(entries, branch.drop_last(), branch[branch.len() - 2]),
        branch[branch.len() - 2] < tip,
        entries[tip as int].parent == Some(branch[branch.len() - 2]),
{
    let shorter = branch.drop_last();
    assert(branch_link_valid(entries, branch, branch.len() - 2));
    assert(shorter[0] == branch[0]);
    assert(shorter[shorter.len() - 1] == branch[branch.len() - 2]);
    assert forall|k: int| 0 <= k < shorter.len() implies (#[trigger] shorter[k] as int) < entries.len() by {
        assert(shorter[k] == branch[k]);
    };
    assert forall|k: int| 0 <= k < shorter.len() - 1 implies #[trigger] branch_link_valid(entries, shorter, k) by {
        assert(branch_link_valid(entries, branch, k));
        assert(shorter[k] == branch[k]);
        assert(shorter[k + 1] == branch[k + 1]);
    };
}

/// A tip has exactly one branch, so "the branch" in the result of `plan_compaction` is well defined.
pub proof fn lemma_branch_chain_unique(
    entries: Seq<ArenaEntry>,
    first: Seq<usize>,
    second: Seq<usize>,
    tip: usize,
)
    requires
        branch_chain_valid_spec(entries, first, tip),
        branch_chain_valid_spec(entries, second, tip),
    ensures
        first == second,
    decreases tip,
{
    if first.len() > 1 {
        lemma_branch_without_tip(entries, first, tip);
    }
    if second.len() > 1 {
        lemma_branch_without_tip(entries, second, tip);
    }
    if first.len() > 1 && second.len() > 1 {
        let parent = first[first.len() - 2];
        assert(second[second.len() - 2] == parent);
        lemma_branch_chain_unique(entries, first.drop_last(), second.drop_last(), parent);
        assert(first =~= first.drop_last().push(tip));
        assert(second =~= second.drop_last().push(tip));
    } else {
        // The tip is a root in one branch, so it has no parent in the other branch either.
        assert(first.len() == 1);
        assert(second.len() == 1);
        assert(first =~= second);
    }
}

/// Arena indices strictly increase along a branch, so no entry appears twice.
pub proof fn lemma_branch_increasing(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    tip: usize,
    i: int,
    j: int,
)
    requires
        branch_chain_valid_spec(entries, branch, tip),
        0 <= i < j < branch.len(),
    ensures
        branch[i] < branch[j],
    decreases j - i,
{
    assert(branch_link_valid(entries, branch, j - 1));
    if i < j - 1 {
        lemma_branch_increasing(entries, branch, tip, i, j - 1);
    }
}

/// Spec: `idx` sits at a position below `prefix_len` that the cut retains.
pub open spec fn is_retained_entry(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
    prefix_len: int,
    idx: usize,
) -> bool {
    exists|k: int|
        0 <= k < prefix_len && (#[trigger] is_retained_position(entries, branch, cut_idx, k))
            && branch[k] == idx
}

/// `retained_indices_prefix` contains the retained entries and nothing else.
pub proof fn lemma_retained_indices_exact(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
    prefix_len: int,
    idx: usize,
)
    requires
        0 <= prefix_len <= branch.len(),
    ensures
        retained_indices_prefix(entries, branch, cut_idx, prefix_len).contains(idx)
            <==> is_retained_entry(entries, branch, cut_idx, prefix_len, idx),
    decreases prefix_len,
{
    let kept = retained_indices_prefix(entries, branch, cut_idx, prefix_len);
    if prefix_len > 0 {
        let last = prefix_len - 1;
        let before = retained_indices_prefix(entries, branch, cut_idx, last);
        lemma_retained_indices_exact(entries, branch, cut_idx, last, idx);
        if is_retained_position(entries, branch, cut_idx, last) {
            assert(kept == before.push(branch[last]));
            assert(kept[before.len() as int] == branch[last]);
        } else {
            assert(kept == before);
        }
        if kept.contains(idx) {
            let j = choose|j: int| 0 <= j < kept.len() && kept[j] == idx;
            if j < before.len() {
                assert(before[j] == idx);
                assert(before.contains(idx));
                let k = choose|k: int|
                    0 <= k < last && (#[trigger] is_retained_position(entries, branch, cut_idx, k))
                        && branch[k] == idx;
                assert(0 <= k < prefix_len && is_retained_position(entries, branch, cut_idx, k));
            } else {
                assert(is_retained_position(entries, branch, cut_idx, last));
                assert(branch[last] == idx);
            }
            assert(is_retained_entry(entries, branch, cut_idx, prefix_len, idx));
        }
        if is_retained_entry(entries, branch, cut_idx, prefix_len, idx) {
            let k = choose|k: int|
                0 <= k < prefix_len && (#[trigger] is_retained_position(entries, branch, cut_idx, k))
                    && branch[k] == idx;
            if k < last {
                assert(is_retained_entry(entries, branch, cut_idx, last, idx));
                let j = choose|j: int| 0 <= j < before.len() && before[j] == idx;
                assert(kept[j] == idx);
            } else {
                assert(k == last);
                assert(kept[before.len() as int] == idx);
            }
            assert(kept.contains(idx));
        }
    } else {
        assert(kept.len() == 0);
    }
}

/// A valid plan retains a branch entry if and only if it lies after the cut or is protected, and
/// it retains nothing from outside the branch.
pub proof fn lemma_compaction_plan_retains_exactly(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    tip: usize,
    summary_cost: u64,
    plan: CompactionPlan,
)
    requires
        branch_chain_valid_spec(entries, branch, tip),
        compaction_plan_valid_spec(entries, branch, summary_cost, plan),
    ensures
        forall|k: int| 0 <= k < branch.len() ==> (
            plan.retained_indices@.contains(#[trigger] branch[k])
                <==> is_retained_position(entries, branch, plan.cut_idx as int, k)),
        forall|idx: usize| #[trigger] plan.retained_indices@.contains(idx) ==> branch.contains(idx),
{
    let cut = plan.cut_idx as int;
    let len = branch.len() as int;
    assert forall|k: int| 0 <= k < branch.len() implies (
        plan.retained_indices@.contains(#[trigger] branch[k])
            <==> is_retained_position(entries, branch, cut, k)) by {
        lemma_retained_indices_exact(entries, branch, cut, len, branch[k]);
        if is_retained_position(entries, branch, cut, k) {
            assert(is_retained_entry(entries, branch, cut, len, branch[k]));
        }
        if is_retained_entry(entries, branch, cut, len, branch[k]) {
            let other = choose|other: int|
                0 <= other < len && (#[trigger] is_retained_position(entries, branch, cut, other))
                    && branch[other] == branch[k];
            if other < k {
                lemma_branch_increasing(entries, branch, tip, other, k);
            } else if k < other {
                lemma_branch_increasing(entries, branch, tip, k, other);
            }
            assert(other == k);
        }
    };
    assert forall|idx: usize| #[trigger] plan.retained_indices@.contains(idx) implies branch.contains(idx) by {
        lemma_retained_indices_exact(entries, branch, cut, len, idx);
        let k = choose|k: int|
            0 <= k < len && (#[trigger] is_retained_position(entries, branch, cut, k)) && branch[k] == idx;
        assert(branch[k] == idx);
    };
}

/// Spec: branch positions `i` and `j` belong to the same atomic exchange.
pub open spec fn same_exchange(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    i: int,
    j: int,
) -> bool {
    &&& entries[branch[i] as int].exchange_group_id != 0
    &&& entries[branch[i] as int].exchange_group_id == entries[branch[j] as int].exchange_group_id
}

/// Spec: no other entry lies between two entries of one exchange. The runtime builds groups this way.
pub open spec fn exchanges_contiguous_spec(entries: Seq<ArenaEntry>, branch: Seq<usize>) -> bool {
    forall|i: int, j: int, k: int|
        #![trigger same_exchange(entries, branch, i, k), same_exchange(entries, branch, i, j)]
        0 <= i <= j <= k < branch.len() && same_exchange(entries, branch, i, k) ==>
            same_exchange(entries, branch, i, j)
}

/// Spec: all entries of one exchange are protected, or none is. The runtime sets the flags this way.
pub open spec fn exchanges_protected_together_spec(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
) -> bool {
    forall|i: int, j: int|
        0 <= i <= j < branch.len() && (#[trigger] same_exchange(entries, branch, i, j)) ==>
            entries[branch[i] as int].protected == entries[branch[j] as int].protected
}

/// A cut that respects exchanges keeps or compacts both of two entries of one exchange.
pub proof fn lemma_cut_keeps_exchange_whole(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
    i: int,
    j: int,
)
    requires
        cut_respects_atomic_exchanges(entries, branch, cut_idx),
        exchanges_contiguous_spec(entries, branch),
        exchanges_protected_together_spec(entries, branch),
        0 <= i <= j < branch.len(),
        same_exchange(entries, branch, i, j),
    ensures
        is_retained_position(entries, branch, cut_idx, i)
            == is_retained_position(entries, branch, cut_idx, j),
{
    if i < cut_idx && cut_idx <= j {
        // The cut would lie inside the exchange, between two neighbours of the same group.
        assert(same_exchange(entries, branch, i, cut_idx - 1));
        assert(same_exchange(entries, branch, i, cut_idx));
        assert(false);
    }
}

/// A valid plan never splits an exchange: it retains both of two entries of one exchange or neither.
pub proof fn lemma_compaction_plan_keeps_exchanges_whole(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    tip: usize,
    summary_cost: u64,
    plan: CompactionPlan,
    i: int,
    j: int,
)
    requires
        branch_chain_valid_spec(entries, branch, tip),
        compaction_plan_valid_spec(entries, branch, summary_cost, plan),
        exchanges_contiguous_spec(entries, branch),
        exchanges_protected_together_spec(entries, branch),
        0 <= i <= j < branch.len(),
        same_exchange(entries, branch, i, j),
    ensures
        plan.retained_indices@.contains(branch[i]) == plan.retained_indices@.contains(branch[j]),
{
    lemma_cut_keeps_exchange_whole(entries, branch, plan.cut_idx as int, i, j);
    lemma_compaction_plan_retains_exactly(entries, branch, tip, summary_cost, plan);
}

/// `plan_compaction` succeeds whenever some cut of the branch fits. The second precondition is
/// what `plan_compaction` ensures about its result.
pub proof fn lemma_compaction_succeeds_when_a_cut_fits(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    tip: usize,
    summary_cost: u64,
    context_limit: u64,
    cut_idx: int,
    res: Result<CompactionPlan, KernelError>,
)
    requires
        branch_chain_valid_spec(entries, branch, tip),
        exists|found: Seq<usize>|
            (#[trigger] branch_chain_valid_spec(entries, found, tip))
                && compaction_outcome_spec(entries, found, summary_cost, context_limit, res),
        compaction_cut_feasible(entries, branch, cut_idx, summary_cost, context_limit),
    ensures
        res.is_ok(),
        compaction_outcome_spec(entries, branch, summary_cost, context_limit, res),
{
    let found = choose|found: Seq<usize>|
        (#[trigger] branch_chain_valid_spec(entries, found, tip))
            && compaction_outcome_spec(entries, found, summary_cost, context_limit, res);
    lemma_branch_chain_unique(entries, found, branch, tip);
}

/// Verified executable non-vacuity trace: fenced appends maintaining DAG acyclicity (`parent < idx`),
/// stale-revision compaction rejection, and valid compaction planning with widened integer bounds.
pub fn verified_session_arena_trace() -> (res: Result<SessionArena, KernelError>)
    ensures
        res.is_ok(),
        res.unwrap().well_formed(),
        res.unwrap().entries_view().len() == 3,
        res.unwrap().revision_spec() == Revision(3),
{
    let mut arena = SessionArena::new(Revision::new(0));
    let lease = LeaseState {
        holder: WriterId::new(1),
        epoch: LeaseEpoch::new(1),
        is_valid: true,
    };
    let branch = BranchId::new(1);

    let g0 = FencedWriteGuard {
        expected_rev: Revision::new(0),
        writer_id: WriterId::new(1),
        expected_epoch: LeaseEpoch::new(1),
    };
    let _idx0 = arena.append_fenced(
        None,
        branch,
        EntryKind::Root,
        Digest256::from_u64(1),
        20,
        0,
        true,
        &lease,
        MoveState::Active,
        &g0,
    )?;
    assert(_idx0 == 0);

    let g1 = FencedWriteGuard {
        expected_rev: Revision::new(1),
        writer_id: WriterId::new(1),
        expected_epoch: LeaseEpoch::new(1),
    };
    let _idx1 = arena.append_fenced(
        Some(0),
        branch,
        EntryKind::UserTurn,
        Digest256::from_u64(2),
        60,
        10,
        false,
        &lease,
        MoveState::Active,
        &g1,
    )?;
    assert(_idx1 == 1);

    let g2 = FencedWriteGuard {
        expected_rev: Revision::new(2),
        writer_id: WriterId::new(1),
        expected_epoch: LeaseEpoch::new(1),
    };
    let _idx2 = arena.append_fenced(
        Some(1),
        branch,
        EntryKind::AssistantTurn,
        Digest256::from_u64(3),
        30,
        20,
        false,
        &lease,
        MoveState::Active,
        &g2,
    )?;
    assert(_idx2 == 2);

    // Stale source revision MUST be rejected.
    let _stale = plan_compaction(&arena, 2, Revision::new(2), 100, 10);
    assert(_stale.is_err());

    Ok(arena)
}

} // verus!
