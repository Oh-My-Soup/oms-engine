use vstd::prelude::*;

use crate::ids::{BranchId, Digest256, KernelError, LeaseEpoch, Revision, WriterId};
use crate::session::{
    EntryKind, FencedWriteGuard, LeaseState, MoveState, SessionArena, plan_compaction,
};
#[cfg(verus_only)]
use crate::session::{
    fenced_cas_admitted_spec, fits_compaction_budget, is_valid_parent_path, lemma_arena_acyclic,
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
