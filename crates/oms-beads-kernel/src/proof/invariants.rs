use vstd::prelude::*;

#[cfg(verus_only)]
use crate::dag::{
    acyclic_spec, bead_blocked_spec, bead_ready_spec, epic_complete_spec,
    has_bead_priority_ancestor_spec, has_edge_spec, is_lower_bound_of_dependents_spec,
    is_unique_unclosed_blocker_spec, is_valid_priority_assignment_spec, is_valid_walk_spec,
    lemma_acyclic_no_cycles_any_length, lemma_open_ready_blocked_partition,
    lemma_unreachable_if_no_outgoing_edge, lemma_walk_implies_reaches, reaches_within_steps_spec,
};
#[cfg(verus_only)]
use crate::types::{BeadStatus, MAX_BEAD_PRIORITY};
use crate::{
    claim::{atomic_claim_bead, close_bead, release_claim, reopen_bead},
    dag::{
        BeadsGraphState, check_edge_would_create_cycle, effective_priority_step, is_reachable_exact,
    },
    paging::{PageBounds, compute_page_bounds},
    types::{
        AgentId, BeadId, BeadIssueType, BeadNode, BeadPriority, BeadRev, BeadsKernelError, DepEdge,
        DepKind,
    },
};

verus! {

/// Sum type enumerating every mutating transition on `BeadsGraphState` for universal inductive
/// verification (`Inv && Step ==> Inv`).
#[derive(Debug, Clone, Copy)]
pub enum BeadsGraphStep {
    AddBead {
        id: BeadId,
        issue_type: BeadIssueType,
        priority: BeadPriority,
        parent_idx: Option<usize>,
    },
    AddBlockingEdge {
        child_idx: usize,
        blocker_idx: usize,
    },
    ClaimBead {
        idx: usize,
        claimer: AgentId,
        expected_rev: BeadRev,
    },
    ReleaseClaim {
        idx: usize,
        caller: AgentId,
        expected_rev: BeadRev,
    },
    CloseBead {
        idx: usize,
        expected_rev: BeadRev,
    },
    ReopenBead {
        idx: usize,
        expected_rev: BeadRev,
    },
}

/// **Universal Graph Inductive Invariant Theorem**:
/// Executing ANY mutating step from `old(state).inv()` strictly preserves `final(state).inv()`
/// (including priority boundedness, strictly increasing bead IDs, valid parent indices,
/// in-bounds duplicate-free loopless edges, and exact finite-graph acyclicity).
pub fn theorem_graph_step_preserves_inv(
    state: &mut BeadsGraphState,
    step: BeadsGraphStep,
) -> (res: Result<(), BeadsKernelError>)
    requires
        old(state).inv(),
    ensures
        final(state).inv(),
        res.is_err() ==> (
            final(state).beads@ == old(state).beads@
            && final(state).edges@ == old(state).edges@
        ),
{
    match step {
        BeadsGraphStep::AddBead {
            id,
            issue_type,
            priority,
            parent_idx,
        } => match state.add_bead(id, issue_type, priority, parent_idx) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
        BeadsGraphStep::AddBlockingEdge {
            child_idx,
            blocker_idx,
        } => state.add_blocking_edge(child_idx, blocker_idx),
        BeadsGraphStep::ClaimBead {
            idx,
            claimer,
            expected_rev,
        } => match state.claim_bead(idx, claimer, expected_rev) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
        BeadsGraphStep::ReleaseClaim {
            idx,
            caller,
            expected_rev,
        } => match state.release_bead_claim(idx, caller, expected_rev) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
        BeadsGraphStep::CloseBead { idx, expected_rev } => {
            match state.close_bead_at(idx, expected_rev) {
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            }
        }
        BeadsGraphStep::ReopenBead { idx, expected_rev } => {
            match state.reopen_bead_at(idx, expected_rev) {
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            }
        }
    }
}

/// **Theorem 1 (Optimistic CAS & Atomic Claim Mutual Exclusion)**:
/// Once `atomic_claim_bead(&mut bead, holder, expected_rev)` succeeds at `next_rev`:
/// 1. `bead.status == InProgress`, `bead.assignee == Some(holder)`, and `bead.rev.0 == expected_rev.0 + 1`.
/// 2. Replaying the stale `expected_rev` fails closed with `Err(RevisionMismatch)` leaving `bead` identical.
/// 3. Any foreign claimer `other != holder` at `next_rev` fails closed with `Err(AlreadyClaimed { holder })`
///    leaving `bead` identical.
/// 4. Any foreign caller `other != holder` attempting `release_claim` fails closed with `Err(NotClaimHolder)`.
pub fn theorem_1_optimistic_cas_claim_mutual_exclusion(
    bead: &mut BeadNode,
    holder: AgentId,
    other: AgentId,
    expected_rev: BeadRev,
) -> (res: Result<BeadRev, BeadsKernelError>)
    requires
        holder != other,
    ensures
        res.is_ok() ==> (
            res.unwrap().0 == expected_rev.0 + 1
            && final(bead).rev == res.unwrap()
            && final(bead).status == BeadStatus::InProgress
            && final(bead).assignee == Some(holder)
        ),
        res.is_err() ==> *final(bead) == *old(bead),
{
    match atomic_claim_bead(bead, holder, expected_rev) {
        Err(e) => Err(e),
        Ok(next_rev) => {
            let ghost claimed_snap = *bead;

            // Stale revision fails closed with RevisionMismatch leaving bead byte-identical.
            let _stale_err = atomic_claim_bead(bead, holder, expected_rev);
            assert(_stale_err == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::RevisionMismatch));
            assert(*bead == claimed_snap);

            // Foreign claimer at current revision fails closed with AlreadyClaimed { holder }.
            let _foreign_err = atomic_claim_bead(bead, other, next_rev);
            assert(
                _foreign_err == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::AlreadyClaimed {
                    holder,
                })
            );
            assert(*bead == claimed_snap);

            // Foreign caller cannot release holder's claim.
            let _foreign_rel = release_claim(bead, other, next_rev);
            assert(_foreign_rel == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::NotClaimHolder));
            assert(*bead == claimed_snap);

            Ok(next_rev)
        }
    }
}

/// **Theorem 2 (Exact Finite-Graph Acyclicity & Arbitrary-Length Cycle Impossibility)**:
/// Any `BeadsGraphState` satisfying `state.inv()` contains zero cycles of ANY arbitrary length
/// (`walk.len() >= 2 ==> walk[0] != walk.last()`).
pub proof fn theorem_2_graph_inv_implies_no_cycles_any_length(
    state: BeadsGraphState,
    walk: Seq<int>,
)
    requires
        state.inv(),
        is_valid_walk_spec(state.beads@.len() as int, state.edges@, walk),
        walk.len() >= 2,
    ensures
        walk[0] != walk[walk.len() - 1],
{
    lemma_acyclic_no_cycles_any_length(state.beads@.len() as int, state.edges@, walk);
}

/// **Theorem 3 (Exact `Ready ⊔ Blocked` Partition of `Open` Beads)**:
/// For any `BeadsGraphState` and any in-bounds `idx`:
/// - `is_bead_ready(idx)` and `is_bead_blocked(idx)` are NEVER both true.
/// - Whenever `beads[idx].status == Open`, `is_bead_ready(idx) <==> !is_bead_blocked(idx)`.
pub fn theorem_3_open_ready_blocked_exact_partition(
    state: &BeadsGraphState,
    idx: usize,
) -> (res: (bool, bool))
    ensures
        res.0 == bead_ready_spec(state.beads@, state.edges@, idx as int),
        res.1 == bead_blocked_spec(state.beads@, state.edges@, idx as int),
        !(res.0 && res.1),
        ((idx as int) < state.beads@.len()
            && state.beads@[idx as int].status == BeadStatus::Open) ==> (res.0 <==> !res.1),
{
    let r = state.is_bead_ready(idx);
    let b = state.is_bead_blocked(idx);
    proof {
        lemma_open_ready_blocked_partition(state.beads@, state.edges@, idx as int);
    }
    (r, b)
}

/// **Theorem 4 (Blocker-Close Auto-Promotion)**:
/// Closing bead `blocker_idx` preserves `state.inv()`, never demotes any previously `Ready` bead
/// into `Blocked`, and automatically promotes an `Open` child bead `child_idx` whose unique
/// unclosed blocker was `blocker_idx` from `is_bead_blocked == true` to `is_bead_ready == true`.
pub fn theorem_4_blocker_close_auto_promotion(
    state: &mut BeadsGraphState,
    blocker_idx: usize,
    child_idx: usize,
    expected_rev: BeadRev,
) -> (res: Result<BeadRev, BeadsKernelError>)
    requires
        old(state).inv(),
        (blocker_idx as int) < old(state).beads@.len(),
        (child_idx as int) < old(state).beads@.len(),
        old(state).beads@[child_idx as int].status == BeadStatus::Open,
        old(state).beads@[blocker_idx as int].status != BeadStatus::Closed,
        has_edge_spec(old(state).edges@, child_idx as int, blocker_idx as int),
        forall|k: int|
            0 <= k < old(state).edges@.len()
                && ((#[trigger] old(state).edges@[k]).child_idx as int) == (child_idx as int)
                && (old(state).edges@[k].blocker_idx as int) != (blocker_idx as int)
                ==> old(state).beads@[old(state).edges@[k].blocker_idx as int].status
                    == BeadStatus::Closed,
    ensures
        final(state).inv(),
        bead_blocked_spec(old(state).beads@, old(state).edges@, child_idx as int),
        !bead_ready_spec(old(state).beads@, old(state).edges@, child_idx as int),
        res.is_ok() ==> (
            bead_ready_spec(final(state).beads@, final(state).edges@, child_idx as int)
            && !bead_blocked_spec(final(state).beads@, final(state).edges@, child_idx as int)
            && forall|i: int|
                0 <= i < old(state).beads@.len()
                    && (#[trigger] bead_ready_spec(old(state).beads@, old(state).edges@, i)) ==>
                    !bead_blocked_spec(final(state).beads@, final(state).edges@, i)
        ),
{
    let _was_blocked = state.is_bead_blocked(child_idx);
    let _was_ready = state.is_bead_ready(child_idx);
    assert(is_unique_unclosed_blocker_spec(
        state.beads@,
        state.edges@,
        child_idx as int,
        blocker_idx as int,
    ));
    let res = state.close_bead_at(blocker_idx, expected_rev);
    if res.is_ok() {
        let _now_ready = state.is_bead_ready(child_idx);
        let _now_blocked = state.is_bead_blocked(child_idx);
        assert(_now_ready);
        assert(!_now_blocked);
    }
    res
}

/// **Theorem 5 (Critical-Path Priority Inheritance Exact-Minimum & Least-Change Fixed-Point Optimality)**:
/// Computes effective priorities across `state`, proving:
/// 1. All values remain valid in `0..=4` and urgency never degrades (`eff[i] <= beads[i].priority`).
/// 2. Fixed-point edge inheritance: every blocking edge `(c -> b)` satisfies `eff[b] <= eff[c]`,
///    and transitively every `u` reaching `v` satisfies `eff[v] <= beads[u].priority`.
/// 3. Exact witness attainment (ruling out trivial all-zero solutions): for every `v`,
///    `eff[v] == beads[u].priority` for some `u` reaching `v` (`has_bead_priority_ancestor_spec`).
/// 4. Exact minimum / greatest lower bound: any `p` bounding `beads[u].priority` across
///    `{v} ∪ dependents*(v)` obeys `p <= eff[v]`.
/// 5. Least-change (maximal) fixed point: ANY valid priority-inheritance assignment `alt` obeys
///    `alt[v] <= eff[v]` for every node `v`.
pub fn theorem_5_critical_path_priority_inheritance(
    state: &BeadsGraphState,
) -> (eff: Vec<BeadPriority>)
    requires
        state.inv(),
    ensures
        eff@.len() == state.beads@.len(),
        forall|i: int|
            0 <= i < eff@.len() ==> (
                (#[trigger] eff@[i]).0 <= MAX_BEAD_PRIORITY
                && eff@[i].0 <= state.beads@[i].priority.0
            ),
        forall|k: int|
            0 <= k < state.edges@.len() ==> (
                eff@[((#[trigger] state.edges@[k]).blocker_idx as int)].0
                    <= eff@[state.edges@[k].child_idx as int].0
            ),
        forall|u: int, v: int|
            0 <= u < state.beads@.len()
                && 0 <= v < state.beads@.len()
                && reaches_within_steps_spec(state.edges@, u, v, state.beads@.len() as nat) ==> (
                (#[trigger] eff@[v]).0 <= (#[trigger] state.beads@[u]).priority.0
            ),
        forall|v: int|
            0 <= v < eff@.len() ==> has_bead_priority_ancestor_spec(
                state.edges@,
                state.beads@,
                #[trigger] eff@[v],
                state.beads@.len() as int,
                v,
            ),
        forall|v: int, p: u8|
            0 <= v < eff@.len()
                && (#[trigger] is_lower_bound_of_dependents_spec(
                    state.edges@,
                    state.beads@,
                    v,
                    p,
                )) ==> p <= eff@[v].0,
        forall|alt: Seq<BeadPriority>, v: int|
            0 <= v < eff@.len()
                && (#[trigger] is_valid_priority_assignment_spec(
                    state.beads@,
                    state.edges@,
                    alt,
                )) ==> (#[trigger] alt[v]).0 <= eff@[v].0,
{
    state.compute_effective_priorities()
}

/// **Theorem 6 (Parent-Epic Completion Rollup)**:
/// `is_epic_complete(epic_idx)` is `true` **iff** `epic_idx < beads.len()` and every child bead
/// with `parent_idx == Some(epic_idx)` has `status == Closed`, and agrees identically with
/// `epic_child_progress(epic_idx)` having `closed == total`.
pub fn theorem_6_epic_completion_rollup(
    state: &BeadsGraphState,
    epic_idx: usize,
) -> (res: bool)
    ensures
        res == epic_complete_spec(state.beads@, epic_idx as int),
        (epic_idx as int) < state.beads@.len() ==> (
            res <==> forall|i: int|
                0 <= i < state.beads@.len()
                    && (#[trigger] state.beads@[i]).parent_idx == Some(epic_idx)
                    ==> state.beads@[i].status == BeadStatus::Closed
        ),
{
    let complete = state.is_epic_complete(epic_idx);
    let (_closed_cnt, _total_cnt) = state.epic_child_progress(epic_idx);
    assert(complete <==> ((epic_idx as int) < state.beads@.len() && _closed_cnt == _total_cnt));
    complete
}

/// **Theorem 7 (Paging Zero-Overflow, Exact Slice Bounds & Strict Progress)**:
/// For ANY `total_len`, `offset`, `max_chars` up to `usize::MAX`, `compute_page_bounds`
/// never panics/overflows, obeys `start <= end <= total_len`, `end - start <= max_chars`,
/// `has_more <==> end < total_len`, clamps past-end offsets, and strictly decreases remaining
/// characters whenever `offset < total_len && max_chars > 0`.
pub fn theorem_7_paging_bounds_and_progress(
    total_len: usize,
    offset: usize,
    max_chars: usize,
) -> (res: PageBounds)
    ensures
        res.start <= res.end,
        res.end <= total_len,
        res.end - res.start <= max_chars,
        res.has_more <==> (res.end < total_len),
        offset >= total_len ==> (
            res.start == total_len && res.end == total_len && !res.has_more
        ),
        (offset < total_len && max_chars > 0) ==> (
            res.end > offset && (total_len - res.end) < (total_len - offset)
        ),
{
    compute_page_bounds(total_len, offset, max_chars)
}

// ============================================================================
// Non-Vacuity Verified End-to-End Trace Witnesses
// ============================================================================

/// **Non-Vacuity Witness 1**: Checked `BeadId`/`BeadRev` counters, `u64::MAX` overflow guard,
/// optimistic CAS claim mutual exclusion, stale rev rejection, release/close/reopen lifecycle.
pub fn verified_trace_types_and_cas_lifecycle() {
    let id1 = BeadId::new(1);
    let _id2 = id1.checked_next();
    assert(_id2 == Ok::<BeadId, BeadsKernelError>(BeadId(2)));
    let _id_ovf = BeadId::new(u64::MAX).checked_next();
    assert(_id_ovf == Err::<BeadId, BeadsKernelError>(BeadsKernelError::CounterOverflow));

    let _rev_ovf = BeadRev::new(u64::MAX).checked_next();
    assert(_rev_ovf == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::CounterOverflow));

    let _dk_blocks = DepKind::Blocks.is_blocking();
    let _dk_pc = DepKind::ParentChild.is_blocking();
    let _dk_rel = DepKind::Related.is_blocking();
    assert(_dk_blocks);
    assert(!_dk_pc);
    assert(!_dk_rel);

    let p1 = BeadPriority::new_checked(1).unwrap();
    let _p_bad = BeadPriority::new_checked(5);
    assert(_p_bad == Err::<BeadPriority, BeadsKernelError>(BeadsKernelError::InvalidPriority));

    let alice = AgentId::new(10);
    let bob = AgentId::new(20);

    let mut bead = BeadNode::new_open(id1, BeadIssueType::Task, p1, None).unwrap();
    assert(bead.rev == BeadRev(0));
    assert(bead.status == BeadStatus::Open);

    // 1. Alice claims at rev 0 -> rev 1, InProgress, assignee = Some(alice)
    let r1 = atomic_claim_bead(&mut bead, alice, BeadRev(0)).unwrap();
    assert(r1 == BeadRev(1));
    assert(bead.status == BeadStatus::InProgress);
    assert(bead.assignee == Some(alice));

    // 2. Stale rev 0 rejected with RevisionMismatch
    let _stale = atomic_claim_bead(&mut bead, alice, BeadRev(0));
    assert(_stale == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::RevisionMismatch));

    // 3. Bob rejected with AlreadyClaimed { holder: alice }
    let _bob_err = atomic_claim_bead(&mut bead, bob, r1);
    assert(
        _bob_err == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::AlreadyClaimed {
            holder: alice,
        })
    );

    // 4. Alice re-claims at rev 1 -> rev 2 (idempotent ownership, monotonic rev)
    let r2 = atomic_claim_bead(&mut bead, alice, r1).unwrap();
    assert(r2 == BeadRev(2));

    // 5. Bob cannot release Alice's claim; Alice releases -> Open, assignee = None, rev 3
    let _bob_rel = release_claim(&mut bead, bob, r2);
    assert(_bob_rel == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::NotClaimHolder));
    let r3 = release_claim(&mut bead, alice, r2).unwrap();
    assert(r3 == BeadRev(3));
    assert(bead.status == BeadStatus::Open);
    assert(bead.assignee.is_none());

    // 6. Bob now claims at rev 3 -> rev 4, then closes -> Closed, assignee = None, rev 5
    let r4 = atomic_claim_bead(&mut bead, bob, r3).unwrap();
    assert(r4 == BeadRev(4));
    assert(bead.assignee == Some(bob));
    let r5 = close_bead(&mut bead, r4).unwrap();
    assert(r5 == BeadRev(5));
    assert(bead.status == BeadStatus::Closed);
    assert(bead.assignee.is_none());

    // 7. Claiming Closed bead rejected with BeadClosed; reopen transitions to Open at rev 6
    let _claim_closed = atomic_claim_bead(&mut bead, alice, r5);
    assert(_claim_closed == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::BeadClosed));
    let r6 = reopen_bead(&mut bead, r5).unwrap();
    assert(r6 == BeadRev(6));
    assert(bead.status == BeadStatus::Open);
    assert(bead.assignee.is_none());
    let _reopen_open = reopen_bead(&mut bead, r6);
    assert(_reopen_open == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::BeadNotClosed));
}

/// Helper building a verified 3-node dependency chain `0 (P0) -> 1 (P2) -> 2 (P4)`.
fn build_verified_three_node_chain() -> (g: BeadsGraphState)
    ensures
        g.inv(),
        g.beads@.len() == 3,
        g.edges@.len() == 2,
        g.beads@[0].status == BeadStatus::Open,
        g.beads@[1].status == BeadStatus::Open,
        g.beads@[2].status == BeadStatus::Open,
        g.beads@[0].rev == BeadRev(0),
        g.beads@[1].rev == BeadRev(0),
        g.beads@[2].rev == BeadRev(0),
        g.beads@[0].priority == BeadPriority(0),
        g.beads@[1].priority == BeadPriority(2),
        g.beads@[2].priority == BeadPriority(4),
        g.edges@[0] == (DepEdge { child_idx: 0, blocker_idx: 1 }),
        g.edges@[1] == (DepEdge { child_idx: 1, blocker_idx: 2 }),
{
    let mut g = BeadsGraphState::new();
    let p0 = BeadPriority::new_checked(0).unwrap();
    let p2 = BeadPriority::new_checked(2).unwrap();
    let p4 = BeadPriority::new_checked(4).unwrap();

    let _i0 = g.add_bead(BeadId::new(1), BeadIssueType::Bug, p0, None).unwrap();
    let _i1 = g.add_bead(BeadId::new(2), BeadIssueType::Task, p2, None).unwrap();
    let _i2 = g.add_bead(BeadId::new(3), BeadIssueType::Chore, p4, None).unwrap();
    assert(_i0 == 0 && _i1 == 1 && _i2 == 2);

    proof {
        lemma_unreachable_if_no_outgoing_edge(g.edges@, 1, 0, 3);
    }
    let _e01 = g.add_blocking_edge(0, 1);
    assert(_e01 == Ok::<(), BeadsKernelError>(()));
    proof {
        lemma_unreachable_if_no_outgoing_edge(g.edges@, 2, 1, 3);
    }
    let _e12 = g.add_blocking_edge(1, 2);
    assert(_e12 == Ok::<(), BeadsKernelError>(()));
    g
}

/// **Non-Vacuity Witness 2a**: 3-node DAG (`0 -> 1 -> 2`) rejecting duplicate edges, self-loops,
/// 2-cycles, and 3-cycles (both stateful `BeadsGraphState` and stateless `check_edge_would_create_cycle`).
fn verified_trace_dag_cycle_rejections() {
    let mut g = build_verified_three_node_chain();

    // Duplicate edge (0 -> 1) rejected with DuplicateEdge
    assert(has_edge_spec(g.edges@, 0, 1));
    let _dup = g.add_blocking_edge(0, 1);
    assert(_dup == Err::<(), BeadsKernelError>(BeadsKernelError::DuplicateEdge));

    // Self-loop (1 -> 1) rejected with DependencyCycleDetected
    let _self_loop = g.add_blocking_edge(1, 1);
    assert(_self_loop == Err::<(), BeadsKernelError>(BeadsKernelError::DependencyCycleDetected));

    // 2-cycle (2 -> 1) rejected (since 1 -> 2 exists)
    proof {
        let w12 = seq![1int, 2int];
        assert(has_edge_spec(g.edges@, 1, 2));
        assert(is_valid_walk_spec(3, g.edges@, w12));
        lemma_walk_implies_reaches(3, g.edges@, w12, 3);
        assert(reaches_within_steps_spec(g.edges@, 1, 2, 3));
    }
    let _c2 = g.add_blocking_edge(2, 1);
    assert(_c2 == Err::<(), BeadsKernelError>(BeadsKernelError::DependencyCycleDetected));

    // 3-cycle (2 -> 0) rejected by both BeadsGraphState and stateless check_edge_would_create_cycle!
    proof {
        let w012 = seq![0int, 1int, 2int];
        assert(has_edge_spec(g.edges@, 0, 1));
        assert(has_edge_spec(g.edges@, 1, 2));
        assert(is_valid_walk_spec(3, g.edges@, w012));
        lemma_walk_implies_reaches(3, g.edges@, w012, 3);
        assert(reaches_within_steps_spec(g.edges@, 0, 2, 3));
    }
    let _reach_0_2 = is_reachable_exact(3, g.edges.as_slice(), 0, 2);
    assert(_reach_0_2);
    let _c3_state = g.add_blocking_edge(2, 0);
    let _c3_stateless = check_edge_would_create_cycle(3, g.edges.as_slice(), 2, 0);
    assert(_c3_state == Err::<(), BeadsKernelError>(BeadsKernelError::DependencyCycleDetected));
    assert(_c3_stateless == Err::<(), BeadsKernelError>(BeadsKernelError::DependencyCycleDetected));
    assert(acyclic_spec(3, g.edges@));
}

/// **Non-Vacuity Witness 2b**: Exact `Ready ⊔ Blocked` partition, critical-path priority
/// inheritance (`0 -> 1 -> 2`), and sequential Blocker-Close Auto-Promotion!
fn verified_trace_dag_partition_priority_and_auto_promotion() {
    let mut g = build_verified_three_node_chain();

    // Initially: 0 Blocked, 1 Blocked, 2 Ready
    let _r0 = g.is_bead_ready(0);
    let _b0 = g.is_bead_blocked(0);
    let _r1 = g.is_bead_ready(1);
    let _b1 = g.is_bead_blocked(1);
    let _r2 = g.is_bead_ready(2);
    let _b2 = g.is_bead_blocked(2);
    assert(!_r0 && _b0);
    assert(!_r1 && _b1);
    assert(_r2 && !_b2);

    // Critical-path priority inheritance promotes P0 urgency from 0 -> 1 -> 2!
    let _eff = g.compute_effective_priorities();
    assert(_eff@[0].0 <= g.beads@[0].priority.0);
    assert(_eff@[g.edges@[0].blocker_idx as int].0 <= _eff@[g.edges@[0].child_idx as int].0);
    assert(_eff@[g.edges@[1].blocker_idx as int].0 <= _eff@[g.edges@[1].child_idx as int].0);
    assert(_eff@[0] == BeadPriority(0));
    assert(_eff@[1] == BeadPriority(0));
    assert(_eff@[2] == BeadPriority(0));

    // Close bead 2 -> bead 1 auto-promotes from Blocked to Ready; bead 0 remains Blocked!
    let _close2 = g.close_bead_at(2, BeadRev(0));
    assert(_close2 == Ok::<BeadRev, BeadsKernelError>(BeadRev(1)));
    let _r1_after = g.is_bead_ready(1);
    let _b1_after = g.is_bead_blocked(1);
    let _r0_after = g.is_bead_ready(0);
    let _b0_after = g.is_bead_blocked(0);
    assert(_r1_after && !_b1_after);
    assert(!_r0_after && _b0_after);

    // Close bead 1 -> bead 0 auto-promotes from Blocked to Ready!
    let _close1 = g.close_bead_at(1, BeadRev(0));
    assert(_close1 == Ok::<BeadRev, BeadsKernelError>(BeadRev(1)));
    let _r0_final = g.is_bead_ready(0);
    let _b0_final = g.is_bead_blocked(0);
    assert(_r0_final && !_b0_final);
}

/// **Non-Vacuity Witness 2**: Full 3-node DAG (`0 -> 1 -> 2`), self-loop / duplicate / 2-cycle /
/// 3-cycle rejection, exact `Ready ⊔ Blocked` partition, critical-path priority inheritance,
/// and sequential Blocker-Close Auto-Promotion!
pub fn verified_trace_dag_cycles_partition_and_auto_promotion() {
    verified_trace_dag_cycle_rejections();
    verified_trace_dag_partition_priority_and_auto_promotion();
}

/// **Non-Vacuity Witness 3**: Single-pass `effective_priority_step` urgency monotonicity &
/// Parent-Epic Completion Rollup (`is_epic_complete` and `epic_child_progress`).
pub fn verified_trace_priority_step_and_epic_rollup() {
    let mut prios: Vec<BeadPriority> = Vec::new();
    prios.push(BeadPriority::new_checked(0).unwrap());
    prios.push(BeadPriority::new_checked(3).unwrap());
    let mut edges: Vec<DepEdge> = Vec::new();
    edges.push(DepEdge::new(0, 1));
    let ghost before1 = prios@;

    let _changed1 = effective_priority_step(&mut prios, edges.as_slice());
    assert(edges@[0] == DepEdge { child_idx: 0, blocker_idx: 1 });
    assert(prios@[0].0 <= before1[0].0);
    assert(prios@[1].0 <= before1[0].0);
    assert(prios@[0] == BeadPriority(0));
    assert(prios@[1] == BeadPriority(0));
    assert(prios@[1] != before1[1]);
    assert(prios@ != before1);
    assert(_changed1);

    let ghost before2 = prios@;
    let _changed2 = effective_priority_step(&mut prios, edges.as_slice());
    assert(prios@[0] == BeadPriority(0));
    assert(prios@[1] == BeadPriority(0));
    assert(prios@ =~= before2);
    assert(!_changed2);

    // Epic (idx 0) with 2 children (idx 1, idx 2)
    let mut g = BeadsGraphState::new();
    let p2 = BeadPriority::new_checked(2).unwrap();
    let epic = g.add_bead(BeadId::new(10), BeadIssueType::Epic, p2, None).unwrap();
    let c1 = g.add_bead(BeadId::new(11), BeadIssueType::Task, p2, Some(epic)).unwrap();
    let c2 = g.add_bead(BeadId::new(12), BeadIssueType::Bug, p2, Some(epic)).unwrap();
    assert(epic == 0 && c1 == 1 && c2 == 2);

    assert(g.beads@[1].parent_idx == Some(0usize));
    assert(g.beads@[1].status == BeadStatus::Open);
    let _ep0 = g.is_epic_complete(epic);
    assert(!_ep0);

    // Close child 1 -> still incomplete because child 2 is Open
    let _cl1 = g.close_bead_at(c1, BeadRev(0)).unwrap();
    assert(g.beads@[2].parent_idx == Some(0usize));
    assert(g.beads@[2].status == BeadStatus::Open);
    let _ep1 = g.is_epic_complete(epic);
    assert(!_ep1);

    // Close child 2 -> epic is now complete!
    let _cl2 = g.close_bead_at(c2, BeadRev(0)).unwrap();
    let _ep2 = g.is_epic_complete(epic);
    assert(_ep2);

    // Reopen child 1 -> epic becomes incomplete again!
    let _ro1 = g.reopen_bead_at(c1, _cl1).unwrap();
    assert(g.beads@[1].parent_idx == Some(0usize));
    assert(g.beads@[1].status == BeadStatus::Open);
    let _ep3 = g.is_epic_complete(epic);
    assert(!_ep3);
}

/// **Non-Vacuity Witness 4**: Verified zero-overflow paging bounds across normal pages,
/// exact end, past-end, empty input, and `usize::MAX` boundary.
pub fn verified_trace_paging_bounds() {
    let _p1 = compute_page_bounds(100, 0, 40);
    assert(_p1 == PageBounds { start: 0, end: 40, has_more: true });
    let _p2 = compute_page_bounds(100, 40, 40);
    assert(_p2 == PageBounds { start: 40, end: 80, has_more: true });
    let _p3 = compute_page_bounds(100, 80, 40);
    assert(_p3 == PageBounds { start: 80, end: 100, has_more: false });
    let _p_past = compute_page_bounds(100, 200, 40);
    assert(_p_past == PageBounds { start: 100, end: 100, has_more: false });
    let _p_empty = compute_page_bounds(0, 0, 40);
    assert(_p_empty == PageBounds { start: 0, end: 0, has_more: false });
    let _p_max = compute_page_bounds(usize::MAX, usize::MAX - 5, 8_000);
    assert(_p_max == PageBounds {
        start: (usize::MAX - 5) as usize,
        end: usize::MAX,
        has_more: false,
    });
}

/// **Non-Vacuity Witness 5**: Exact non-zero optimality of `compute_effective_priorities` /
/// `theorem_5_critical_path_priority_inheritance`, proving that a P1 -> P3 edge promotes the
/// blocker to EXACTLY P1 (not P0!) while an isolated P4 bead stays EXACTLY P4 (ruling out
/// trivial all-zero solutions directly in Verus).
pub fn verified_trace_effective_priority_exact_minimum() {
    let mut g = BeadsGraphState::new();
    let p1 = BeadPriority::new_checked(1).unwrap();
    let p3 = BeadPriority::new_checked(3).unwrap();
    let p4 = BeadPriority::new_checked(4).unwrap();

    let _i0 = g.add_bead(BeadId::new(1), BeadIssueType::Bug, p1, None).unwrap();
    let _i1 = g.add_bead(BeadId::new(2), BeadIssueType::Task, p3, None).unwrap();
    let _i2 = g.add_bead(BeadId::new(3), BeadIssueType::Chore, p4, None).unwrap();
    assert(_i0 == 0 && _i1 == 1 && _i2 == 2);

    proof {
        lemma_unreachable_if_no_outgoing_edge(g.edges@, 1, 0, 3);
    }
    let _e01 = g.add_blocking_edge(0, 1);
    assert(_e01 == Ok::<(), BeadsKernelError>(()));

    let _eff = theorem_5_critical_path_priority_inheritance(&g);
    proof {
        // Node 0 has no incoming edges, so only u == 0 reaches 0 -> eff[0] == P1 (NOT P0!).
        assert(has_bead_priority_ancestor_spec(g.edges@, g.beads@, _eff@[0], 3, 0));
        let u0 = choose|u: int|
            0 <= u < 3
                && reaches_within_steps_spec(g.edges@, u, 0, 3)
                && _eff@[0] == (#[trigger] g.beads@[u]).priority;
        if u0 != 0 {
            lemma_unreachable_if_no_outgoing_edge(g.edges@, u0, 0, 3);
            assert(false);
        }
        assert(_eff@[0] == BeadPriority(1));

        // Node 1 is reached by {0 (P1), 1 (P3)} only -> eff[1] <= P1 AND eff[1] in {P1, P3} -> eff[1] == P1!
        assert(has_bead_priority_ancestor_spec(g.edges@, g.beads@, _eff@[1], 3, 1));
        let u1 = choose|u: int|
            0 <= u < 3
                && reaches_within_steps_spec(g.edges@, u, 1, 3)
                && _eff@[1] == (#[trigger] g.beads@[u]).priority;
        if u1 == 2 {
            lemma_unreachable_if_no_outgoing_edge(g.edges@, 2, 1, 3);
            assert(false);
        }
        assert(g.edges@[0] == (DepEdge { child_idx: 0, blocker_idx: 1 }));
        assert(_eff@[g.edges@[0].blocker_idx as int].0 <= _eff@[g.edges@[0].child_idx as int].0);
        assert(_eff@[1].0 <= _eff@[0].0);
        assert(_eff@[1] == BeadPriority(1));

        // Isolated node 2 is reached only by itself (u == 2) -> eff[2] == P4 (NOT P0!).
        assert(has_bead_priority_ancestor_spec(g.edges@, g.beads@, _eff@[2], 3, 2));
        let u2 = choose|u: int|
            0 <= u < 3
                && reaches_within_steps_spec(g.edges@, u, 2, 3)
                && _eff@[2] == (#[trigger] g.beads@[u]).priority;
        if u2 == 0 {
            // Only outgoing edge from 0 goes to 1, and 1 has no outgoing edges -> 0 cannot reach 2.
            assert(reaches_within_steps_spec(g.edges@, 0, 2, 3));
            // Check no edge targets 2:
            assert(forall|k: int| 0 <= k < g.edges@.len() ==> ((#[trigger] g.edges@[k]).blocker_idx as int) != 2);
            assert(reaches_within_steps_spec(g.edges@, 0, 2, 2));
            assert(reaches_within_steps_spec(g.edges@, 0, 2, 1));
            assert(reaches_within_steps_spec(g.edges@, 0, 2, 0));
            assert(false);
        }
        if u2 == 1 {
            lemma_unreachable_if_no_outgoing_edge(g.edges@, 1, 2, 3);
            assert(false);
        }
        assert(_eff@[2] == BeadPriority(4));
    }
}

} // verus!
