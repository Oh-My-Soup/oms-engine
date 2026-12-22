use vstd::prelude::*;

#[cfg(verus_only)]
use crate::beads_dag::{
    BeadStatus, bead_ready_spec, is_dep_chain_spec, lemma_dep_chain_implies_bounded_reachability,
    lemma_dep_chain_strictly_decreasing_rank, lemma_strict_dag_no_cycles_any_length,
    lemma_strict_dag_no_self_loops, lemma_strict_dag_no_two_cycles, strict_dag_order_spec,
};
#[cfg(verus_only)]
use crate::turf::scopes_overlap_spec;
use crate::{
    beads_dag::{
        BeadPriority, BeadRecord, DepEdge, admit_dep_edge_preserving_ranks, atomic_claim_bead,
        can_add_edge_bounded_acyclic, can_add_edge_preserving_ranks, close_bead, is_bead_ready,
        promote_blocker_priority, validate_strict_dag_order,
    },
    clock::{
        AgentId, BoardKernelError, FileHash, RollupCitation, SymbolHash, Watermark, WatermarkClock,
        validate_rollup_provenance,
    },
    turf::{
        BoardGovernanceState, TurfScope, WriteGateDecision, scopes_overlap,
        theorem_1_halt_blocks_non_moderator_writes, theorem_2_dibs_turf_mutual_exclusion,
    },
};

verus! {

/// Sum type enumerating every mutating governance transition on `BoardGovernanceState`
/// for universal inductive verification (`Inv && Step ==> Inv`).
#[derive(Debug, Clone, Copy)]
pub enum BoardGovernanceStep {
    AcquireDibs {
        requester: AgentId,
        is_moderator: bool,
        scope: TurfScope,
        ttl_watermarks: u64,
    },
    DropDibs {
        caller: AgentId,
        is_moderator: bool,
        scope: TurfScope,
    },
    SetHalt {
        is_moderator: bool,
        halted: bool,
    },
    AdvanceClock,
}

/// **Universal Governance Inductive Step & Strict Watermark Monotonicity Theorem**:
/// Executing ANY governance step from `old(state).inv()` preserves `final(state).inv()`,
/// fails closed leaving `*final(state) == *old(state)` on `Err`, and strictly advances
/// `final(state).clock` by `+1` on `Ok`.
pub fn theorem_governance_step_preserves_inv_and_monotonic_clock(
    state: &mut BoardGovernanceState,
    step: BoardGovernanceStep,
) -> (res: Result<Watermark, BoardKernelError>)
    requires
        old(state).inv(),
    ensures
        final(state).inv(),
        res.is_err() ==> (
            *final(state) == *old(state)
            && final(state).clock == old(state).clock
        ),
        res.is_ok() ==> (
            res.unwrap().0 == old(state).clock.0 + 1
            && res.unwrap().0 > old(state).clock.0
            && final(state).clock == res.unwrap()
        ),
{
    match step {
        BoardGovernanceStep::AcquireDibs {
            requester,
            is_moderator,
            scope,
            ttl_watermarks,
        } => state.acquire_dibs(requester, is_moderator, scope, ttl_watermarks),
        BoardGovernanceStep::DropDibs {
            caller,
            is_moderator,
            scope,
        } => state.drop_dibs(caller, is_moderator, scope),
        BoardGovernanceStep::SetHalt {
            is_moderator,
            halted,
        } => state.set_halt(is_moderator, halted),
        BoardGovernanceStep::AdvanceClock => state.advance_clock(),
    }
}

/// **Theorem 1 (`HALT` Soundness & Moderator-Only `UNHALT`)**:
/// Whenever `state.halted && !is_moderator`, `evaluate_may_write` NEVER returns `Allowed`,
/// and a non-moderator attempting `set_halt(false, false)` is unconditionally rejected
/// with `BoardKernelError::ModeratorRequired` leaving `state.halted == true`.
pub fn theorem_halt_soundness_and_moderator_only_unhalt(
    state: &mut BoardGovernanceState,
    writer: AgentId,
    target: TurfScope,
) -> (gate: WriteGateDecision)
    requires
        old(state).inv(),
        old(state).halted,
    ensures
        final(state).inv(),
        *final(state) == *old(state),
        final(state).halted,
        gate == WriteGateDecision::BlockedByHalt,
        gate != WriteGateDecision::Allowed,
{
    let gate = theorem_1_halt_blocks_non_moderator_writes(state, writer, false, target);
    let _unhalt_attempt = state.set_halt(false, false);
    assert(_unhalt_attempt == Err::<Watermark, BoardKernelError>(BoardKernelError::ModeratorRequired));
    gate
}

/// **Theorem 2 (`DIBS` Hierarchical Turf Mutual Exclusion)**:
/// Under `state.inv()`, if agent `a` holds a live `DibsLease` on `s1` at `state.clock`, then
/// for EVERY distinct non-moderator agent `b != a` and EVERY overlapping scope `s2`
/// (`scopes_overlap_spec(s1, s2)`):
/// 1. `evaluate_may_write(b, false, s2)` NEVER returns `Allowed`, and
/// 2. `acquire_dibs(b, false, s2, ttl)` fails closed (`Err`) leaving `*state` unchanged.
pub fn theorem_dibs_hierarchical_mutual_exclusion(
    state: &mut BoardGovernanceState,
    a: AgentId,
    b: AgentId,
    s1: TurfScope,
    s2: TurfScope,
    lease_idx: usize,
    ttl_watermarks: u64,
) -> (gate: WriteGateDecision)
    requires
        old(state).inv(),
        a != b,
        scopes_overlap_spec(s1, s2),
        (lease_idx as int) < old(state).active_dibs@.len(),
        old(state).active_dibs@[lease_idx as int].holder == a,
        old(state).active_dibs@[lease_idx as int].scope == s1,
        old(state).active_dibs@[lease_idx as int].is_live_at_spec(old(state).clock),
    ensures
        final(state).inv(),
        *final(state) == *old(state),
        gate != WriteGateDecision::Allowed,
{
    let gate = theorem_2_dibs_turf_mutual_exclusion(state, a, b, s1, s2, lease_idx);
    let _acquire_attempt = state.acquire_dibs(b, false, s2, ttl_watermarks);
    assert(_acquire_attempt.is_err());
    gate
}

/// **Theorem 3 (`Beads` Atomic Claim Mutual Exclusion)**:
/// Once `atomic_claim_bead(&mut bead, holder)` succeeds, `bead` transitions to `InProgress`
/// owned by `Some(holder)`, an idempotent retry by `holder` succeeds identically, and ANY
/// distinct claimer `other != holder` fails closed with `Err(AlreadyClaimed { holder })`
/// leaving `bead` unchanged.
pub fn theorem_beads_atomic_claim_mutual_exclusion(
    bead: &mut BeadRecord,
    holder: AgentId,
    other: AgentId,
) -> (res: Result<(), BoardKernelError>)
    requires
        holder != other,
    ensures
        res.is_ok() ==> (
            final(bead).status == BeadStatus::InProgress
            && final(bead).assignee == Some(holder)
        ),
        res.is_err() ==> *final(bead) == *old(bead),
{
    match atomic_claim_bead(bead, holder) {
        Err(e) => Err(e),
        Ok(()) => {
            let ghost claimed_snap = *bead;
            let _retry_ok = atomic_claim_bead(bead, holder);
            assert(_retry_ok == Ok::<(), BoardKernelError>(()));
            assert(*bead == claimed_snap);

            let _foreign_err = atomic_claim_bead(bead, other);
            assert(_foreign_err == Err::<(), BoardKernelError>(
                BoardKernelError::AlreadyClaimed { holder }
            ));
            assert(*bead == claimed_snap);
            Ok(())
        }
    }
}

/// **Theorem 4 (`Beads` DAG Acyclicity & Multi-Hop Cycle Rejection)**:
/// Combines strict topological rank acyclicity (zero self-loops, zero 2-cycles, strictly
/// decreasing rank along every chain, zero cycles of arbitrary length) with bounded-reachability
/// cycle rejection whenever an existing dependency chain `blocker ->* child` of length
/// `<= num_nodes` edges exists.
pub proof fn theorem_dag_acyclicity_and_bounded_cycle_completeness(
    num_nodes: int,
    topo_rank: Seq<u64>,
    edges: Seq<DepEdge>,
    chain: Seq<usize>,
)
    requires
        strict_dag_order_spec(num_nodes, topo_rank, edges),
        is_dep_chain_spec(edges, chain),
    ensures
        forall|k: int|
            0 <= k < edges.len() ==> (#[trigger] edges[k]).child_idx != edges[k].blocker_idx,
        topo_rank[chain[chain.len() - 1] as int] < topo_rank[chain[0] as int],
        chain[chain.len() - 1] != chain[0],
        (chain.len() - 1 <= num_nodes) ==> crate::beads_dag::reaches_within_steps_spec(
            num_nodes,
            edges,
            chain[0] as int,
            chain[chain.len() - 1] as int,
            num_nodes as nat,
        ),
{
    lemma_strict_dag_no_self_loops(num_nodes, topo_rank, edges);
    lemma_dep_chain_strictly_decreasing_rank(num_nodes, topo_rank, edges, chain);
    lemma_strict_dag_no_cycles_any_length(num_nodes, topo_rank, edges, chain);
    if edges.len() > 0 {
        lemma_strict_dag_no_two_cycles(num_nodes, topo_rank, edges, 0, 0);
    }
    if chain.len() - 1 <= num_nodes {
        assert forall|s: int| 0 <= s < chain.len() implies ((#[trigger] chain[s]) as int) < num_nodes by {
            if s < chain.len() - 1 {
                let k = choose|k: int|
                    0 <= k < edges.len()
                        && (#[trigger] edges[k]).child_idx == chain[s]
                        && edges[k].blocker_idx == chain[s + 1];
                assert((edges[k].child_idx as int) < num_nodes);
            } else {
                let prev = chain.len() - 2;
                assert(0 <= prev < chain.len() - 1);
                let _p = chain[prev];
                let k = choose|k: int|
                    0 <= k < edges.len()
                        && (#[trigger] edges[k]).child_idx == chain[prev]
                        && edges[k].blocker_idx == chain[prev + 1];
                assert((edges[k].blocker_idx as int) < num_nodes);
            }
        };
        lemma_dep_chain_implies_bounded_reachability(
            num_nodes,
            edges,
            chain,
            num_nodes as nat,
        );
    }
}

// ============================================================================
// Non-Vacuity Verified End-to-End Trace Witnesses
// ============================================================================

/// **Non-Vacuity Witness 1**: Monotonic `WatermarkClock` progression, `u64::MAX` overflow guard,
/// and `ROLLUP` provenance validation (valid rollup + all 4 rejection modes).
pub fn verified_trace_watermark_and_rollup_provenance() {
    let mut clock = WatermarkClock::new(Watermark::new(0));
    let _w1 = clock.advance();
    assert(_w1 == Ok::<Watermark, BoardKernelError>(Watermark(1)));
    let _w2 = clock.advance();
    assert(_w2 == Ok::<Watermark, BoardKernelError>(Watermark(2)));
    let _w3 = clock.advance();
    assert(_w3 == Ok::<Watermark, BoardKernelError>(Watermark(3)));
    let cur = clock.current();
    assert(cur == Watermark(3));

    // Overflow fail-closed witness at u64::MAX
    let mut max_clock = WatermarkClock::new(Watermark::new(u64::MAX));
    let _ovf = max_clock.advance();
    assert(_ovf == Err::<Watermark, BoardKernelError>(BoardKernelError::ClockOverflow));
    let _max_cur = max_clock.current();
    assert(_max_cur == Watermark(u64::MAX));

    // Valid ROLLUP provenance witness at rollup_watermark = 3 <= current_clock = 3
    let mut valid_cites: Vec<RollupCitation> = Vec::new();
    valid_cites.push(RollupCitation::new(101, Watermark::new(1), true));
    valid_cites.push(RollupCitation::new(102, Watermark::new(3), true));
    let _ok_rollup = validate_rollup_provenance(
        cur,
        Watermark::new(3),
        valid_cites.as_slice(),
    );
    assert(_ok_rollup == Ok::<(), BoardKernelError>(()));

    // Rejection 1: future rollup watermark (4 > 3)
    let _err_future = validate_rollup_provenance(
        cur,
        Watermark::new(4),
        valid_cites.as_slice(),
    );
    assert(_err_future == Err::<(), BoardKernelError>(BoardKernelError::FutureRollupWatermark));

    // Rejection 2: empty citations
    let empty_cites: Vec<RollupCitation> = Vec::new();
    let _err_empty = validate_rollup_provenance(
        cur,
        Watermark::new(3),
        empty_cites.as_slice(),
    );
    assert(_err_empty == Err::<(), BoardKernelError>(BoardKernelError::EmptyRollupCitations));

    // Rejection 3: citation item exceeds rollup watermark (item @ 3 > rollup @ 2)
    assert(valid_cites@[1].item_watermark.0 > 2);
    let _err_exceeds = validate_rollup_provenance(
        cur,
        Watermark::new(2),
        valid_cites.as_slice(),
    );
    assert(_err_exceeds.is_err());

    // Rejection 4: missing cited item (!exists)
    let mut missing_cites: Vec<RollupCitation> = Vec::new();
    missing_cites.push(RollupCitation::new(999, Watermark::new(1), false));
    assert(!missing_cites@[0].exists);
    let _err_missing = validate_rollup_provenance(
        cur,
        Watermark::new(3),
        missing_cites.as_slice(),
    );
    assert(_err_missing.is_err());
}

/// **Non-Vacuity Witness 2**: Hierarchical `DIBS` turf mutual exclusion (`FilePath` vs `FileSymbol`
/// and `WholeBoard` overlap!), disjoint scope concurrency, explicit `drop_dibs`, and TTL expiry.
pub fn verified_trace_dibs_path_vs_symbol_overlap_and_ttl_expiry() {
    let alpha = AgentId::new(1);
    let beta = AgentId::new(2);
    let board_all = TurfScope::WholeBoard { board_id: 1 };
    let file_a = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(42),
    };
    let sym_a1 = TurfScope::FileSymbol {
        board_id: 1,
        file_hash: FileHash::new(42),
        sym_hash: SymbolHash::new(99),
    };
    let file_b = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(77),
    };

    let _ov_fs = scopes_overlap(file_a, sym_a1);
    let _ov_sf = scopes_overlap(sym_a1, file_a);
    let _ov_bs = scopes_overlap(board_all, sym_a1);
    let _ov_ab = scopes_overlap(file_a, file_b);
    assert(_ov_fs);
    assert(_ov_sf);
    assert(_ov_bs);
    assert(!_ov_ab);

    let mut gov = BoardGovernanceState::new(Watermark::new(10));
    assert(gov.inv());
    let _inv_ok = gov.check_inv();
    assert(_inv_ok);

    // 1. Alpha acquires DIBS on `file_a` (`path:42`) with TTL = 3 watermarks (clock 10 -> 11, expires @ 14)
    let _w1 = gov.acquire_dibs(alpha, false, file_a, 3);
    assert(_w1 == Ok::<Watermark, BoardKernelError>(Watermark(11)));
    assert(gov.inv());

    // Alpha is permitted to write to `file_a` and nested symbol `sym_a1`
    let _alpha_file_gate = gov.evaluate_may_write(alpha, false, file_a);
    let _alpha_sym_gate = gov.evaluate_may_write(alpha, false, sym_a1);
    assert(_alpha_file_gate == WriteGateDecision::Allowed);
    assert(_alpha_sym_gate == WriteGateDecision::Allowed);

    // Beta is BLOCKED on nested `sym_a1` (`path` vs `sym` overlap!) and on `WholeBoard`!
    assert(gov.active_dibs@[0].is_live_at_spec(gov.clock));
    let _beta_sym_gate = gov.evaluate_may_write(beta, false, sym_a1);
    assert(_beta_sym_gate == WriteGateDecision::BlockedByDibs { holder: alpha });
    let _beta_board_gate = gov.evaluate_may_write(beta, false, board_all);
    assert(_beta_board_gate == WriteGateDecision::BlockedByDibs { holder: alpha });

    // Beta cannot acquire overlapping DIBS on `sym_a1`
    let _beta_conflict = gov.acquire_dibs(beta, false, sym_a1, 5);
    assert(_beta_conflict.is_err());
    assert(gov.clock == Watermark(11));

    // Beta CAN write and acquire DIBS on disjoint `file_b` (clock 11 -> 12, expires @ 14)
    let _beta_file_b_gate = gov.evaluate_may_write(beta, false, file_b);
    assert(_beta_file_b_gate == WriteGateDecision::Allowed);
    let _w2 = gov.acquire_dibs(beta, false, file_b, 2);
    assert(_w2 == Ok::<Watermark, BoardKernelError>(Watermark(12)));
    assert(gov.inv());

    // Beta cannot drop Alpha's DIBS on `file_a` without moderator privilege
    assert(gov.active_dibs@[0].is_live_at_spec(gov.clock));
    let _bad_drop = gov.drop_dibs(beta, false, file_a);
    assert(_bad_drop.is_err());

    // Alpha drops DIBS on `file_a` (clock 12 -> 13)
    let ghost pre_drop_leases = gov.active_dibs@;
    let _w3 = gov.drop_dibs(alpha, false, file_a);
    assert(_w3 == Ok::<Watermark, BoardKernelError>(Watermark(13)));
    assert(gov.inv());

    // Now Beta is Allowed on `sym_a1`!
    proof {
        assert forall|k: int| 0 <= k < gov.active_dibs@.len() implies !(
            (#[trigger] gov.active_dibs@[k]).is_live_at_spec(gov.clock)
            && gov.active_dibs@[k].holder != beta
            && scopes_overlap_spec(gov.active_dibs@[k].scope, sym_a1)
        ) by {
            let orig = choose|orig: int|
                0 <= orig < pre_drop_leases.len() && gov.active_dibs@[k] == pre_drop_leases[orig];
            assert(pre_drop_leases.len() == 2);
            assert(orig == 0 || orig == 1);
        };
    }
    let _beta_after_drop = gov.evaluate_may_write(beta, false, sym_a1);
    assert(_beta_after_drop == WriteGateDecision::Allowed);

    // Advance clock 13 -> 14: Beta's TTL=2 lease on `file_b` (expires @ 14) naturally expires!
    let _w4 = gov.advance_clock();
    assert(_w4 == Ok::<Watermark, BoardKernelError>(Watermark(14)));
    proof {
        assert forall|k: int| 0 <= k < gov.active_dibs@.len() implies !(
            (#[trigger] gov.active_dibs@[k]).is_live_at_spec(gov.clock)
        ) by {
            let orig = choose|orig: int|
                0 <= orig < pre_drop_leases.len() && gov.active_dibs@[k] == pre_drop_leases[orig];
            assert(orig == 0 || orig == 1);
        };
    }
    let _alpha_after_ttl = gov.evaluate_may_write(alpha, false, file_b);
    assert(_alpha_after_ttl == WriteGateDecision::Allowed);
}

/// **Non-Vacuity Witness 3**: Emergency `HALT` freeze blocking all non-moderator writes while
/// permitting moderator remediation, and moderator-only `UNHALT` restoration.
pub fn verified_trace_halt_and_moderator_unhalt() {
    let worker = AgentId::new(10);
    let moderator = AgentId::new(99);
    let scope = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(7),
    };

    let mut gov = BoardGovernanceState::new(Watermark::new(0));
    let _pre_gate = gov.evaluate_may_write(worker, false, scope);
    assert(_pre_gate == WriteGateDecision::Allowed);

    // Non-moderator pulls emergency HALT (clock 0 -> 1)
    let _h1 = gov.set_halt(false, true);
    assert(_h1 == Ok::<Watermark, BoardKernelError>(Watermark(1)));
    assert(gov.halted);

    // Worker writes and DIBS acquisitions are blocked by HALT; moderator remains Allowed
    let _worker_halted_gate = gov.evaluate_may_write(worker, false, scope);
    let _mod_halted_gate = gov.evaluate_may_write(moderator, true, scope);
    assert(_worker_halted_gate == WriteGateDecision::BlockedByHalt);
    assert(_mod_halted_gate == WriteGateDecision::Allowed);
    let _worker_dibs = gov.acquire_dibs(worker, false, scope, 5);
    assert(_worker_dibs == Err::<Watermark, BoardKernelError>(BoardKernelError::BoardHalted));

    // Non-moderator UNHALT attempt is rejected with ModeratorRequired
    let _bad_unhalt = gov.set_halt(false, false);
    assert(_bad_unhalt == Err::<Watermark, BoardKernelError>(BoardKernelError::ModeratorRequired));
    assert(gov.halted);

    // Moderator UNHALT succeeds (clock 1 -> 2) and restores worker write access
    let _h2 = gov.set_halt(true, false);
    assert(_h2 == Ok::<Watermark, BoardKernelError>(Watermark(2)));
    assert(!gov.halted);
    let _post_gate = gov.evaluate_may_write(worker, false, scope);
    assert(_post_gate == WriteGateDecision::Allowed);
}

/// **Non-Vacuity Witness 4**: `Beads` atomic claim contention, priority promotion,
/// ready-frontier progression (`2 -> 1 -> 0`), and DAG self-loop / 2-cycle / 3-cycle rejection.
pub fn verified_trace_beads_claim_ready_and_dag_cycle_rejection() {
    let worker_a = AgentId::new(1);
    let worker_b = AgentId::new(2);

    let p1 = BeadPriority::new_checked(1).unwrap();
    let p2 = BeadPriority::new_checked(2).unwrap();
    let p3 = BeadPriority::new_checked(3).unwrap();
    let _p_bad = BeadPriority::new_checked(5);
    assert(_p_bad == Err::<BeadPriority, BoardKernelError>(BoardKernelError::InvalidBeadPriority));

    // 3 beads: bead 0 (P1) depends on bead 1 (P2), which depends on bead 2 (P3).
    let b0 = BeadRecord::new_open(100, p1).unwrap();
    let mut b1 = BeadRecord::new_open(101, p2).unwrap();
    let mut b2 = BeadRecord::new_open(102, p3).unwrap();

    // Promote blocker priorities along 0 -> 1 -> 2 so root blocker `b2` inherits P1 urgency!
    let _prom1 = promote_blocker_priority(&b0, &mut b1);
    assert(_prom1 == Ok::<BeadPriority, BoardKernelError>(BeadPriority(1)));
    let _prom2 = promote_blocker_priority(&b1, &mut b2);
    assert(_prom2 == Ok::<BeadPriority, BoardKernelError>(BeadPriority(1)));
    assert(b2.priority == BeadPriority(1));

    // Build verified DAG with strict topological ranks [30, 20, 10] (`rank[blocker] < rank[child]`)
    let mut ranks: Vec<u64> = Vec::new();
    ranks.push(30);
    ranks.push(20);
    ranks.push(10);

    let mut edges: Vec<DepEdge> = Vec::new();
    let _dag_ok_0 = validate_strict_dag_order(3, ranks.as_slice(), edges.as_slice());
    assert(_dag_ok_0);

    let _add_0_1 = admit_dep_edge_preserving_ranks(
        3,
        ranks.as_slice(),
        &mut edges,
        DepEdge::new(0, 1),
    );
    assert(_add_0_1 == Ok::<(), BoardKernelError>(()));
    let _add_1_2 = admit_dep_edge_preserving_ranks(
        3,
        ranks.as_slice(),
        &mut edges,
        DepEdge::new(1, 2),
    );
    assert(_add_1_2 == Ok::<(), BoardKernelError>(()));
    let _dag_ok_2 = validate_strict_dag_order(3, ranks.as_slice(), edges.as_slice());
    assert(_dag_ok_2);

    // Cycle rejections (both rank-based AND bounded-reachability based!):
    // 1. Self-loop (1 -> 1)
    let self_loop = DepEdge::new(1, 1);
    let _sl_rank = can_add_edge_preserving_ranks(3, ranks.as_slice(), edges.as_slice(), self_loop);
    let _sl_reach = can_add_edge_bounded_acyclic(3, edges.as_slice(), self_loop);
    assert(_sl_rank == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected));
    assert(_sl_reach == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected));

    // 2. 2-cycle (2 -> 1, against existing 1 -> 2)
    let two_cycle = DepEdge::new(2, 1);
    let _c2_rank = can_add_edge_preserving_ranks(3, ranks.as_slice(), edges.as_slice(), two_cycle);
    proof {
        let chain2 = seq![1usize, 2usize];
        assert(edges@[1] == DepEdge { child_idx: 1, blocker_idx: 2 });
        assert forall|s: int| 0 <= s < chain2.len() - 1 implies exists|k: int|
            0 <= k < edges@.len()
                && (#[trigger] edges@[k]).child_idx == (#[trigger] chain2[s])
                && edges@[k].blocker_idx == chain2[s + 1] by {
            assert(s == 0);
            assert(edges@[1].child_idx == chain2[0] && edges@[1].blocker_idx == chain2[1]);
        };
        assert(is_dep_chain_spec(edges@, chain2));
        theorem_dag_acyclicity_and_bounded_cycle_completeness(3, ranks@, edges@, chain2);
        assert(chain2[0] == 1usize && chain2[chain2.len() - 1] == 2usize);
    }
    let _c2_reach = can_add_edge_bounded_acyclic(3, edges.as_slice(), two_cycle);
    assert(_c2_rank == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected));
    assert(_c2_reach == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected));

    // 3. 3-cycle (2 -> 0, against existing 0 -> 1 -> 2)
    let three_cycle = DepEdge::new(2, 0);
    let _c3_rank = can_add_edge_preserving_ranks(3, ranks.as_slice(), edges.as_slice(), three_cycle);
    assert(_c3_rank == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected));
    proof {
        let chain = seq![0usize, 1usize, 2usize];
        assert(edges@[0] == DepEdge { child_idx: 0, blocker_idx: 1 });
        assert(edges@[1] == DepEdge { child_idx: 1, blocker_idx: 2 });
        assert forall|s: int| 0 <= s < chain.len() - 1 implies exists|k: int|
            0 <= k < edges@.len()
                && (#[trigger] edges@[k]).child_idx == (#[trigger] chain[s])
                && edges@[k].blocker_idx == chain[s + 1] by {
            if s == 0 {
                assert(edges@[0].child_idx == chain[0] && edges@[0].blocker_idx == chain[1]);
            } else {
                assert(edges@[1].child_idx == chain[1] && edges@[1].blocker_idx == chain[2]);
            }
        };
        assert(is_dep_chain_spec(edges@, chain));
        theorem_dag_acyclicity_and_bounded_cycle_completeness(3, ranks@, edges@, chain);
        assert(chain[0] == 0usize && chain[chain.len() - 1] == 2usize);
    }
    let _c3_reach = can_add_edge_bounded_acyclic(3, edges.as_slice(), three_cycle);
    assert(_c3_reach == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected));

    // Ready-frontier & atomic claim contention progression!
    let mut beads: Vec<BeadRecord> = Vec::new();
    beads.push(b0);
    beads.push(b1);
    beads.push(b2);

    let _r0_init = is_bead_ready(beads.as_slice(), edges.as_slice(), 0);
    let _r1_init = is_bead_ready(beads.as_slice(), edges.as_slice(), 1);
    let _r2_init = is_bead_ready(beads.as_slice(), edges.as_slice(), 2);
    assert(!_r0_init);
    assert(!_r1_init);
    assert(_r2_init);

    // Worker A claims root blocker b2; Worker B's concurrent claim is rejected with AlreadyClaimed!
    let mut root_bead = beads[2];
    let _claim_a = atomic_claim_bead(&mut root_bead, worker_a);
    assert(_claim_a == Ok::<(), BoardKernelError>(()));
    assert(root_bead.status == BeadStatus::InProgress);
    assert(root_bead.assignee == Some(worker_a));

    let _claim_b = atomic_claim_bead(&mut root_bead, worker_b);
    assert(
        _claim_b == Err::<(), BoardKernelError>(BoardKernelError::AlreadyClaimed {
            holder: worker_a,
        })
    );
    assert(root_bead.assignee == Some(worker_a));

    // Once root_bead is InProgress, bead 2 is no longer on the ready frontier
    let mut beads_mid: Vec<BeadRecord> = Vec::new();
    beads_mid.push(b0);
    beads_mid.push(b1);
    beads_mid.push(root_bead);
    let _r2_mid = is_bead_ready(beads_mid.as_slice(), edges.as_slice(), 2);
    let _r1_mid = is_bead_ready(beads_mid.as_slice(), edges.as_slice(), 1);
    assert(!_r2_mid);
    assert(!_r1_mid);

    // Worker A closes root_bead -> bead 1 is promoted into the ready frontier (bead 0 still blocked!)
    close_bead(&mut root_bead);
    assert(root_bead.status == BeadStatus::Closed);
    let _claim_closed = atomic_claim_bead(&mut root_bead, worker_a);
    assert(_claim_closed == Err::<(), BoardKernelError>(BoardKernelError::BeadClosed));

    let mut beads_after_2: Vec<BeadRecord> = Vec::new();
    beads_after_2.push(b0);
    beads_after_2.push(b1);
    beads_after_2.push(root_bead);
    let _r2_after = is_bead_ready(beads_after_2.as_slice(), edges.as_slice(), 2);
    let _r1_after = is_bead_ready(beads_after_2.as_slice(), edges.as_slice(), 1);
    let _r0_after = is_bead_ready(beads_after_2.as_slice(), edges.as_slice(), 0);
    assert(!_r2_after);
    assert(_r1_after);
    assert(!_r0_after);
    assert(bead_ready_spec(beads_after_2@, edges@, 1));
}

} // verus!
