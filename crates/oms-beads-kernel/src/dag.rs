use vstd::prelude::*;

#[cfg(verus_only)]
use crate::claim::{
    can_atomic_claim_spec, can_close_bead_spec, can_release_claim_spec, can_reopen_bead_spec,
};
use crate::{
    claim::{atomic_claim_bead, close_bead, release_claim, reopen_bead},
    types::{
        AgentId, BeadId, BeadIssueType, BeadNode, BeadPriority, BeadRev, BeadStatus,
        BeadsKernelError, DepEdge, opt_usize_eq,
    },
};

verus! {

// ============================================================================
// 1. Exact Finite-Graph Reachability, Acyclicity & Cycle Impossibility Proofs
// ============================================================================

/// Pure specification: every edge in `edges` has both endpoints strictly `< num_nodes`.
pub open spec fn all_edges_in_bounds_spec(num_nodes: int, edges: Seq<DepEdge>) -> bool {
    forall|k: int|
        0 <= k < edges.len() ==> (
            ((#[trigger] edges[k]).child_idx as int) < num_nodes
            && (edges[k].blocker_idx as int) < num_nodes
        )
}

/// Pure specification: edge `(u -> v)` exists in `edges`.
pub open spec fn has_edge_spec(edges: Seq<DepEdge>, u: int, v: int) -> bool {
    exists|k: int|
        0 <= k < edges.len()
            && ((#[trigger] edges[k]).child_idx as int) == u
            && (edges[k].blocker_idx as int) == v
}

/// Pure specification of `<= steps`-hop reachability from `from` to `target` along `edges`.
pub open spec fn reaches_within_steps_spec(
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    steps: nat,
) -> bool
    decreases steps,
{
    if steps == 0 {
        from == target
    } else {
        reaches_within_steps_spec(edges, from, target, (steps - 1) as nat)
            || exists|k: int|
                0 <= k < edges.len()
                    && (edges[k].blocker_idx as int) == target
                    && reaches_within_steps_spec(
                        edges,
                        from,
                        (#[trigger] edges[k]).child_idx as int,
                        (steps - 1) as nat,
                    )
    }
}

/// Pure specification of `<= steps`-hop reachability restricted to in-bounds vertices `0..num_nodes`
/// and in-bounds edges. Coincides identically with `reaches_within_steps_spec` whenever all edges
/// and endpoints lie in `0..num_nodes`.
pub open spec fn reaches_in_graph_within_steps_spec(
    num_nodes: int,
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    steps: nat,
) -> bool
    decreases steps,
{
    if steps == 0 {
        0 <= from < num_nodes && target == from
    } else {
        reaches_in_graph_within_steps_spec(num_nodes, edges, from, target, (steps - 1) as nat)
            || exists|k: int|
                0 <= k < edges.len()
                    && ((#[trigger] edges[k]).child_idx as int) < num_nodes
                    && (edges[k].blocker_idx as int) < num_nodes
                    && (edges[k].blocker_idx as int) == target
                    && reaches_in_graph_within_steps_spec(
                        num_nodes,
                        edges,
                        from,
                        edges[k].child_idx as int,
                        (steps - 1) as nat,
                    )
    }
}

/// Pure specification of non-empty reachability (`1..=steps` hops) from `from` to `target`.
pub open spec fn reaches_pos_within_steps_spec(
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    steps: nat,
) -> bool {
    steps >= 1 && exists|k: int|
        0 <= k < edges.len()
            && ((#[trigger] edges[k]).child_idx as int) == from
            && reaches_within_steps_spec(
                edges,
                edges[k].blocker_idx as int,
                target,
                (steps - 1) as nat,
            )
}

/// Pure specification: vertex `u` has a non-empty directed cycle returning to `u` within `steps` hops.
pub open spec fn has_cycle_at_spec(edges: Seq<DepEdge>, u: int, steps: nat) -> bool {
    reaches_pos_within_steps_spec(edges, u, u, steps)
}

/// Pure specification of exact finite-graph acyclicity on `0..num_nodes`:
/// no node `u` can reach itself in `1..=num_nodes` steps.
pub open spec fn acyclic_spec(num_nodes: int, edges: Seq<DepEdge>) -> bool {
    forall|u: int|
        0 <= u < num_nodes ==> !(#[trigger] has_cycle_at_spec(edges, u, num_nodes as nat))
}

/// Pure specification of a valid directed walk `[v_0, v_1, ..., v_m]` (`m >= 0`) on `0..num_nodes`
/// using edges in `edges`.
pub open spec fn is_valid_walk_spec(
    num_nodes: int,
    edges: Seq<DepEdge>,
    walk: Seq<int>,
) -> bool {
    &&& walk.len() >= 1
    &&& forall|i: int| 0 <= i < walk.len() ==> 0 <= (#[trigger] walk[i]) < num_nodes
    &&& forall|i: int|
        0 <= i < walk.len() - 1 ==> has_edge_spec(edges, #[trigger] walk[i], walk[i + 1])
}

/// Proof helper: out-of-bounds `from` or `target` is never reachable under
/// `reaches_in_graph_within_steps_spec`.
pub proof fn lemma_reaches_in_graph_bounds(
    num_nodes: int,
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    steps: nat,
)
    ensures
        reaches_in_graph_within_steps_spec(num_nodes, edges, from, target, steps)
            ==> (0 <= from < num_nodes && 0 <= target < num_nodes),
    decreases steps,
{
    if steps > 0 {
        lemma_reaches_in_graph_bounds(num_nodes, edges, from, target, (steps - 1) as nat);
        if reaches_in_graph_within_steps_spec(num_nodes, edges, from, target, steps)
            && !reaches_in_graph_within_steps_spec(num_nodes, edges, from, target, (steps - 1) as nat)
        {
            let k = choose|k: int|
                0 <= k < edges.len()
                    && ((#[trigger] edges[k]).child_idx as int) < num_nodes
                    && (edges[k].blocker_idx as int) < num_nodes
                    && (edges[k].blocker_idx as int) == target
                    && reaches_in_graph_within_steps_spec(
                        num_nodes,
                        edges,
                        from,
                        edges[k].child_idx as int,
                        (steps - 1) as nat,
                    );
            lemma_reaches_in_graph_bounds(
                num_nodes,
                edges,
                from,
                edges[k].child_idx as int,
                (steps - 1) as nat,
            );
        }
    }
}

/// Proof helper: when all edges are in bounds `< num_nodes` and `0 <= from < num_nodes`,
/// `reaches_in_graph_within_steps_spec` and `reaches_within_steps_spec` coincide identically.
pub proof fn lemma_reaches_graph_equiv(
    num_nodes: int,
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    steps: nat,
)
    requires
        all_edges_in_bounds_spec(num_nodes, edges),
        0 <= from < num_nodes,
    ensures
        reaches_in_graph_within_steps_spec(num_nodes, edges, from, target, steps)
            == reaches_within_steps_spec(edges, from, target, steps),
    decreases steps,
{
    if steps > 0 {
        lemma_reaches_graph_equiv(num_nodes, edges, from, target, (steps - 1) as nat);
        if reaches_in_graph_within_steps_spec(num_nodes, edges, from, target, steps) {
            if !reaches_in_graph_within_steps_spec(
                num_nodes,
                edges,
                from,
                target,
                (steps - 1) as nat,
            ) {
                let k = choose|k: int|
                    0 <= k < edges.len()
                        && ((#[trigger] edges[k]).child_idx as int) < num_nodes
                        && (edges[k].blocker_idx as int) < num_nodes
                        && (edges[k].blocker_idx as int) == target
                        && reaches_in_graph_within_steps_spec(
                            num_nodes,
                            edges,
                            from,
                            edges[k].child_idx as int,
                            (steps - 1) as nat,
                        );
                lemma_reaches_graph_equiv(
                    num_nodes,
                    edges,
                    from,
                    edges[k].child_idx as int,
                    (steps - 1) as nat,
                );
                assert(reaches_within_steps_spec(
                    edges,
                    from,
                    edges[k].child_idx as int,
                    (steps - 1) as nat,
                ));
            }
        }
        if reaches_within_steps_spec(edges, from, target, steps) {
            if !reaches_within_steps_spec(edges, from, target, (steps - 1) as nat) {
                let k = choose|k: int|
                    0 <= k < edges.len()
                        && (edges[k].blocker_idx as int) == target
                        && reaches_within_steps_spec(
                            edges,
                            from,
                            (#[trigger] edges[k]).child_idx as int,
                            (steps - 1) as nat,
                        );
                assert((edges[k].child_idx as int) < num_nodes);
                assert((edges[k].blocker_idx as int) < num_nodes);
                lemma_reaches_graph_equiv(
                    num_nodes,
                    edges,
                    from,
                    edges[k].child_idx as int,
                    (steps - 1) as nat,
                );
                assert(reaches_in_graph_within_steps_spec(
                    num_nodes,
                    edges,
                    from,
                    edges[k].child_idx as int,
                    (steps - 1) as nat,
                ));
            }
        }
    }
}

/// Proof helper: if `from != target` and `from` has no outgoing edges in `edges`, then `target`
/// is unreachable from `from` in any number of steps.
pub proof fn lemma_unreachable_if_no_outgoing_edge(
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    steps: nat,
)
    requires
        from != target,
        forall|k: int| 0 <= k < edges.len() ==> ((#[trigger] edges[k]).child_idx as int) != from,
    ensures
        !reaches_within_steps_spec(edges, from, target, steps),
    decreases steps,
{
    if steps > 0 {
        lemma_unreachable_if_no_outgoing_edge(edges, from, target, (steps - 1) as nat);
        if reaches_within_steps_spec(edges, from, target, steps) {
            let k = choose|k: int|
                0 <= k < edges.len()
                    && (edges[k].blocker_idx as int) == target
                    && reaches_within_steps_spec(
                        edges,
                        from,
                        (#[trigger] edges[k]).child_idx as int,
                        (steps - 1) as nat,
                    );
            let u = edges[k].child_idx as int;
            assert(u != from);
            lemma_unreachable_if_no_outgoing_edge(edges, from, u, (steps - 1) as nat);
            assert(false);
        }
    }
}

/// Proof helper: `reaches_within_steps_spec` is monotone in the step budget (`s1 <= s2`).
pub proof fn lemma_reaches_monotone(
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    s1: nat,
    s2: nat,
)
    requires
        s1 <= s2,
        reaches_within_steps_spec(edges, from, target, s1),
    ensures
        reaches_within_steps_spec(edges, from, target, s2),
    decreases s2 - s1,
{
    if s1 < s2 {
        lemma_reaches_monotone(edges, from, target, s1, (s2 - 1) as nat);
    }
}

/// Constructive **Pigeonhole Principle** on `Seq<int>`: any sequence of length `> n` whose elements
/// all lie in `0..n` contains two distinct indices `i < j` with `s[i] == s[j]`.
pub proof fn lemma_pigeonhole_seq_int(s: Seq<int>, n: int)
    requires
        n >= 0,
        s.len() > n,
        forall|i: int| 0 <= i < s.len() ==> 0 <= (#[trigger] s[i]) < n,
    ensures
        exists|i: int, j: int| 0 <= i < j < s.len() && (#[trigger] s[i]) == (#[trigger] s[j]),
    decreases n,
{
    if n == 0 {
        let _x = s[0];
        assert(0 <= s[0] && s[0] < n);
    } else {
        let top = n - 1;
        if exists|i: int, j: int|
            0 <= i < j < s.len() && (#[trigger] s[i]) == top && (#[trigger] s[j]) == top
        {
            let (i, j) = choose|i: int, j: int|
                0 <= i < j < s.len() && (#[trigger] s[i]) == top && (#[trigger] s[j]) == top;
            assert(0 <= i < j < s.len() && s[i] == s[j]);
        } else if exists|p: int| 0 <= p < s.len() && (#[trigger] s[p]) == top {
            let p = choose|p: int| 0 <= p < s.len() && s[p] == top;
            let s2 = s.subrange(0, p) + s.subrange(p + 1, s.len() as int);
            assert(s2.len() == s.len() - 1);
            assert forall|idx: int| 0 <= idx < s2.len() implies 0 <= (#[trigger] s2[idx]) < top by {
                if idx < p {
                    assert(s2[idx] == s[idx]);
                    assert(0 <= s[idx] < n);
                    if s[idx] == top {
                        assert(0 <= idx < p < s.len() && s[idx] == top && s[p] == top);
                        assert(false);
                    }
                } else {
                    assert(s2[idx] == s[idx + 1]);
                    assert(0 <= s[idx + 1] < n);
                    if s[idx + 1] == top {
                        assert(0 <= p < idx + 1 < s.len() && s[p] == top && s[idx + 1] == top);
                        assert(false);
                    }
                }
            };
            lemma_pigeonhole_seq_int(s2, top);
            let (i2, j2) = choose|i2: int, j2: int|
                0 <= i2 < j2 < s2.len() && (#[trigger] s2[i2]) == (#[trigger] s2[j2]);
            let orig_i = if i2 < p { i2 } else { i2 + 1 };
            let orig_j = if j2 < p { j2 } else { j2 + 1 };
            assert(0 <= orig_i < orig_j < s.len());
            assert(s[orig_i] == s2[i2]);
            assert(s[orig_j] == s2[j2]);
            assert(s[orig_i] == s[orig_j]);
        } else {
            assert forall|idx: int| 0 <= idx < s.len() implies 0 <= (#[trigger] s[idx]) < top by {
                assert(0 <= s[idx] < n);
                assert(s[idx] != top);
            };
            lemma_pigeonhole_seq_int(s, top);
        }
    }
}

/// Proof helper: any valid walk of `m` edges witnesses `reaches_within_steps_spec` within
/// any step budget `steps >= m`.
pub proof fn lemma_walk_implies_reaches(
    num_nodes: int,
    edges: Seq<DepEdge>,
    walk: Seq<int>,
    steps: nat,
)
    requires
        is_valid_walk_spec(num_nodes, edges, walk),
        (walk.len() - 1) <= (steps as int),
    ensures
        reaches_within_steps_spec(edges, walk[0], walk[walk.len() - 1], steps),
    decreases walk.len(),
{
    if walk.len() == 1 {
        assert(reaches_within_steps_spec(edges, walk[0], walk[0], 0));
        lemma_reaches_monotone(edges, walk[0], walk[0], 0, steps);
    } else {
        let m = (walk.len() - 1) as nat;
        let prefix = walk.subrange(0, walk.len() - 1);
        assert(prefix.len() == walk.len() - 1);
        assert(prefix.len() >= 1);
        assert forall|i: int| 0 <= i < prefix.len() implies 0 <= (#[trigger] prefix[i]) < num_nodes by {
            assert(prefix[i] == walk[i]);
        };
        assert forall|i: int|
            0 <= i < prefix.len() - 1
            implies has_edge_spec(edges, #[trigger] prefix[i], prefix[i + 1]) by {
            assert(prefix[i] == walk[i]);
            assert(prefix[i + 1] == walk[i + 1]);
            assert(has_edge_spec(edges, walk[i], walk[i + 1]));
        };
        assert(is_valid_walk_spec(num_nodes, edges, prefix));
        lemma_walk_implies_reaches(num_nodes, edges, prefix, (m - 1) as nat);
        assert(prefix[0] == walk[0]);
        assert(prefix[prefix.len() - 1] == walk[walk.len() - 2]);
        assert(has_edge_spec(edges, walk[walk.len() - 2], walk[walk.len() - 1]));
        let k = choose|k: int|
            0 <= k < edges.len()
                && ((#[trigger] edges[k]).child_idx as int) == walk[walk.len() - 2]
                && (edges[k].blocker_idx as int) == walk[walk.len() - 1];
        assert(reaches_within_steps_spec(
            edges,
            walk[0],
            edges[k].child_idx as int,
            (m - 1) as nat,
        ));
        assert(reaches_within_steps_spec(edges, walk[0], walk[walk.len() - 1], m));
        lemma_reaches_monotone(edges, walk[0], walk[walk.len() - 1], m, steps);
    }
}

/// Proof helper: any `reaches_within_steps_spec` witness yields an explicit valid walk of
/// at most `steps` edges.
pub proof fn lemma_reaches_implies_walk(
    num_nodes: int,
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    steps: nat,
) -> (walk: Seq<int>)
    requires
        all_edges_in_bounds_spec(num_nodes, edges),
        0 <= from < num_nodes,
        reaches_within_steps_spec(edges, from, target, steps),
    ensures
        is_valid_walk_spec(num_nodes, edges, walk),
        walk[0] == from,
        walk[walk.len() - 1] == target,
        walk.len() <= (steps as int) + 1,
    decreases steps,
{
    if steps == 0 {
        let w = seq![from];
        assert(w.len() == 1);
        assert(is_valid_walk_spec(num_nodes, edges, w));
        w
    } else if reaches_within_steps_spec(edges, from, target, (steps - 1) as nat) {
        lemma_reaches_implies_walk(num_nodes, edges, from, target, (steps - 1) as nat)
    } else {
        let k = choose|k: int|
            0 <= k < edges.len()
                && (edges[k].blocker_idx as int) == target
                && reaches_within_steps_spec(
                    edges,
                    from,
                    (#[trigger] edges[k]).child_idx as int,
                    (steps - 1) as nat,
                );
        assert((edges[k].child_idx as int) < num_nodes);
        assert((edges[k].blocker_idx as int) < num_nodes);
        let prefix = lemma_reaches_implies_walk(
            num_nodes,
            edges,
            from,
            edges[k].child_idx as int,
            (steps - 1) as nat,
        );
        let w = prefix.push(target);
        assert(w.len() == prefix.len() + 1);
        assert forall|i: int| 0 <= i < w.len() implies 0 <= (#[trigger] w[i]) < num_nodes by {
            if i < prefix.len() {
                assert(w[i] == prefix[i]);
            } else {
                assert(w[i] == target);
            }
        };
        assert forall|i: int|
            0 <= i < w.len() - 1
            implies has_edge_spec(edges, #[trigger] w[i], w[i + 1]) by {
            if i < prefix.len() - 1 {
                assert(w[i] == prefix[i]);
                assert(w[i + 1] == prefix[i + 1]);
                assert(has_edge_spec(edges, prefix[i], prefix[i + 1]));
            } else {
                assert(w[i] == prefix[prefix.len() - 1]);
                assert(w[i + 1] == target);
                assert((edges[k].child_idx as int) == w[i]);
                assert((edges[k].blocker_idx as int) == w[i + 1]);
            }
        };
        assert(is_valid_walk_spec(num_nodes, edges, w));
        w
    }
}

/// Proof helper (**Walk Shortening via Pigeonhole**): every valid walk from `a` to `b` on
/// `0..num_nodes` shortens to a valid walk of length `<= num_nodes` (at most `num_nodes - 1` edges).
pub proof fn lemma_shorten_walk(
    num_nodes: int,
    edges: Seq<DepEdge>,
    walk: Seq<int>,
) -> (short: Seq<int>)
    requires
        is_valid_walk_spec(num_nodes, edges, walk),
    ensures
        is_valid_walk_spec(num_nodes, edges, short),
        short[0] == walk[0],
        short[short.len() - 1] == walk[walk.len() - 1],
        short.len() <= num_nodes,
    decreases walk.len(),
{
    if walk.len() <= num_nodes {
        walk
    } else {
        assert(0 <= walk[0] < num_nodes);
        lemma_pigeonhole_seq_int(walk, num_nodes);
        let (i, j) = choose|i: int, j: int|
            0 <= i < j < walk.len() && (#[trigger] walk[i]) == (#[trigger] walk[j]);
        let shorter = walk.subrange(0, i) + walk.subrange(j, walk.len() as int);
        assert(shorter.len() == i + (walk.len() - j));
        assert(shorter.len() < walk.len());
        assert(shorter.len() >= 1);
        assert forall|idx: int| 0 <= idx < shorter.len() implies 0 <= (#[trigger] shorter[idx]) < num_nodes by {
            if idx < i {
                assert(shorter[idx] == walk[idx]);
            } else {
                assert(shorter[idx] == walk[j + (idx - i)]);
            }
        };
        assert forall|idx: int|
            0 <= idx < shorter.len() - 1
            implies has_edge_spec(edges, #[trigger] shorter[idx], shorter[idx + 1]) by {
            if idx + 1 < i {
                assert(shorter[idx] == walk[idx]);
                assert(shorter[idx + 1] == walk[idx + 1]);
                assert(has_edge_spec(edges, walk[idx], walk[idx + 1]));
            } else if idx + 1 == i {
                assert(shorter[idx] == walk[i - 1]);
                assert(shorter[idx + 1] == walk[j]);
                assert(walk[j] == walk[i]);
                assert(has_edge_spec(edges, walk[i - 1], walk[i]));
            } else {
                let k = j + (idx - i);
                assert(shorter[idx] == walk[k]);
                assert(shorter[idx + 1] == walk[k + 1]);
                assert(has_edge_spec(edges, walk[k], walk[k + 1]));
            }
        };
        assert(is_valid_walk_spec(num_nodes, edges, shorter));
        if i == 0 {
            assert(shorter[0] == walk[j]);
            assert(walk[j] == walk[0]);
        } else {
            assert(shorter[0] == walk[0]);
        }
        assert(shorter[shorter.len() - 1] == walk[walk.len() - 1]);
        lemma_shorten_walk(num_nodes, edges, shorter)
    }
}

/// Proof theorem (**Finite-Graph Reachability Stabilization**):
/// On a finite graph with `num_nodes` vertices, reachability in ANY number of steps implies
/// reachability within `num_nodes` steps (in fact within `num_nodes - 1` steps).
pub proof fn lemma_reaches_stabilizes_at_n(
    num_nodes: int,
    edges: Seq<DepEdge>,
    from: int,
    target: int,
    steps: nat,
)
    requires
        all_edges_in_bounds_spec(num_nodes, edges),
        0 <= from < num_nodes,
        reaches_within_steps_spec(edges, from, target, steps),
    ensures
        reaches_within_steps_spec(edges, from, target, num_nodes as nat),
{
    let w = lemma_reaches_implies_walk(num_nodes, edges, from, target, steps);
    let s = lemma_shorten_walk(num_nodes, edges, w);
    assert(s.len() - 1 <= num_nodes);
    lemma_walk_implies_reaches(num_nodes, edges, s, num_nodes as nat);
}

/// Proof helper (**Transitivity of Reachability**):
/// If `a` reaches `b` in `<= s1` steps and `b` reaches `c` in `<= s2` steps on `0..num_nodes`,
/// then `a` reaches `c` within `num_nodes` steps.
pub proof fn lemma_reaches_trans_stabilized(
    num_nodes: int,
    edges: Seq<DepEdge>,
    a: int,
    b: int,
    c: int,
    s1: nat,
    s2: nat,
)
    requires
        all_edges_in_bounds_spec(num_nodes, edges),
        0 <= a < num_nodes,
        0 <= b < num_nodes,
        reaches_within_steps_spec(edges, a, b, s1),
        reaches_within_steps_spec(edges, b, c, s2),
    ensures
        reaches_within_steps_spec(edges, a, c, num_nodes as nat),
{
    let w1 = lemma_reaches_implies_walk(num_nodes, edges, a, b, s1);
    let w2 = lemma_reaches_implies_walk(num_nodes, edges, b, c, s2);
    let tail2 = w2.subrange(1, w2.len() as int);
    let combined = w1 + tail2;
    assert(combined.len() == w1.len() + w2.len() - 1 >= 1);
    assert(combined[0] == a);
    if tail2.len() == 0 {
        assert(w2.len() == 1);
        assert(b == c);
        assert(combined[combined.len() - 1] == b);
    } else {
        assert(combined[combined.len() - 1] == w2[w2.len() - 1]);
    }
    assert forall|i: int| 0 <= i < combined.len() implies 0 <= (#[trigger] combined[i]) < num_nodes by {
        if i < w1.len() {
            assert(combined[i] == w1[i]);
        } else {
            assert(combined[i] == w2[1 + (i - w1.len())]);
        }
    };
    assert forall|i: int|
        0 <= i < combined.len() - 1
        implies has_edge_spec(edges, #[trigger] combined[i], combined[i + 1]) by {
        if i + 1 < w1.len() {
            assert(combined[i] == w1[i]);
            assert(combined[i + 1] == w1[i + 1]);
            assert(has_edge_spec(edges, w1[i], w1[i + 1]));
        } else if i + 1 == w1.len() {
            assert(combined[i] == w1[w1.len() - 1]);
            assert(combined[i + 1] == w2[1]);
            assert(w1[w1.len() - 1] == w2[0]);
            assert(has_edge_spec(edges, w2[0], w2[1]));
        } else {
            let p = 1 + (i - w1.len());
            assert(combined[i] == w2[p]);
            assert(combined[i + 1] == w2[p + 1]);
            assert(has_edge_spec(edges, w2[p], w2[p + 1]));
        }
    };
    assert(is_valid_walk_spec(num_nodes, edges, combined));
    let short = lemma_shorten_walk(num_nodes, edges, combined);
    assert(short.len() - 1 <= num_nodes);
    lemma_walk_implies_reaches(num_nodes, edges, short, num_nodes as nat);
}

/// Proof helper (**Cycle Shortening via Pigeonhole**): any non-empty directed cycle on `0..num_nodes`
/// contains a non-empty sub-cycle of length `2 <= len <= num_nodes + 1` (i.e., `1..=num_nodes` edges).
pub proof fn lemma_shorten_cycle(
    num_nodes: int,
    edges: Seq<DepEdge>,
    cycle: Seq<int>,
) -> (short: Seq<int>)
    requires
        is_valid_walk_spec(num_nodes, edges, cycle),
        cycle.len() >= 2,
        cycle[0] == cycle[cycle.len() - 1],
    ensures
        is_valid_walk_spec(num_nodes, edges, short),
        2 <= short.len() <= num_nodes + 1,
        short[0] == short[short.len() - 1],
    decreases cycle.len(),
{
    if cycle.len() <= num_nodes + 1 {
        cycle
    } else {
        let prefix = cycle.subrange(0, cycle.len() - 1);
        assert(prefix.len() == cycle.len() - 1);
        assert(prefix.len() > num_nodes);
        assert(0 <= cycle[0] < num_nodes);
        assert forall|idx: int| 0 <= idx < prefix.len() implies 0 <= (#[trigger] prefix[idx]) < num_nodes by {
            assert(prefix[idx] == cycle[idx]);
        };
        lemma_pigeonhole_seq_int(prefix, num_nodes);
        let (i, j) = choose|i: int, j: int|
            0 <= i < j < prefix.len() && (#[trigger] prefix[i]) == (#[trigger] prefix[j]);
        let sub = cycle.subrange(i, j + 1);
        assert(sub.len() == j - i + 1);
        assert(2 <= sub.len() < cycle.len());
        assert(sub[0] == cycle[i]);
        assert(sub[sub.len() - 1] == cycle[j]);
        assert(cycle[i] == prefix[i]);
        assert(cycle[j] == prefix[j]);
        assert(sub[0] == sub[sub.len() - 1]);
        assert forall|idx: int| 0 <= idx < sub.len() implies 0 <= (#[trigger] sub[idx]) < num_nodes by {
            assert(sub[idx] == cycle[i + idx]);
        };
        assert forall|idx: int|
            0 <= idx < sub.len() - 1
            implies has_edge_spec(edges, #[trigger] sub[idx], sub[idx + 1]) by {
            assert(sub[idx] == cycle[i + idx]);
            assert(sub[idx + 1] == cycle[i + idx + 1]);
            assert(has_edge_spec(edges, cycle[i + idx], cycle[i + idx + 1]));
        };
        assert(is_valid_walk_spec(num_nodes, edges, sub));
        lemma_shorten_cycle(num_nodes, edges, sub)
    }
}

/// Proof theorem (**Arbitrary-Length Cycle Impossibility**):
/// Under `acyclic_spec(num_nodes, edges)`, NO non-empty directed walk of ANY arbitrary length
/// (`cycle.len() >= 2`) can form a cycle (`cycle[0] != cycle[cycle.len() - 1]`).
pub proof fn lemma_acyclic_no_cycles_any_length(
    num_nodes: int,
    edges: Seq<DepEdge>,
    cycle: Seq<int>,
)
    requires
        acyclic_spec(num_nodes, edges),
        is_valid_walk_spec(num_nodes, edges, cycle),
        cycle.len() >= 2,
    ensures
        cycle[0] != cycle[cycle.len() - 1],
{
    if cycle[0] == cycle[cycle.len() - 1] {
        let short = lemma_shorten_cycle(num_nodes, edges, cycle);
        let u = short[0];
        assert(0 <= u < num_nodes);
        assert(num_nodes >= 1);
        assert(has_edge_spec(edges, short[0], short[1]));
        let k = choose|k: int|
            0 <= k < edges.len()
                && ((#[trigger] edges[k]).child_idx as int) == short[0]
                && (edges[k].blocker_idx as int) == short[1];
        let tail = short.subrange(1, short.len() as int);
        assert(tail.len() == short.len() - 1);
        assert(tail.len() >= 1);
        assert(tail.len() - 1 <= num_nodes - 1);
        assert forall|i: int| 0 <= i < tail.len() implies 0 <= (#[trigger] tail[i]) < num_nodes by {
            assert(tail[i] == short[i + 1]);
        };
        assert forall|i: int|
            0 <= i < tail.len() - 1
            implies has_edge_spec(edges, #[trigger] tail[i], tail[i + 1]) by {
            assert(tail[i] == short[i + 1]);
            assert(tail[i + 1] == short[i + 2]);
            assert(has_edge_spec(edges, short[i + 1], short[i + 2]));
        };
        assert(is_valid_walk_spec(num_nodes, edges, tail));
        assert(tail[0] == short[1]);
        assert(tail[tail.len() - 1] == u);
        lemma_walk_implies_reaches(num_nodes, edges, tail, (num_nodes - 1) as nat);
        assert(reaches_within_steps_spec(
            edges,
            edges[k].blocker_idx as int,
            u,
            (num_nodes - 1) as nat,
        ));
        assert(reaches_pos_within_steps_spec(edges, u, u, num_nodes as nat));
        assert(has_cycle_at_spec(edges, u, num_nodes as nat));
        assert(!has_cycle_at_spec(edges, u, num_nodes as nat));
    }
}

/// Proof helper: adding an isolated vertex preserves `acyclic_spec`.
pub proof fn lemma_acyclic_monotone_nodes(num_nodes: int, edges: Seq<DepEdge>)
    requires
        num_nodes >= 0,
        all_edges_in_bounds_spec(num_nodes, edges),
        acyclic_spec(num_nodes, edges),
    ensures
        acyclic_spec(num_nodes + 1, edges),
{
    assert forall|u: int|
        0 <= u < num_nodes + 1
        implies !(#[trigger] has_cycle_at_spec(edges, u, (num_nodes + 1) as nat)) by {
        if has_cycle_at_spec(edges, u, (num_nodes + 1) as nat) {
            let k = choose|k: int|
                0 <= k < edges.len()
                    && ((#[trigger] edges[k]).child_idx as int) == u
                    && reaches_within_steps_spec(
                        edges,
                        edges[k].blocker_idx as int,
                        u,
                        num_nodes as nat,
                    );
            assert((edges[k].child_idx as int) < num_nodes);
            assert((edges[k].blocker_idx as int) < num_nodes);
            assert(0 <= u < num_nodes);
            let tail = lemma_reaches_implies_walk(
                num_nodes,
                edges,
                edges[k].blocker_idx as int,
                u,
                num_nodes as nat,
            );
            let cycle = seq![u] + tail;
            assert(cycle.len() == tail.len() + 1 >= 2);
            assert(cycle[0] == u);
            assert(cycle[cycle.len() - 1] == u);
            assert forall|i: int| 0 <= i < cycle.len() implies 0 <= (#[trigger] cycle[i]) < num_nodes by {
                if i == 0 {
                    assert(cycle[0] == u);
                } else {
                    assert(cycle[i] == tail[i - 1]);
                }
            };
            assert forall|i: int|
                0 <= i < cycle.len() - 1
                implies has_edge_spec(edges, #[trigger] cycle[i], cycle[i + 1]) by {
                if i == 0 {
                    assert(cycle[0] == u);
                    assert(cycle[1] == tail[0]);
                    assert((edges[k].child_idx as int) == cycle[0]);
                    assert((edges[k].blocker_idx as int) == cycle[1]);
                } else {
                    assert(cycle[i] == tail[i - 1]);
                    assert(cycle[i + 1] == tail[i]);
                    assert(has_edge_spec(edges, tail[i - 1], tail[i]));
                }
            };
            assert(is_valid_walk_spec(num_nodes, edges, cycle));
            lemma_acyclic_no_cycles_any_length(num_nodes, edges, cycle);
            assert(false);
        }
    };
}

/// Proof helper: any valid walk from `blocker_idx` to `child_idx` in `edges.push(child -> blocker)`
/// can be trimmed to a valid walk from `blocker_idx` to `child_idx` in `edges` alone.
proof fn lemma_walk_avoiding_new_edge(
    num_nodes: int,
    edges: Seq<DepEdge>,
    child_idx: usize,
    blocker_idx: usize,
    walk: Seq<int>,
) -> (clean: Seq<int>)
    requires
        is_valid_walk_spec(
            num_nodes,
            edges.push(DepEdge { child_idx, blocker_idx }),
            walk,
        ),
        walk[0] == blocker_idx as int,
        walk[walk.len() - 1] == child_idx as int,
    ensures
        is_valid_walk_spec(num_nodes, edges, clean),
        clean[0] == blocker_idx as int,
        clean[clean.len() - 1] == child_idx as int,
    decreases walk.len(),
{
    let ext = edges.push(DepEdge { child_idx, blocker_idx });
    if forall|i: int|
        0 <= i < walk.len() - 1 ==> has_edge_spec(edges, #[trigger] walk[i], walk[i + 1])
    {
        walk
    } else {
        let m = choose|m: int|
            0 <= m < walk.len() - 1 && !has_edge_spec(edges, #[trigger] walk[m], walk[m + 1]);
        assert(has_edge_spec(ext, walk[m], walk[m + 1]));
        let k = choose|k: int|
            0 <= k < ext.len()
                && ((#[trigger] ext[k]).child_idx as int) == walk[m]
                && (ext[k].blocker_idx as int) == walk[m + 1];
        if k < edges.len() {
            assert(ext[k] == edges[k]);
            assert(has_edge_spec(edges, walk[m], walk[m + 1]));
            assert(false);
        }
        assert(k == edges.len());
        assert(ext[k] == DepEdge { child_idx, blocker_idx });
        assert(walk[m] == child_idx as int);

        let prefix = walk.subrange(0, m + 1);
        assert(prefix.len() == m + 1);
        assert(1 <= prefix.len() < walk.len());
        assert(prefix[0] == blocker_idx as int);
        assert(prefix[prefix.len() - 1] == child_idx as int);
        assert forall|i: int| 0 <= i < prefix.len() implies 0 <= (#[trigger] prefix[i]) < num_nodes by {
            assert(prefix[i] == walk[i]);
        };
        assert forall|i: int|
            0 <= i < prefix.len() - 1
            implies has_edge_spec(ext, #[trigger] prefix[i], prefix[i + 1]) by {
            assert(prefix[i] == walk[i]);
            assert(prefix[i + 1] == walk[i + 1]);
            assert(has_edge_spec(ext, walk[i], walk[i + 1]));
        };
        assert(is_valid_walk_spec(num_nodes, ext, prefix));
        lemma_walk_avoiding_new_edge(num_nodes, edges, child_idx, blocker_idx, prefix)
    }
}

/// Proof helper: extract an explicit closed directed walk (`cycle.len() >= 2`, `cycle[0] == cycle.last() == u`)
/// from `has_cycle_at_spec(edges, u, num_nodes as nat)`.
proof fn lemma_cycle_walk_from_has_cycle_at(
    num_nodes: int,
    edges: Seq<DepEdge>,
    u: int,
) -> (cycle: Seq<int>)
    requires
        all_edges_in_bounds_spec(num_nodes, edges),
        0 <= u < num_nodes,
        has_cycle_at_spec(edges, u, num_nodes as nat),
    ensures
        is_valid_walk_spec(num_nodes, edges, cycle),
        cycle.len() >= 2,
        cycle[0] == u,
        cycle[cycle.len() - 1] == u,
{
    let k0 = choose|k0: int|
        0 <= k0 < edges.len()
            && ((#[trigger] edges[k0]).child_idx as int) == u
            && reaches_within_steps_spec(
                edges,
                edges[k0].blocker_idx as int,
                u,
                (num_nodes - 1) as nat,
            );
    assert((edges[k0].blocker_idx as int) < num_nodes);
    let tail = lemma_reaches_implies_walk(
        num_nodes,
        edges,
        edges[k0].blocker_idx as int,
        u,
        (num_nodes - 1) as nat,
    );
    let cycle = seq![u] + tail;
    assert(cycle.len() == tail.len() + 1 >= 2);
    assert(cycle[0] == u);
    assert(cycle[cycle.len() - 1] == u);
    assert forall|i: int| 0 <= i < cycle.len() implies 0 <= (#[trigger] cycle[i]) < num_nodes by {
        if i == 0 {
            assert(cycle[0] == u);
        } else {
            assert(cycle[i] == tail[i - 1]);
        }
    };
    assert forall|i: int|
        0 <= i < cycle.len() - 1
        implies has_edge_spec(edges, #[trigger] cycle[i], cycle[i + 1]) by {
        if i == 0 {
            assert(cycle[0] == u);
            assert(cycle[1] == tail[0]);
            assert((edges[k0].child_idx as int) == cycle[0]);
            assert((edges[k0].blocker_idx as int) == cycle[1]);
        } else {
            assert(cycle[i] == tail[i - 1]);
            assert(cycle[i + 1] == tail[i]);
            assert(has_edge_spec(edges, tail[i - 1], tail[i]));
        }
    };
    assert(is_valid_walk_spec(num_nodes, edges, cycle));
    cycle
}

/// Proof helper: rotate a closed walk `cycle` at edge `t` (`cycle[t] -> cycle[t + 1]`)
/// into a valid walk from `cycle[t + 1]` to `cycle[t]`.
proof fn lemma_rotate_cycle_at_step(
    num_nodes: int,
    edges: Seq<DepEdge>,
    cycle: Seq<int>,
    t: int,
) -> (rot: Seq<int>)
    requires
        is_valid_walk_spec(num_nodes, edges, cycle),
        cycle.len() >= 2,
        cycle[0] == cycle[cycle.len() - 1],
        0 <= t < cycle.len() - 1,
    ensures
        is_valid_walk_spec(num_nodes, edges, rot),
        rot[0] == cycle[t + 1],
        rot[rot.len() - 1] == cycle[t],
{
    let s1 = cycle.subrange(t + 1, cycle.len() as int);
    let s2 = cycle.subrange(1, t + 1);
    let rot = s1 + s2;
    assert(s1.len() == cycle.len() - t - 1 >= 1);
    assert(s2.len() == t);
    assert(rot.len() == cycle.len() - 1 >= 1);
    assert(rot[0] == s1[0]);
    assert(s1[0] == cycle[t + 1]);
    if t == 0 {
        assert(rot.len() == s1.len());
        assert(rot[rot.len() - 1] == cycle[cycle.len() - 1]);
        assert(cycle[cycle.len() - 1] == cycle[0]);
    } else {
        assert(rot[rot.len() - 1] == s2[t - 1]);
        assert(s2[t - 1] == cycle[t]);
    }
    assert forall|i: int| 0 <= i < rot.len() implies 0 <= (#[trigger] rot[i]) < num_nodes by {
        if i < s1.len() {
            assert(rot[i] == cycle[t + 1 + i]);
        } else {
            assert(rot[i] == cycle[1 + (i - s1.len())]);
        }
    };
    assert forall|i: int|
        0 <= i < rot.len() - 1
        implies has_edge_spec(edges, #[trigger] rot[i], rot[i + 1]) by {
        if i + 1 < s1.len() {
            assert(rot[i] == cycle[t + 1 + i]);
            assert(rot[i + 1] == cycle[t + 2 + i]);
            assert(has_edge_spec(edges, cycle[t + 1 + i], cycle[t + 2 + i]));
        } else if i + 1 == s1.len() {
            assert(rot[i] == cycle[cycle.len() - 1]);
            assert(rot[i + 1] == cycle[1]);
            assert(cycle[cycle.len() - 1] == cycle[0]);
            assert(has_edge_spec(edges, cycle[0], cycle[1]));
        } else {
            let p = 1 + (i - s1.len());
            assert(rot[i] == cycle[p]);
            assert(rot[i + 1] == cycle[p + 1]);
            assert(has_edge_spec(edges, cycle[p], cycle[p + 1]));
        }
    };
    assert(is_valid_walk_spec(num_nodes, edges, rot));
    rot
}

/// Core Proof Theorem (**Exact Acyclicity Preservation on Edge Admission**):
/// If `(num_nodes, edges)` is acyclic and `blocker_idx` does NOT reach `child_idx` within
/// `num_nodes` steps (with `child_idx != blocker_idx`), then adding `child_idx -> blocker_idx`
/// strictly preserves `acyclic_spec(num_nodes, edges.push(edge))`!
pub proof fn lemma_add_edge_preserves_acyclic(
    num_nodes: int,
    edges: Seq<DepEdge>,
    child_idx: usize,
    blocker_idx: usize,
)
    requires
        all_edges_in_bounds_spec(num_nodes, edges),
        acyclic_spec(num_nodes, edges),
        (child_idx as int) < num_nodes,
        (blocker_idx as int) < num_nodes,
        child_idx != blocker_idx,
        !reaches_within_steps_spec(edges, blocker_idx as int, child_idx as int, num_nodes as nat),
    ensures
        acyclic_spec(num_nodes, edges.push(DepEdge { child_idx, blocker_idx })),
{
    let new_edge = DepEdge { child_idx, blocker_idx };
    let ext = edges.push(new_edge);
    assert(all_edges_in_bounds_spec(num_nodes, ext)) by {
        assert forall|k: int| 0 <= k < ext.len() implies (
            ((#[trigger] ext[k]).child_idx as int) < num_nodes
            && (ext[k].blocker_idx as int) < num_nodes
        ) by {
            if k < edges.len() {
                assert(ext[k] == edges[k]);
            } else {
                assert(ext[k] == new_edge);
            }
        };
    };

    assert forall|u: int|
        0 <= u < num_nodes
        implies !(#[trigger] has_cycle_at_spec(ext, u, num_nodes as nat)) by {
        if has_cycle_at_spec(ext, u, num_nodes as nat) {
            let cycle = lemma_cycle_walk_from_has_cycle_at(num_nodes, ext, u);
            if forall|i: int|
                0 <= i < cycle.len() - 1
                    ==> has_edge_spec(edges, #[trigger] cycle[i], cycle[i + 1])
            {
                assert(is_valid_walk_spec(num_nodes, edges, cycle));
                lemma_acyclic_no_cycles_any_length(num_nodes, edges, cycle);
                assert(false);
            } else {
                let t = choose|t: int|
                    0 <= t < cycle.len() - 1
                        && !has_edge_spec(edges, #[trigger] cycle[t], cycle[t + 1]);
                assert(has_edge_spec(ext, cycle[t], cycle[t + 1]));
                let kt = choose|kt: int|
                    0 <= kt < ext.len()
                        && ((#[trigger] ext[kt]).child_idx as int) == cycle[t]
                        && (ext[kt].blocker_idx as int) == cycle[t + 1];
                if kt < edges.len() {
                    assert(ext[kt] == edges[kt]);
                    assert(has_edge_spec(edges, cycle[t], cycle[t + 1]));
                    assert(false);
                }
                assert(kt == edges.len());
                assert(cycle[t] == child_idx as int);
                assert(cycle[t + 1] == blocker_idx as int);

                let rot = lemma_rotate_cycle_at_step(num_nodes, ext, cycle, t);
                let clean = lemma_walk_avoiding_new_edge(
                    num_nodes,
                    edges,
                    child_idx,
                    blocker_idx,
                    rot,
                );
                let short = lemma_shorten_walk(num_nodes, edges, clean);
                assert(short.len() - 1 <= num_nodes);
                lemma_walk_implies_reaches(num_nodes, edges, short, num_nodes as nat);
                assert(reaches_within_steps_spec(
                    edges,
                    blocker_idx as int,
                    child_idx as int,
                    num_nodes as nat,
                ));
                assert(false);
            }
        }
    };
}

// ============================================================================
// 2. Exact Finite-Graph Reachability & Stateless Cycle Guard
// ============================================================================

/// Verified exact finite-graph reachability evaluator running `n = num_nodes` steps so every
/// simple path of length `<= n` is covered.
///
/// Proves exact equivalence with `reaches_in_graph_within_steps_spec` unconditionally, and with
/// `reaches_within_steps_spec(edges@, from as int, target as int, num_nodes as nat)` whenever
/// all edges and endpoints are in bounds `< num_nodes`.
pub fn is_reachable_exact(
    num_nodes: usize,
    edges: &[DepEdge],
    from: usize,
    target: usize,
) -> (res: bool)
    ensures
        res == reaches_in_graph_within_steps_spec(
            num_nodes as int,
            edges@,
            from as int,
            target as int,
            num_nodes as nat,
        ),
        (all_edges_in_bounds_spec(num_nodes as int, edges@)
            && (from as int) < (num_nodes as int)
            && (target as int) < (num_nodes as int)) ==> (
            res == reaches_within_steps_spec(
                edges@,
                from as int,
                target as int,
                num_nodes as nat,
            )
        ),
{
    if from >= num_nodes || target >= num_nodes {
        proof {
            lemma_reaches_in_graph_bounds(
                num_nodes as int,
                edges@,
                from as int,
                target as int,
                num_nodes as nat,
            );
        }
        return false;
    }

    let mut reach: Vec<bool> = Vec::new();
    let mut v0: usize = 0;
    while v0 < num_nodes
        invariant
            from < num_nodes,
            0 <= v0 <= num_nodes,
            reach@.len() == v0 as int,
            forall|u: int|
                0 <= u < (v0 as int) ==> (#[trigger] reach@[u])
                    == reaches_in_graph_within_steps_spec(
                        num_nodes as int,
                        edges@,
                        from as int,
                        u,
                        0,
                    ),
        decreases num_nodes - v0,
    {
        reach.push(v0 == from);
        v0 = v0 + 1;
    }

    let mut step: usize = 0;
    while step < num_nodes
        invariant
            from < num_nodes,
            target < num_nodes,
            0 <= step <= num_nodes,
            reach@.len() == num_nodes as int,
            forall|u: int|
                0 <= u < (num_nodes as int) ==> (#[trigger] reach@[u])
                    == reaches_in_graph_within_steps_spec(
                        num_nodes as int,
                        edges@,
                        from as int,
                        u,
                        step as nat,
                    ),
        decreases num_nodes - step,
    {
        let mut next_reach: Vec<bool> = Vec::new();
        let mut v: usize = 0;
        while v < num_nodes
            invariant
                from < num_nodes,
                0 <= step < num_nodes,
                0 <= v <= num_nodes,
                reach@.len() == num_nodes as int,
                next_reach@.len() == v as int,
                forall|u: int|
                    0 <= u < (num_nodes as int) ==> (#[trigger] reach@[u])
                        == reaches_in_graph_within_steps_spec(
                            num_nodes as int,
                            edges@,
                            from as int,
                            u,
                            step as nat,
                        ),
                forall|u: int|
                    0 <= u < (v as int) ==> (#[trigger] next_reach@[u])
                        == reaches_in_graph_within_steps_spec(
                            num_nodes as int,
                            edges@,
                            from as int,
                            u,
                            (step + 1) as nat,
                        ),
            decreases num_nodes - v,
        {
            let mut rv: bool = reach[v];
            if !rv {
                let mut k: usize = 0;
                while k < edges.len()
                    invariant
                        0 <= v < num_nodes,
                        0 <= k <= edges.len(),
                        reach@.len() == num_nodes as int,
                        !reach@[v as int],
                        forall|u: int|
                            0 <= u < (num_nodes as int) ==> (#[trigger] reach@[u])
                                == reaches_in_graph_within_steps_spec(
                                    num_nodes as int,
                                    edges@,
                                    from as int,
                                    u,
                                    step as nat,
                                ),
                        rv <==> exists|j: int|
                            0 <= j < (k as int)
                                && ((#[trigger] edges@[j]).child_idx as int) < (num_nodes as int)
                                && (edges@[j].blocker_idx as int) < (num_nodes as int)
                                && (edges@[j].blocker_idx as int) == (v as int)
                                && reaches_in_graph_within_steps_spec(
                                    num_nodes as int,
                                    edges@,
                                    from as int,
                                    edges@[j].child_idx as int,
                                    step as nat,
                                ),
                    decreases edges.len() - k,
                {
                    let e = edges[k];
                    if e.child_idx < num_nodes && e.blocker_idx == v && reach[e.child_idx] {
                        assert((edges@[k as int].child_idx as int) < (num_nodes as int));
                        assert((edges@[k as int].blocker_idx as int) < (num_nodes as int));
                        assert((edges@[k as int].blocker_idx as int) == (v as int));
                        assert(reaches_in_graph_within_steps_spec(
                            num_nodes as int,
                            edges@,
                            from as int,
                            edges@[k as int].child_idx as int,
                            step as nat,
                        ));
                        rv = true;
                    }
                    k = k + 1;
                }
            }
            next_reach.push(rv);
            v = v + 1;
        }
        reach = next_reach;
        step = step + 1;
    }

    let out = reach[target];
    proof {
        if all_edges_in_bounds_spec(num_nodes as int, edges@) {
            lemma_reaches_graph_equiv(
                num_nodes as int,
                edges@,
                from as int,
                target as int,
                num_nodes as nat,
            );
        }
    }
    out
}

/// Stateless verified cycle-detection guard suitable for direct invocation inside
/// `oms-tool-board/src/beads.rs` SQLite `BEGIN IMMEDIATE` transactions.
///
/// Validates all node/edge indices against `num_nodes`, rejects self-loops
/// (`child_idx == blocker_idx`) and any edge where `blocker_idx` reaches `child_idx` in `<= num_nodes`
/// steps with `Err(BeadsKernelError::DependencyCycleDetected)`, and proves exact acyclicity
/// preservation whenever the existing graph is acyclic.
pub fn check_edge_would_create_cycle(
    num_nodes: usize,
    edges: &[DepEdge],
    child_idx: usize,
    blocker_idx: usize,
) -> (res: Result<(), BeadsKernelError>)
    ensures
        res.is_ok() <==> (
            all_edges_in_bounds_spec(num_nodes as int, edges@)
            && (child_idx as int) < (num_nodes as int)
            && (blocker_idx as int) < (num_nodes as int)
            && child_idx != blocker_idx
            && !reaches_within_steps_spec(
                edges@,
                blocker_idx as int,
                child_idx as int,
                num_nodes as nat,
            )
        ),
        res.is_ok() ==> res == Ok::<(), BeadsKernelError>(()),
        (!all_edges_in_bounds_spec(num_nodes as int, edges@)
            || (child_idx as int) >= (num_nodes as int)
            || (blocker_idx as int) >= (num_nodes as int)) ==>
            res == Err::<(), BeadsKernelError>(BeadsKernelError::InvalidBeadIndex),
        (all_edges_in_bounds_spec(num_nodes as int, edges@)
            && (child_idx as int) < (num_nodes as int)
            && (blocker_idx as int) < (num_nodes as int)
            && (child_idx == blocker_idx
                || reaches_within_steps_spec(
                    edges@,
                    blocker_idx as int,
                    child_idx as int,
                    num_nodes as nat,
                ))) ==>
            res == Err::<(), BeadsKernelError>(BeadsKernelError::DependencyCycleDetected),
        (res.is_ok() && acyclic_spec(num_nodes as int, edges@)) ==>
            acyclic_spec(
                num_nodes as int,
                edges@.push(DepEdge { child_idx, blocker_idx }),
            ),
{
    if child_idx >= num_nodes || blocker_idx >= num_nodes {
        return Err(BeadsKernelError::InvalidBeadIndex);
    }
    let mut k: usize = 0;
    while k < edges.len()
        invariant
            0 <= k <= edges.len(),
            forall|j: int|
                0 <= j < (k as int) ==> (
                    ((#[trigger] edges@[j]).child_idx as int) < (num_nodes as int)
                    && (edges@[j].blocker_idx as int) < (num_nodes as int)
                ),
        decreases edges.len() - k,
    {
        let e = edges[k];
        if e.child_idx >= num_nodes || e.blocker_idx >= num_nodes {
            assert((edges@[k as int].child_idx as int) >= (num_nodes as int)
                || (edges@[k as int].blocker_idx as int) >= (num_nodes as int));
            return Err(BeadsKernelError::InvalidBeadIndex);
        }
        k = k + 1;
    }
    if child_idx == blocker_idx {
        return Err(BeadsKernelError::DependencyCycleDetected);
    }
    if is_reachable_exact(num_nodes, edges, blocker_idx, child_idx) {
        return Err(BeadsKernelError::DependencyCycleDetected);
    }
    proof {
        if acyclic_spec(num_nodes as int, edges@) {
            lemma_add_edge_preserves_acyclic(
                num_nodes as int,
                edges@,
                child_idx,
                blocker_idx,
            );
        }
    }
    Ok(())
}

// ============================================================================
// 3. Ready / Blocked Partition, Priority Inheritance & Epic Rollup Specs
// ============================================================================

/// Pure specification: bead `idx` has at least one blocking edge whose blocker is either
/// out of bounds or not `Closed`.
pub open spec fn has_unclosed_blocker_spec(
    beads: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    idx: int,
) -> bool {
    exists|k: int|
        0 <= k < edges.len()
            && ((#[trigger] edges[k]).child_idx as int) == idx
            && (
                (edges[k].blocker_idx as int) >= beads.len()
                || beads[edges[k].blocker_idx as int].status != BeadStatus::Closed
            )
}

/// Pure specification of `Ready` membership: `idx` is in bounds, `status == Open`, and every
/// blocking edge for `idx` points to an in-bounds `Closed` blocker.
pub open spec fn bead_ready_spec(
    beads: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    idx: int,
) -> bool {
    &&& 0 <= idx < beads.len()
    &&& beads[idx].status == BeadStatus::Open
    &&& forall|k: int|
        0 <= k < edges.len() && ((#[trigger] edges[k]).child_idx as int) == idx ==> (
            (edges[k].blocker_idx as int) < beads.len()
            && beads[edges[k].blocker_idx as int].status == BeadStatus::Closed
        )
}

/// Pure specification of `Blocked` membership: `idx` is in bounds, `status != Closed`
/// (`Open` or `InProgress`), and `idx` has at least one unclosed blocking dependency.
pub open spec fn bead_blocked_spec(
    beads: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    idx: int,
) -> bool {
    &&& 0 <= idx < beads.len()
    &&& beads[idx].status != BeadStatus::Closed
    &&& has_unclosed_blocker_spec(beads, edges, idx)
}

/// Pure specification: `blocker_idx` is the unique unclosed blocking dependency of an `Open`
/// bead `child_idx`.
pub open spec fn is_unique_unclosed_blocker_spec(
    beads: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    child_idx: int,
    blocker_idx: int,
) -> bool {
    &&& 0 <= child_idx < beads.len()
    &&& 0 <= blocker_idx < beads.len()
    &&& beads[child_idx].status == BeadStatus::Open
    &&& beads[blocker_idx].status != BeadStatus::Closed
    &&& has_edge_spec(edges, child_idx, blocker_idx)
    &&& forall|k: int|
        0 <= k < edges.len()
            && ((#[trigger] edges[k]).child_idx as int) == child_idx
            && (edges[k].blocker_idx as int) != blocker_idx
            ==> beads[edges[k].blocker_idx as int].status == BeadStatus::Closed
}

/// Pure specification of Parent-Epic Completion Rollup:
/// `epic_idx` is in bounds and every child bead with `parent_idx == Some(epic_idx)` has
/// `status == BeadStatus::Closed`.
pub open spec fn epic_complete_spec(beads: Seq<BeadNode>, epic_idx: int) -> bool {
    0 <= epic_idx < beads.len()
        && forall|i: int|
            0 <= i < beads.len() && (#[trigger] beads[i]).parent_idx == Some(epic_idx as usize)
                ==> beads[i].status == BeadStatus::Closed
}

/// Proof Theorem (**Exact `Ready ⊔ Blocked` Partition of `Open` Beads**):
/// - For EVERY bead index `idx`, `bead_ready_spec` and `bead_blocked_spec` are mutually exclusive.
/// - For EVERY in-bounds `Open` bead (`beads[idx].status == Open`), `bead_ready_spec <==> !bead_blocked_spec`
///   (mutually exclusive AND collectively exhaustive).
pub proof fn lemma_open_ready_blocked_partition(
    beads: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    idx: int,
)
    ensures
        !(bead_ready_spec(beads, edges, idx) && bead_blocked_spec(beads, edges, idx)),
        (0 <= idx < beads.len() && beads[idx].status == BeadStatus::Open) ==> (
            bead_ready_spec(beads, edges, idx) <==> !bead_blocked_spec(beads, edges, idx)
        ),
{
    if 0 <= idx < beads.len() && beads[idx].status == BeadStatus::Open {
        if !bead_ready_spec(beads, edges, idx) {
            assert(exists|k: int|
                0 <= k < edges.len()
                    && ((#[trigger] edges[k]).child_idx as int) == idx
                    && !(
                        (edges[k].blocker_idx as int) < beads.len()
                        && beads[edges[k].blocker_idx as int].status == BeadStatus::Closed
                    ));
            assert(has_unclosed_blocker_spec(beads, edges, idx));
            assert(bead_blocked_spec(beads, edges, idx));
        }
    }
}

/// Proof Theorem (**Blocker-Close Auto-Promotion**):
/// Given a valid `edges` set (no self-loops, all in bounds) where `after` differs from `before`
/// only by transitioning `before[blocker_idx]` to `Closed`:
/// 1. No previously `Ready` bead ever becomes `Blocked` (and every previously `Ready` bead `i != blocker_idx`
///    remains `Ready`).
/// 2. If `blocker_idx` was the unique unclosed blocker of an `Open` bead `child_idx`, then `child_idx`
///    transitions from `Blocked` (`!Ready`) to `Ready` (`!Blocked`).
pub proof fn lemma_blocker_close_auto_promotion(
    before: Seq<BeadNode>,
    after: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    blocker_idx: int,
    child_idx: int,
)
    requires
        before.len() == after.len(),
        0 <= blocker_idx < before.len(),
        all_edges_in_bounds_spec(before.len() as int, edges),
        forall|k: int|
            0 <= k < edges.len() ==> (#[trigger] edges[k]).child_idx != edges[k].blocker_idx,
        after[blocker_idx].status == BeadStatus::Closed,
        forall|i: int|
            0 <= i < before.len() && i != blocker_idx ==> (#[trigger] after[i]) == before[i],
    ensures
        forall|i: int|
            0 <= i < before.len() && (#[trigger] bead_ready_spec(before, edges, i)) ==> (
                !bead_blocked_spec(after, edges, i)
                && (i != blocker_idx ==> bead_ready_spec(after, edges, i))
            ),
        (0 <= child_idx < before.len()
            && before[child_idx].status == BeadStatus::Open
            && before[blocker_idx].status != BeadStatus::Closed
            && has_edge_spec(edges, child_idx, blocker_idx)
            && forall|k: int|
                0 <= k < edges.len()
                    && ((#[trigger] edges[k]).child_idx as int) == child_idx
                    && (edges[k].blocker_idx as int) != blocker_idx
                    ==> before[edges[k].blocker_idx as int].status == BeadStatus::Closed) ==> (
            bead_blocked_spec(before, edges, child_idx)
            && !bead_ready_spec(before, edges, child_idx)
            && bead_ready_spec(after, edges, child_idx)
            && !bead_blocked_spec(after, edges, child_idx)
        ),
{
    assert forall|i: int|
        0 <= i < before.len() && (#[trigger] bead_ready_spec(before, edges, i))
        implies (
            !bead_blocked_spec(after, edges, i)
            && (i != blocker_idx ==> bead_ready_spec(after, edges, i))
        ) by {
        if i == blocker_idx {
            assert(after[i].status == BeadStatus::Closed);
            assert(!bead_blocked_spec(after, edges, i));
        } else {
            assert(after[i] == before[i]);
            assert forall|k: int|
                0 <= k < edges.len() && ((#[trigger] edges[k]).child_idx as int) == i
                implies (
                    (edges[k].blocker_idx as int) < after.len()
                    && after[edges[k].blocker_idx as int].status == BeadStatus::Closed
                ) by {
                let b = edges[k].blocker_idx as int;
                assert(b < before.len());
                if b == blocker_idx {
                    assert(after[b].status == BeadStatus::Closed);
                } else {
                    assert(after[b] == before[b]);
                    assert(before[b].status == BeadStatus::Closed);
                }
            };
            assert(bead_ready_spec(after, edges, i));
            lemma_open_ready_blocked_partition(after, edges, i);
        }
    };

    if 0 <= child_idx < before.len()
        && before[child_idx].status == BeadStatus::Open
        && before[blocker_idx].status != BeadStatus::Closed
        && has_edge_spec(edges, child_idx, blocker_idx)
        && forall|k: int|
            0 <= k < edges.len()
                && ((#[trigger] edges[k]).child_idx as int) == child_idx
                && (edges[k].blocker_idx as int) != blocker_idx
                ==> before[edges[k].blocker_idx as int].status == BeadStatus::Closed
    {
        let e = choose|e: int|
            0 <= e < edges.len()
                && ((#[trigger] edges[e]).child_idx as int) == child_idx
                && (edges[e].blocker_idx as int) == blocker_idx;
        assert(edges[e].child_idx != edges[e].blocker_idx);
        assert(child_idx != blocker_idx);
        assert(after[child_idx] == before[child_idx]);
        assert(has_unclosed_blocker_spec(before, edges, child_idx));
        assert(bead_blocked_spec(before, edges, child_idx));
        lemma_open_ready_blocked_partition(before, edges, child_idx);

        assert forall|k: int|
            0 <= k < edges.len() && ((#[trigger] edges[k]).child_idx as int) == child_idx
            implies (
                (edges[k].blocker_idx as int) < after.len()
                && after[edges[k].blocker_idx as int].status == BeadStatus::Closed
            ) by {
            let b = edges[k].blocker_idx as int;
            assert(b < before.len());
            if b == blocker_idx {
                assert(after[b].status == BeadStatus::Closed);
            } else {
                assert(after[b] == before[b]);
                assert(before[b].status == BeadStatus::Closed);
            }
        };
        assert(bead_ready_spec(after, edges, child_idx));
        lemma_open_ready_blocked_partition(after, edges, child_idx);
    }
}

// ============================================================================
// 4. Critical-Path Priority Inheritance (`effective_priority_step`)
// ============================================================================

/// Pure specification: priority `val` equals `base[w]` for some in-bounds ancestor `w`
/// reaching `v` within `n` steps.
pub open spec fn has_priority_ancestor_spec(
    edges: Seq<DepEdge>,
    base: Seq<BeadPriority>,
    val: BeadPriority,
    n: int,
    v: int,
) -> bool {
    exists|w: int|
        0 <= w < n
            && reaches_within_steps_spec(edges, w, v, n as nat)
            && val == (#[trigger] base[w])
}

/// Pure specification: priority `val` equals `beads[u].priority` for some in-bounds ancestor `u`
/// reaching `v` within `n` steps.
pub open spec fn has_bead_priority_ancestor_spec(
    edges: Seq<DepEdge>,
    beads: Seq<BeadNode>,
    val: BeadPriority,
    n: int,
    v: int,
) -> bool {
    exists|u: int|
        0 <= u < n
            && reaches_within_steps_spec(edges, u, v, n as nat)
            && val == (#[trigger] beads[u]).priority
}

/// Pure specification: `p` is a lower bound on `beads[u].priority.0` across `{v} ∪ dependents*(v)`
/// (every in-bounds node `u` reaching `v` within `beads.len()` steps along `child -> blocker` edges).
pub open spec fn is_lower_bound_of_dependents_spec(
    edges: Seq<DepEdge>,
    beads: Seq<BeadNode>,
    v: int,
    p: u8,
) -> bool {
    forall|u: int|
        0 <= u < beads.len()
            && reaches_within_steps_spec(edges, u, v, beads.len() as nat)
            ==> p <= (#[trigger] beads[u]).priority.0
}

/// Pure specification: `eff` is a valid priority-inheritance assignment on `(beads, edges)`
/// (every node is at least as urgent as its original priority and every blocker is at least
/// as urgent as its dependent child).
pub open spec fn is_valid_priority_assignment_spec(
    beads: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    eff: Seq<BeadPriority>,
) -> bool {
    &&& eff.len() == beads.len()
    &&& forall|i: int|
        0 <= i < eff.len() ==> (#[trigger] eff[i]).0 <= beads[i].priority.0
    &&& forall|k: int|
        0 <= k < edges.len()
            && ((#[trigger] edges[k]).child_idx as int) < eff.len()
            && (edges[k].blocker_idx as int) < eff.len() ==> (
            eff[edges[k].blocker_idx as int].0 <= eff[edges[k].child_idx as int].0
        )
}

/// Proof helper: any valid priority-inheritance assignment `eff` satisfies
/// `eff[v].0 <= beads[u].priority.0` whenever `u` reaches `v` in `<= steps` hops.
pub proof fn lemma_valid_priority_assignment_le_reaches(
    beads: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    eff: Seq<BeadPriority>,
    u: int,
    v: int,
    steps: nat,
)
    requires
        all_edges_in_bounds_spec(beads.len() as int, edges),
        is_valid_priority_assignment_spec(beads, edges, eff),
        0 <= u < beads.len(),
        0 <= v < beads.len(),
        reaches_within_steps_spec(edges, u, v, steps),
    ensures
        eff[v].0 <= beads[u].priority.0,
    decreases steps,
{
    if steps == 0 {
        assert(u == v);
        assert(eff[v].0 <= beads[v].priority.0);
    } else if reaches_within_steps_spec(edges, u, v, (steps - 1) as nat) {
        lemma_valid_priority_assignment_le_reaches(
            beads,
            edges,
            eff,
            u,
            v,
            (steps - 1) as nat,
        );
    } else {
        let k = choose|k: int|
            0 <= k < edges.len()
                && (edges[k].blocker_idx as int) == v
                && reaches_within_steps_spec(
                    edges,
                    u,
                    (#[trigger] edges[k]).child_idx as int,
                    (steps - 1) as nat,
                );
        let c = edges[k].child_idx as int;
        assert(0 <= c < beads.len());
        lemma_valid_priority_assignment_le_reaches(
            beads,
            edges,
            eff,
            u,
            c,
            (steps - 1) as nat,
        );
        assert(eff[v].0 <= eff[c].0);
    }
}

/// Proof helper (**Least-Change Fixed Point / Exact Minimum**):
/// If every `eff[v]` matches some ancestor `u` reaching `v` (`has_bead_priority_ancestor_spec`),
/// then ANY valid priority-inheritance assignment `alt` (including trivial all-zero assignments)
/// satisfies `alt[v].0 <= eff[v].0` for every node `v`.
pub proof fn lemma_effective_priority_least_change_fixed_point(
    beads: Seq<BeadNode>,
    edges: Seq<DepEdge>,
    eff: Seq<BeadPriority>,
    alt: Seq<BeadPriority>,
)
    requires
        all_edges_in_bounds_spec(beads.len() as int, edges),
        eff.len() == beads.len(),
        forall|v: int|
            0 <= v < eff.len() ==> has_bead_priority_ancestor_spec(
                edges,
                beads,
                #[trigger] eff[v],
                beads.len() as int,
                v,
            ),
        is_valid_priority_assignment_spec(beads, edges, alt),
    ensures
        forall|v: int|
            0 <= v < eff.len() ==> (#[trigger] alt[v]).0 <= eff[v].0,
{
    let n = beads.len() as int;
    assert forall|v: int|
        0 <= v < eff.len()
        implies (#[trigger] alt[v]).0 <= eff[v].0 by {
        assert(has_bead_priority_ancestor_spec(edges, beads, eff[v], n, v));
        let u = choose|u: int|
            0 <= u < n
                && reaches_within_steps_spec(edges, u, v, n as nat)
                && eff[v] == (#[trigger] beads[u]).priority;
        lemma_valid_priority_assignment_le_reaches(beads, edges, alt, u, v, n as nat);
        assert(alt[v].0 <= beads[u].priority.0);
    };
}

/// Proof helper isolating ancestor-provenance preservation for a single priority update along
/// edge `edges[k]`.
proof fn lemma_priority_update_preserves_ancestors(
    edges: Seq<DepEdge>,
    init_eff: Seq<BeadPriority>,
    before_set: Seq<BeadPriority>,
    after_set: Seq<BeadPriority>,
    n: int,
    k: int,
)
    requires
        n == init_eff.len(),
        before_set.len() == n,
        after_set.len() == n,
        all_edges_in_bounds_spec(n, edges),
        0 <= k < edges.len(),
        after_set == before_set.update(
            edges[k].blocker_idx as int,
            before_set[edges[k].child_idx as int],
        ),
        forall|v: int|
            0 <= v < n ==> has_priority_ancestor_spec(
                edges,
                init_eff,
                #[trigger] before_set[v],
                n,
                v,
            ),
    ensures
        forall|v: int|
            0 <= v < n ==> has_priority_ancestor_spec(
                edges,
                init_eff,
                #[trigger] after_set[v],
                n,
                v,
            ),
{
    let c = edges[k].child_idx as int;
    let b = edges[k].blocker_idx as int;
    assert(0 <= c < n && 0 <= b < n);
    assert(has_priority_ancestor_spec(edges, init_eff, before_set[c], n, c));
    let w = choose|w: int|
        0 <= w < n
            && reaches_within_steps_spec(edges, w, c, n as nat)
            && before_set[c] == (#[trigger] init_eff[w]);
    assert(reaches_within_steps_spec(edges, w, b, (n + 1) as nat));
    lemma_reaches_stabilizes_at_n(n, edges, w, b, (n + 1) as nat);
    assert forall|v: int|
        0 <= v < n
        implies has_priority_ancestor_spec(
            edges,
            init_eff,
            #[trigger] after_set[v],
            n,
            v,
        ) by {
        if v == b {
            assert(after_set[v] == before_set[c]);
            assert(after_set[v] == init_eff[w]);
            assert(reaches_within_steps_spec(edges, w, v, n as nat));
        } else {
            assert(after_set[v] == before_set[v]);
            assert(has_priority_ancestor_spec(edges, init_eff, before_set[v], n, v));
        }
    };
}

/// Verified single-pass Critical-Path Priority Inheritance relaxation step:
/// updates `eff[blocker] = min(eff[blocker], eff[child])` across every in-bounds edge in `edges`
/// (`0` = critical highest urgency, `4` = backlog lowest urgency).
///
/// Proves:
/// - **Urgency Monotonicity**: every priority never becomes less urgent (`eff_after <= eff_before`).
/// - **Boundedness Preservation**: if all inputs lie in `0..=4`, all outputs lie in `0..=4`.
/// - **One-Hop Inheritance**: for every in-bounds edge `(child -> blocker)`,
///   `final(eff)[blocker] <= old(eff)[child]`.
/// - **Fixed-Point Detection**: returns `true` iff at least one priority strictly improved
///   (`changed <==> final(eff)@ != old(eff)@`); when `!changed`, every in-bounds edge already
///   satisfies `final(eff)[blocker] <= final(eff)[child]`.
pub fn effective_priority_step(
    eff: &mut Vec<BeadPriority>,
    edges: &[DepEdge],
) -> (changed: bool)
    ensures
        final(eff)@.len() == old(eff)@.len(),
        forall|i: int|
            0 <= i < final(eff)@.len() ==> (#[trigger] final(eff)@[i]).0 <= old(eff)@[i].0,
        (forall|i: int|
            0 <= i < old(eff)@.len() ==> (#[trigger] old(eff)@[i]).valid_spec()) ==> (
            forall|i: int|
                0 <= i < final(eff)@.len() ==> (#[trigger] final(eff)@[i]).valid_spec()
        ),
        forall|k: int|
            0 <= k < edges@.len()
                && ((#[trigger] edges@[k]).child_idx as int) < final(eff)@.len()
                && (edges@[k].blocker_idx as int) < final(eff)@.len() ==> (
                final(eff)@[edges@[k].blocker_idx as int].0
                    <= old(eff)@[edges@[k].child_idx as int].0
            ),
        all_edges_in_bounds_spec(old(eff)@.len() as int, edges@) ==> (
            forall|v: int|
                0 <= v < final(eff)@.len() ==> has_priority_ancestor_spec(
                    edges@,
                    old(eff)@,
                    #[trigger] final(eff)@[v],
                    final(eff)@.len() as int,
                    v,
                )
        ),
        changed <==> (final(eff)@ != old(eff)@),
        !changed ==> (
            final(eff)@ == old(eff)@
            && forall|k: int|
                0 <= k < edges@.len()
                    && ((#[trigger] edges@[k]).child_idx as int) < final(eff)@.len()
                    && (edges@[k].blocker_idx as int) < final(eff)@.len() ==> (
                    final(eff)@[edges@[k].blocker_idx as int].0
                        <= final(eff)@[edges@[k].child_idx as int].0
                )
        ),
{
    let ghost init_eff = eff@;
    let ghost n: int = init_eff.len() as int;
    proof {
        if all_edges_in_bounds_spec(n, edges@) {
            assert forall|v: int|
                0 <= v < n
                implies has_priority_ancestor_spec(
                    edges@,
                    init_eff,
                    #[trigger] eff@[v],
                    n,
                    v,
                ) by {
                assert(reaches_within_steps_spec(edges@, v, v, 0));
                lemma_reaches_monotone(edges@, v, v, 0, n as nat);
                assert(eff@[v] == init_eff[v]);
            };
        }
    }
    let mut changed: bool = false;
    let mut k: usize = 0;
    while k < edges.len()
        invariant
            0 <= k <= edges.len(),
            n == init_eff.len(),
            eff@.len() == init_eff.len(),
            forall|i: int|
                0 <= i < eff@.len() ==> (#[trigger] eff@[i]).0 <= init_eff[i].0,
            forall|j: int|
                0 <= j < (k as int)
                    && ((#[trigger] edges@[j]).child_idx as int) < eff@.len()
                    && (edges@[j].blocker_idx as int) < eff@.len() ==> (
                    eff@[edges@[j].blocker_idx as int].0
                        <= init_eff[edges@[j].child_idx as int].0
                ),
            all_edges_in_bounds_spec(n, edges@) ==> (
                forall|v: int|
                    0 <= v < n ==> has_priority_ancestor_spec(
                        edges@,
                        init_eff,
                        #[trigger] eff@[v],
                        n,
                        v,
                    )
            ),
            changed <==> (eff@ != init_eff),
        decreases edges.len() - k,
    {
        let e = edges[k];
        if e.child_idx < eff.len() && e.blocker_idx < eff.len() {
            let child_p = eff[e.child_idx];
            let blocker_p = eff[e.blocker_idx];
            if child_p.0 < blocker_p.0 {
                let ghost before_set = eff@;
                eff.set(e.blocker_idx, child_p);
                changed = true;
                proof {
                    assert(eff@[e.blocker_idx as int].0 < init_eff[e.blocker_idx as int].0);
                    assert(eff@ != init_eff);
                    if all_edges_in_bounds_spec(n, edges@) {
                        lemma_priority_update_preserves_ancestors(
                            edges@,
                            init_eff,
                            before_set,
                            eff@,
                            n,
                            k as int,
                        );
                    }
                }
            }
        }
        k = k + 1;
    }
    changed
}

// ============================================================================
// 5. Full Verified Dependency DAG Engine (`BeadsGraphState`)
// ============================================================================

/// Full verified Beads dependency DAG engine tracking issues and blocking edges.
#[derive(Debug, Clone)]
pub struct BeadsGraphState {
    pub beads: Vec<BeadNode>,
    pub edges: Vec<DepEdge>,
}

impl BeadsGraphState {
    /// Complete inductive structural & acyclicity invariant of `BeadsGraphState`:
    /// 1. Every `beads[i].priority` is valid (`0..=4`).
    /// 2. Bead IDs are strictly increasing (`beads[i].id < beads[j].id` for `i < j`).
    /// 3. Every `parent_idx == Some(p)` satisfies `p != i && p < beads.len()`.
    /// 4. Every edge in `edges` has both endpoints `< beads.len()`.
    /// 5. Zero self-loops (`child_idx != blocker_idx`).
    /// 6. Zero duplicate edges.
    /// 7. Exact finite-graph acyclicity (`acyclic_spec(beads.len(), edges)`).
    pub open spec fn inv(&self) -> bool {
        &&& forall|i: int|
            0 <= i < self.beads@.len() ==> (#[trigger] self.beads@[i]).priority.valid_spec()
        &&& forall|i: int, j: int|
            0 <= i < j < self.beads@.len() ==> (
                (#[trigger] self.beads@[i]).id.0 < (#[trigger] self.beads@[j]).id.0
            )
        &&& forall|i: int|
            0 <= i < self.beads@.len() ==> match (#[trigger] self.beads@[i]).parent_idx {
                None => true,
                Some(p) => (p as int) != i && (p as int) < self.beads@.len(),
            }
        &&& all_edges_in_bounds_spec(self.beads@.len() as int, self.edges@)
        &&& forall|k: int|
            0 <= k < self.edges@.len() ==> (
                (#[trigger] self.edges@[k]).child_idx != self.edges@[k].blocker_idx
            )
        &&& forall|a: int, b: int|
            0 <= a < b < self.edges@.len() ==> (#[trigger] self.edges@[a]) != (#[trigger] self.edges@[b])
        &&& acyclic_spec(self.beads@.len() as int, self.edges@)
    }

    /// Create an empty `BeadsGraphState` satisfying `inv()`.
    pub fn new() -> (res: Self)
        ensures
            res.inv(),
            res.beads@.len() == 0,
            res.edges@.len() == 0,
    {
        BeadsGraphState {
            beads: Vec::new(),
            edges: Vec::new(),
        }
    }

    /// Add a new `Open` bead with strictly increasing `id`, validated `priority`, and optional
    /// valid `parent_idx < beads.len()`, preserving `inv()`.
    pub fn add_bead(
        &mut self,
        id: BeadId,
        issue_type: BeadIssueType,
        priority: BeadPriority,
        parent_idx: Option<usize>,
    ) -> (res: Result<usize, BeadsKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            res.is_ok() <==> (
                priority.valid_spec()
                && (old(self).beads@.len() == 0
                    || id.0 > old(self).beads@[old(self).beads@.len() - 1].id.0)
                && match parent_idx {
                    None => true,
                    Some(p) => (p as int) < old(self).beads@.len(),
                }
            ),
            res.is_err() ==> (
                final(self).beads@ == old(self).beads@
                && final(self).edges@ == old(self).edges@
            ),
            res.is_ok() ==> (
                res == Ok::<usize, BeadsKernelError>(old(self).beads@.len() as usize)
                && final(self).beads@ == old(self).beads@.push(BeadNode {
                    id,
                    rev: BeadRev(0),
                    issue_type,
                    status: BeadStatus::Open,
                    priority,
                    assignee: None,
                    parent_idx,
                })
                && final(self).beads@.len() == old(self).beads@.len() + 1
                && final(self).edges@ == old(self).edges@
                && forall|i: int| 0 <= i < old(self).beads@.len() ==>
                    (#[trigger] final(self).beads@[i]) == old(self).beads@[i]
                && final(self).beads@[old(self).beads@.len() as int] == (BeadNode {
                    id,
                    rev: BeadRev(0),
                    issue_type,
                    status: BeadStatus::Open,
                    priority,
                    assignee: None,
                    parent_idx,
                })
            ),
            !priority.valid_spec() ==>
                res == Err::<usize, BeadsKernelError>(BeadsKernelError::InvalidPriority),
    {
        if !priority.is_valid() {
            return Err(BeadsKernelError::InvalidPriority);
        }
        let n = self.beads.len();
        if n > 0 {
            let last_id = self.beads[n - 1].id;
            if id.0 <= last_id.0 {
                return Err(BeadsKernelError::NonMonotonicBeadId);
            }
        }
        match parent_idx {
            Some(p) => {
                if p >= n {
                    return Err(BeadsKernelError::InvalidBeadIndex);
                }
            }
            None => {}
        }
        let node = BeadNode {
            id,
            rev: BeadRev(0),
            issue_type,
            status: BeadStatus::Open,
            priority,
            assignee: None,
            parent_idx,
        };
        let ghost prev_beads = self.beads@;
        self.beads.push(node);
        proof {
            assert forall|i: int, j: int|
                0 <= i < j < self.beads@.len()
                implies (#[trigger] self.beads@[i]).id.0 < (#[trigger] self.beads@[j]).id.0 by {
                if j < prev_beads.len() {
                    assert(self.beads@[i] == prev_beads[i]);
                    assert(self.beads@[j] == prev_beads[j]);
                } else {
                    assert(j == prev_beads.len());
                    assert(self.beads@[j] == node);
                    assert(self.beads@[i] == prev_beads[i]);
                    if i < prev_beads.len() - 1 {
                        assert(prev_beads[i].id.0 < prev_beads[prev_beads.len() - 1].id.0);
                    }
                    assert(prev_beads[i].id.0 <= prev_beads[prev_beads.len() - 1].id.0);
                    assert(prev_beads[prev_beads.len() - 1].id.0 < node.id.0);
                }
            };
            assert forall|i: int|
                0 <= i < self.beads@.len()
                implies match (#[trigger] self.beads@[i]).parent_idx {
                    None => true,
                    Some(p) => (p as int) != i && (p as int) < self.beads@.len(),
                } by {
                if i < prev_beads.len() {
                    assert(self.beads@[i] == prev_beads[i]);
                } else {
                    assert(self.beads@[i] == node);
                }
            };
            lemma_acyclic_monotone_nodes(prev_beads.len() as int, self.edges@);
        }
        Ok(n)
    }

    /// Add a directed blocking edge `child_idx -> blocker_idx`, preserving `inv()` and exact
    /// finite-graph acyclicity (`acyclic_spec`).
    ///
    /// Rejects fail-closed leaving `*self` unchanged:
    /// - out-of-bounds indices (`Err(InvalidBeadIndex)`),
    /// - self-loops `child_idx == blocker_idx` (`Err(DependencyCycleDetected)`),
    /// - duplicate edges (`Err(DuplicateEdge)`),
    /// - any edge where `is_reachable_exact(beads.len(), edges, blocker_idx, child_idx)` is `true`
    ///   (`Err(DependencyCycleDetected)`).
    pub fn add_blocking_edge(
        &mut self,
        child_idx: usize,
        blocker_idx: usize,
    ) -> (res: Result<(), BeadsKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).beads@ == old(self).beads@,
            res.is_ok() <==> (
                (child_idx as int) < old(self).beads@.len()
                && (blocker_idx as int) < old(self).beads@.len()
                && child_idx != blocker_idx
                && !has_edge_spec(old(self).edges@, child_idx as int, blocker_idx as int)
                && !reaches_within_steps_spec(
                    old(self).edges@,
                    blocker_idx as int,
                    child_idx as int,
                    old(self).beads@.len() as nat,
                )
            ),
            res.is_err() ==> final(self).edges@ == old(self).edges@,
            res.is_ok() ==> (
                res == Ok::<(), BeadsKernelError>(())
                && final(self).edges@ == old(self).edges@.push(DepEdge { child_idx, blocker_idx })
                && (child_idx as int) < old(self).beads@.len()
                && (blocker_idx as int) < old(self).beads@.len()
                && child_idx != blocker_idx
                && !reaches_within_steps_spec(
                    old(self).edges@,
                    blocker_idx as int,
                    child_idx as int,
                    old(self).beads@.len() as nat,
                )
            ),
            ((child_idx as int) >= old(self).beads@.len()
                || (blocker_idx as int) >= old(self).beads@.len()) ==>
                res == Err::<(), BeadsKernelError>(BeadsKernelError::InvalidBeadIndex),
            ((child_idx as int) < old(self).beads@.len()
                && (blocker_idx as int) < old(self).beads@.len()
                && child_idx == blocker_idx) ==>
                res == Err::<(), BeadsKernelError>(BeadsKernelError::DependencyCycleDetected),
            ((child_idx as int) < old(self).beads@.len()
                && (blocker_idx as int) < old(self).beads@.len()
                && child_idx != blocker_idx
                && has_edge_spec(old(self).edges@, child_idx as int, blocker_idx as int)) ==>
                res == Err::<(), BeadsKernelError>(BeadsKernelError::DuplicateEdge),
            ((child_idx as int) < old(self).beads@.len()
                && (blocker_idx as int) < old(self).beads@.len()
                && child_idx != blocker_idx
                && !has_edge_spec(old(self).edges@, child_idx as int, blocker_idx as int)
                && reaches_within_steps_spec(
                    old(self).edges@,
                    blocker_idx as int,
                    child_idx as int,
                    old(self).beads@.len() as nat,
                )) ==>
                res == Err::<(), BeadsKernelError>(BeadsKernelError::DependencyCycleDetected),
    {
        let n = self.beads.len();
        if child_idx >= n || blocker_idx >= n {
            return Err(BeadsKernelError::InvalidBeadIndex);
        }
        if child_idx == blocker_idx {
            return Err(BeadsKernelError::DependencyCycleDetected);
        }
        let candidate = DepEdge {
            child_idx,
            blocker_idx,
        };
        let mut k: usize = 0;
        while k < self.edges.len()
            invariant
                self.inv(),
                self.beads@ == old(self).beads@,
                self.edges@ == old(self).edges@,
                n == self.beads.len(),
                child_idx < n,
                blocker_idx < n,
                child_idx != blocker_idx,
                candidate == (DepEdge { child_idx, blocker_idx }),
                0 <= k <= self.edges.len(),
                forall|j: int|
                    0 <= j < (k as int) ==> (#[trigger] self.edges@[j]) != candidate,
            decreases self.edges.len() - k,
        {
            if self.edges[k] == candidate {
                assert((self.edges@[k as int].child_idx as int) == (child_idx as int));
                assert((self.edges@[k as int].blocker_idx as int) == (blocker_idx as int));
                return Err(BeadsKernelError::DuplicateEdge);
            }
            k = k + 1;
        }
        if is_reachable_exact(n, self.edges.as_slice(), blocker_idx, child_idx) {
            return Err(BeadsKernelError::DependencyCycleDetected);
        }
        let ghost prev_edges = self.edges@;
        self.edges.push(candidate);
        proof {
            lemma_add_edge_preserves_acyclic(
                n as int,
                prev_edges,
                child_idx,
                blocker_idx,
            );
            assert forall|a: int, b: int|
                0 <= a < b < self.edges@.len()
                implies (#[trigger] self.edges@[a]) != (#[trigger] self.edges@[b]) by {
                if b < prev_edges.len() {
                    assert(self.edges@[a] == prev_edges[a]);
                    assert(self.edges@[b] == prev_edges[b]);
                } else {
                    assert(b == prev_edges.len());
                    assert(self.edges@[a] == prev_edges[a]);
                    assert(self.edges@[b] == candidate);
                }
            };
        }
        Ok(())
    }

    /// Optimistic CAS atomic claim of `beads[idx]`, preserving `inv()`.
    pub fn claim_bead(
        &mut self,
        idx: usize,
        claimer: AgentId,
        expected_rev: BeadRev,
    ) -> (res: Result<BeadRev, BeadsKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).edges@ == old(self).edges@,
            final(self).beads@.len() == old(self).beads@.len(),
            res.is_ok() <==> (
                (idx as int) < old(self).beads@.len()
                && can_atomic_claim_spec(old(self).beads@[idx as int], claimer, expected_rev)
            ),
            res.is_err() ==> final(self).beads@ == old(self).beads@,
            (idx as int) >= old(self).beads@.len() ==>
                res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::InvalidBeadIndex),
            res.is_ok() ==> (
                (idx as int) < old(self).beads@.len()
                && final(self).beads@[idx as int].status == BeadStatus::InProgress
                && final(self).beads@[idx as int].assignee == Some(claimer)
                && final(self).beads@[idx as int].rev == res.unwrap()
                && final(self).beads@[idx as int].rev.0 == expected_rev.0 + 1
                && final(self).beads@[idx as int].id == old(self).beads@[idx as int].id
                && final(self).beads@[idx as int].issue_type == old(self).beads@[idx as int].issue_type
                && final(self).beads@[idx as int].priority == old(self).beads@[idx as int].priority
                && final(self).beads@[idx as int].parent_idx == old(self).beads@[idx as int].parent_idx
                && forall|i: int|
                    0 <= i < old(self).beads@.len() && i != (idx as int) ==>
                        (#[trigger] final(self).beads@[i]) == old(self).beads@[i]
            ),
    {
        if idx >= self.beads.len() {
            return Err(BeadsKernelError::InvalidBeadIndex);
        }
        let mut node = self.beads[idx];
        let res = atomic_claim_bead(&mut node, claimer, expected_rev);
        match res {
            Ok(next_rev) => {
                self.beads.set(idx, node);
                Ok(next_rev)
            }
            Err(e) => Err(e),
        }
    }

    /// Optimistic CAS claim release of `beads[idx]`, preserving `inv()`.
    pub fn release_bead_claim(
        &mut self,
        idx: usize,
        caller: AgentId,
        expected_rev: BeadRev,
    ) -> (res: Result<BeadRev, BeadsKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).edges@ == old(self).edges@,
            final(self).beads@.len() == old(self).beads@.len(),
            res.is_ok() <==> (
                (idx as int) < old(self).beads@.len()
                && can_release_claim_spec(old(self).beads@[idx as int], caller, expected_rev)
            ),
            res.is_err() ==> final(self).beads@ == old(self).beads@,
            (idx as int) >= old(self).beads@.len() ==>
                res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::InvalidBeadIndex),
            res.is_ok() ==> (
                (idx as int) < old(self).beads@.len()
                && final(self).beads@[idx as int].status == BeadStatus::Open
                && final(self).beads@[idx as int].assignee.is_none()
                && final(self).beads@[idx as int].rev == res.unwrap()
                && final(self).beads@[idx as int].rev.0 == expected_rev.0 + 1
                && final(self).beads@[idx as int].id == old(self).beads@[idx as int].id
                && final(self).beads@[idx as int].issue_type == old(self).beads@[idx as int].issue_type
                && final(self).beads@[idx as int].priority == old(self).beads@[idx as int].priority
                && final(self).beads@[idx as int].parent_idx == old(self).beads@[idx as int].parent_idx
                && forall|i: int|
                    0 <= i < old(self).beads@.len() && i != (idx as int) ==>
                        (#[trigger] final(self).beads@[i]) == old(self).beads@[i]
            ),
    {
        if idx >= self.beads.len() {
            return Err(BeadsKernelError::InvalidBeadIndex);
        }
        let mut node = self.beads[idx];
        let res = release_claim(&mut node, caller, expected_rev);
        match res {
            Ok(next_rev) => {
                self.beads.set(idx, node);
                Ok(next_rev)
            }
            Err(e) => Err(e),
        }
    }

    /// Optimistic CAS close of `beads[idx]`, preserving `inv()` and proving
    /// **Blocker-Close Auto-Promotion**:
    /// - Never moves any previously `Ready` bead into `Blocked`.
    /// - Any `Open` bead `c` whose unique unclosed blocker was `idx` automatically transitions
    ///   from `Blocked` (`!Ready`) to `Ready` (`!Blocked`).
    pub fn close_bead_at(
        &mut self,
        idx: usize,
        expected_rev: BeadRev,
    ) -> (res: Result<BeadRev, BeadsKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).edges@ == old(self).edges@,
            final(self).beads@.len() == old(self).beads@.len(),
            res.is_ok() <==> (
                (idx as int) < old(self).beads@.len()
                && can_close_bead_spec(old(self).beads@[idx as int], expected_rev)
            ),
            res.is_err() ==> final(self).beads@ == old(self).beads@,
            (idx as int) >= old(self).beads@.len() ==>
                res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::InvalidBeadIndex),
            res.is_ok() ==> (
                (idx as int) < old(self).beads@.len()
                && final(self).beads@[idx as int].status == BeadStatus::Closed
                && final(self).beads@[idx as int].assignee.is_none()
                && final(self).beads@[idx as int].rev == res.unwrap()
                && final(self).beads@[idx as int].rev.0 == expected_rev.0 + 1
                && final(self).beads@[idx as int].id == old(self).beads@[idx as int].id
                && final(self).beads@[idx as int].issue_type == old(self).beads@[idx as int].issue_type
                && final(self).beads@[idx as int].priority == old(self).beads@[idx as int].priority
                && final(self).beads@[idx as int].parent_idx == old(self).beads@[idx as int].parent_idx
                && forall|i: int|
                    0 <= i < old(self).beads@.len() && i != (idx as int) ==>
                        (#[trigger] final(self).beads@[i]) == old(self).beads@[i]
                && forall|i: int|
                    0 <= i < old(self).beads@.len()
                        && (#[trigger] bead_ready_spec(old(self).beads@, old(self).edges@, i)) ==> (
                        !bead_blocked_spec(final(self).beads@, final(self).edges@, i)
                        && (i != (idx as int)
                            ==> bead_ready_spec(final(self).beads@, final(self).edges@, i))
                    )
                && forall|c: int|
                    #[trigger] is_unique_unclosed_blocker_spec(
                        old(self).beads@,
                        old(self).edges@,
                        c,
                        idx as int,
                    ) ==> (
                        bead_blocked_spec(old(self).beads@, old(self).edges@, c)
                        && !bead_ready_spec(old(self).beads@, old(self).edges@, c)
                        && bead_ready_spec(final(self).beads@, final(self).edges@, c)
                        && !bead_blocked_spec(final(self).beads@, final(self).edges@, c)
                    )
            ),
    {
        if idx >= self.beads.len() {
            return Err(BeadsKernelError::InvalidBeadIndex);
        }
        let ghost before_beads = self.beads@;
        let mut node = self.beads[idx];
        let res = close_bead(&mut node, expected_rev);
        match res {
            Ok(next_rev) => {
                self.beads.set(idx, node);
                proof {
                    assert(self.inv());
                    lemma_blocker_close_auto_promotion(
                        before_beads,
                        self.beads@,
                        self.edges@,
                        idx as int,
                        0,
                    );
                    assert forall|c: int|
                        #[trigger] is_unique_unclosed_blocker_spec(
                            before_beads,
                            self.edges@,
                            c,
                            idx as int,
                        )
                        implies (
                            bead_blocked_spec(before_beads, self.edges@, c)
                            && !bead_ready_spec(before_beads, self.edges@, c)
                            && bead_ready_spec(self.beads@, self.edges@, c)
                            && !bead_blocked_spec(self.beads@, self.edges@, c)
                        ) by {
                        lemma_blocker_close_auto_promotion(
                            before_beads,
                            self.beads@,
                            self.edges@,
                            idx as int,
                            c,
                        );
                    };
                }
                Ok(next_rev)
            }
            Err(e) => Err(e),
        }
    }

    /// Optimistic CAS reopen of a `Closed` bead `beads[idx]`, preserving `inv()`.
    pub fn reopen_bead_at(
        &mut self,
        idx: usize,
        expected_rev: BeadRev,
    ) -> (res: Result<BeadRev, BeadsKernelError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).edges@ == old(self).edges@,
            final(self).beads@.len() == old(self).beads@.len(),
            res.is_ok() <==> (
                (idx as int) < old(self).beads@.len()
                && can_reopen_bead_spec(old(self).beads@[idx as int], expected_rev)
            ),
            res.is_err() ==> final(self).beads@ == old(self).beads@,
            (idx as int) >= old(self).beads@.len() ==>
                res == Err::<BeadRev, BeadsKernelError>(BeadsKernelError::InvalidBeadIndex),
            res.is_ok() ==> (
                (idx as int) < old(self).beads@.len()
                && final(self).beads@[idx as int].status == BeadStatus::Open
                && final(self).beads@[idx as int].assignee.is_none()
                && final(self).beads@[idx as int].rev == res.unwrap()
                && final(self).beads@[idx as int].rev.0 == expected_rev.0 + 1
                && final(self).beads@[idx as int].id == old(self).beads@[idx as int].id
                && final(self).beads@[idx as int].issue_type == old(self).beads@[idx as int].issue_type
                && final(self).beads@[idx as int].priority == old(self).beads@[idx as int].priority
                && final(self).beads@[idx as int].parent_idx == old(self).beads@[idx as int].parent_idx
                && forall|i: int|
                    0 <= i < old(self).beads@.len() && i != (idx as int) ==>
                        (#[trigger] final(self).beads@[i]) == old(self).beads@[i]
            ),
    {
        if idx >= self.beads.len() {
            return Err(BeadsKernelError::InvalidBeadIndex);
        }
        let mut node = self.beads[idx];
        let res = reopen_bead(&mut node, expected_rev);
        match res {
            Ok(next_rev) => {
                self.beads.set(idx, node);
                Ok(next_rev)
            }
            Err(e) => Err(e),
        }
    }

    /// Verified Ready-Frontier predicate for `beads[idx]`.
    pub fn is_bead_ready(&self, idx: usize) -> (res: bool)
        ensures
            res == bead_ready_spec(self.beads@, self.edges@, idx as int),
            ((idx as int) < self.beads@.len()
                && self.beads@[idx as int].status == BeadStatus::Open) ==> (
                res <==> !bead_blocked_spec(self.beads@, self.edges@, idx as int)
            ),
    {
        if idx >= self.beads.len() {
            return false;
        }
        if self.beads[idx].status != BeadStatus::Open {
            return false;
        }
        let mut k: usize = 0;
        while k < self.edges.len()
            invariant
                idx < self.beads.len(),
                self.beads@[idx as int].status == BeadStatus::Open,
                0 <= k <= self.edges.len(),
                forall|j: int|
                    0 <= j < (k as int) && (#[trigger] self.edges@[j]).child_idx == idx ==> (
                        (self.edges@[j].blocker_idx as int) < self.beads@.len()
                        && self.beads@[self.edges@[j].blocker_idx as int].status
                            == BeadStatus::Closed
                    ),
            decreases self.edges.len() - k,
        {
            let e = self.edges[k];
            if e.child_idx == idx {
                if e.blocker_idx >= self.beads.len() {
                    assert(self.edges@[k as int].child_idx == idx);
                    assert((self.edges@[k as int].blocker_idx as int) >= self.beads@.len());
                    proof {
                        lemma_open_ready_blocked_partition(self.beads@, self.edges@, idx as int);
                    }
                    return false;
                }
                if self.beads[e.blocker_idx].status != BeadStatus::Closed {
                    assert(self.edges@[k as int].child_idx == idx);
                    assert(
                        self.beads@[self.edges@[k as int].blocker_idx as int].status
                            != BeadStatus::Closed
                    );
                    proof {
                        lemma_open_ready_blocked_partition(self.beads@, self.edges@, idx as int);
                    }
                    return false;
                }
            }
            k = k + 1;
        }
        proof {
            lemma_open_ready_blocked_partition(self.beads@, self.edges@, idx as int);
        }
        true
    }

    /// Verified Blocked predicate for `beads[idx]`.
    pub fn is_bead_blocked(&self, idx: usize) -> (res: bool)
        ensures
            res == bead_blocked_spec(self.beads@, self.edges@, idx as int),
            !(res && bead_ready_spec(self.beads@, self.edges@, idx as int)),
            ((idx as int) < self.beads@.len()
                && self.beads@[idx as int].status == BeadStatus::Open) ==> (
                res <==> !bead_ready_spec(self.beads@, self.edges@, idx as int)
            ),
    {
        if idx >= self.beads.len() {
            return false;
        }
        if self.beads[idx].status == BeadStatus::Closed {
            return false;
        }
        let mut k: usize = 0;
        while k < self.edges.len()
            invariant
                idx < self.beads.len(),
                self.beads@[idx as int].status != BeadStatus::Closed,
                0 <= k <= self.edges.len(),
                forall|j: int|
                    0 <= j < (k as int) && (#[trigger] self.edges@[j]).child_idx == idx ==> (
                        (self.edges@[j].blocker_idx as int) < self.beads@.len()
                        && self.beads@[self.edges@[j].blocker_idx as int].status
                            == BeadStatus::Closed
                    ),
            decreases self.edges.len() - k,
        {
            let e = self.edges[k];
            if e.child_idx == idx {
                if e.blocker_idx >= self.beads.len()
                    || self.beads[e.blocker_idx].status != BeadStatus::Closed
                {
                    assert(self.edges@[k as int].child_idx == idx);
                    assert(has_unclosed_blocker_spec(self.beads@, self.edges@, idx as int));
                    proof {
                        lemma_open_ready_blocked_partition(self.beads@, self.edges@, idx as int);
                    }
                    return true;
                }
            }
            k = k + 1;
        }
        proof {
            lemma_open_ready_blocked_partition(self.beads@, self.edges@, idx as int);
        }
        false
    }

    /// Verified Ready/Blocked partition collector returning `(ready, blocked)` as disjoint,
    /// strictly sorted index lists that partition all `Open` beads (`Ready ⊔ Blocked`).
    pub fn collect_ready_and_blocked(&self) -> (res: (Vec<usize>, Vec<usize>))
        ensures
            // Soundness of ready and blocked
            forall|m: int|
                0 <= m < res.0@.len() ==> (
                    ((#[trigger] res.0@[m]) as int) < self.beads@.len()
                    && bead_ready_spec(self.beads@, self.edges@, res.0@[m] as int)
                ),
            forall|m: int|
                0 <= m < res.1@.len() ==> (
                    ((#[trigger] res.1@[m]) as int) < self.beads@.len()
                    && bead_blocked_spec(self.beads@, self.edges@, res.1@[m] as int)
                ),
            // Strictly increasing (sorted & duplicate-free)
            forall|a: int, b: int|
                0 <= a < b < res.0@.len() ==> (#[trigger] res.0@[a]) < (#[trigger] res.0@[b]),
            forall|a: int, b: int|
                0 <= a < b < res.1@.len() ==> (#[trigger] res.1@[a]) < (#[trigger] res.1@[b]),
            // Disjointness
            forall|a: int, b: int|
                0 <= a < res.0@.len() && 0 <= b < res.1@.len() ==>
                    (#[trigger] res.0@[a]) != (#[trigger] res.1@[b]),
            // Completeness
            forall|idx: usize|
                (idx as int) < self.beads@.len()
                    && bead_ready_spec(self.beads@, self.edges@, idx as int)
                    ==> exists|m: int| 0 <= m < res.0@.len() && (#[trigger] res.0@[m]) == idx,
            forall|idx: usize|
                (idx as int) < self.beads@.len()
                    && bead_blocked_spec(self.beads@, self.edges@, idx as int)
                    ==> exists|m: int| 0 <= m < res.1@.len() && (#[trigger] res.1@[m]) == idx,
            // Exact exhaustive partition of Open beads
            forall|idx: usize|
                (idx as int) < self.beads@.len()
                    && (#[trigger] self.beads@[idx as int]).status == BeadStatus::Open ==> (
                    (exists|m: int| 0 <= m < res.0@.len() && (#[trigger] res.0@[m]) == idx)
                    <==> !(exists|m: int| 0 <= m < res.1@.len() && (#[trigger] res.1@[m]) == idx)
                ),
    {
        let mut ready: Vec<usize> = Vec::new();
        let mut blocked: Vec<usize> = Vec::new();
        let mut i: usize = 0;
        while i < self.beads.len()
            invariant
                0 <= i <= self.beads.len(),
                forall|m: int|
                    0 <= m < ready@.len() ==> (
                        ((#[trigger] ready@[m]) as int) < (i as int)
                        && bead_ready_spec(self.beads@, self.edges@, ready@[m] as int)
                    ),
                forall|m: int|
                    0 <= m < blocked@.len() ==> (
                        ((#[trigger] blocked@[m]) as int) < (i as int)
                        && bead_blocked_spec(self.beads@, self.edges@, blocked@[m] as int)
                    ),
                forall|a: int, b: int|
                    0 <= a < b < ready@.len() ==> (#[trigger] ready@[a]) < (#[trigger] ready@[b]),
                forall|a: int, b: int|
                    0 <= a < b < blocked@.len() ==> (#[trigger] blocked@[a]) < (#[trigger] blocked@[b]),
                forall|idx: usize|
                    (idx as int) < (i as int)
                        && bead_ready_spec(self.beads@, self.edges@, idx as int)
                        ==> exists|m: int| 0 <= m < ready@.len() && (#[trigger] ready@[m]) == idx,
                forall|idx: usize|
                    (idx as int) < (i as int)
                        && bead_blocked_spec(self.beads@, self.edges@, idx as int)
                        ==> exists|m: int| 0 <= m < blocked@.len() && (#[trigger] blocked@[m]) == idx,
            decreases self.beads.len() - i,
        {
            let ghost prev_ready = ready@;
            let ghost prev_blocked = blocked@;
            if self.is_bead_ready(i) {
                ready.push(i);
                proof {
                    lemma_open_ready_blocked_partition(self.beads@, self.edges@, i as int);
                    let new_len = ready@.len();
                    assert(ready@[new_len - 1] == i);
                    assert forall|idx: usize|
                        (idx as int) < (i as int + 1)
                            && bead_ready_spec(self.beads@, self.edges@, idx as int)
                        implies exists|m: int| 0 <= m < ready@.len() && (#[trigger] ready@[m]) == idx by {
                        if (idx as int) < (i as int) {
                            let m = choose|m: int|
                                0 <= m < prev_ready.len() && (#[trigger] prev_ready[m]) == idx;
                            assert(ready@[m] == idx);
                        } else {
                            assert(idx == i);
                            assert(ready@[new_len - 1] == idx);
                        }
                    };
                    assert forall|idx: usize|
                        (idx as int) < (i as int + 1)
                            && bead_blocked_spec(self.beads@, self.edges@, idx as int)
                        implies exists|m: int| 0 <= m < blocked@.len() && (#[trigger] blocked@[m]) == idx by {
                        assert((idx as int) < (i as int));
                    };
                }
            } else if self.is_bead_blocked(i) {
                blocked.push(i);
                proof {
                    let new_len = blocked@.len();
                    assert(blocked@[new_len - 1] == i);
                    assert forall|idx: usize|
                        (idx as int) < (i as int + 1)
                            && bead_blocked_spec(self.beads@, self.edges@, idx as int)
                        implies exists|m: int| 0 <= m < blocked@.len() && (#[trigger] blocked@[m]) == idx by {
                        if (idx as int) < (i as int) {
                            let m = choose|m: int|
                                0 <= m < prev_blocked.len() && (#[trigger] prev_blocked[m]) == idx;
                            assert(blocked@[m] == idx);
                        } else {
                            assert(idx == i);
                            assert(blocked@[new_len - 1] == idx);
                        }
                    };
                    assert forall|idx: usize|
                        (idx as int) < (i as int + 1)
                            && bead_ready_spec(self.beads@, self.edges@, idx as int)
                        implies exists|m: int| 0 <= m < ready@.len() && (#[trigger] ready@[m]) == idx by {
                        assert((idx as int) < (i as int));
                    };
                }
            } else {
                proof {
                    assert forall|idx: usize|
                        (idx as int) < (i as int + 1)
                            && bead_ready_spec(self.beads@, self.edges@, idx as int)
                        implies exists|m: int| 0 <= m < ready@.len() && (#[trigger] ready@[m]) == idx by {
                        assert((idx as int) < (i as int));
                    };
                    assert forall|idx: usize|
                        (idx as int) < (i as int + 1)
                            && bead_blocked_spec(self.beads@, self.edges@, idx as int)
                        implies exists|m: int| 0 <= m < blocked@.len() && (#[trigger] blocked@[m]) == idx by {
                        assert((idx as int) < (i as int));
                    };
                }
            }
            i = i + 1;
        }
        proof {
            assert forall|a: int, b: int|
                0 <= a < ready@.len() && 0 <= b < blocked@.len()
                implies (#[trigger] ready@[a]) != (#[trigger] blocked@[b]) by {
                if ready@[a] == blocked@[b] {
                    lemma_open_ready_blocked_partition(
                        self.beads@,
                        self.edges@,
                        ready@[a] as int,
                    );
                }
            };
            assert forall|idx: usize|
                (idx as int) < self.beads@.len()
                    && (#[trigger] self.beads@[idx as int]).status == BeadStatus::Open
                implies (
                    (exists|m: int| 0 <= m < ready@.len() && (#[trigger] ready@[m]) == idx)
                    <==> !(exists|m: int| 0 <= m < blocked@.len() && (#[trigger] blocked@[m]) == idx)
                ) by {
                lemma_open_ready_blocked_partition(self.beads@, self.edges@, idx as int);
            };
        }
        (ready, blocked)
    }

    /// Compute full critical-path effective priorities across the entire DAG to fixed point
    /// by iterating `effective_priority_step`.
    ///
    /// Proves:
    /// - `eff.len() == self.beads.len()`.
    /// - Every `eff[i]` stays valid in `0..=4`.
    /// - Every `eff[i].0 <= self.beads[i].priority.0` (never less urgent).
    /// - Fixed-point critical-path inheritance: for EVERY edge `(child -> blocker)` in `self.edges`,
    ///   `eff[blocker].0 <= eff[child].0`.
    /// - Transitive upper bound: `eff[v].0 <= self.beads[u].priority.0` for EVERY `u` reaching `v`.
    /// - Exact witness attainment (rules out trivial all-zero solutions): for EVERY `v`,
    ///   there exists `u` reaching `v` (`u == v` or `u` transitively depends on `v`) such that
    ///   `eff[v] == self.beads[u].priority`.
    /// - Exact minimum / greatest lower bound: any `p` bounding `self.beads[u].priority.0` over
    ///   `{v} ∪ dependents*(v)` obeys `p <= eff[v].0`.
    /// - Least-change (maximal) fixed point: ANY valid priority-inheritance assignment `alt`
    ///   satisfies `alt[v].0 <= eff[v].0` for every node `v`.
    pub fn compute_effective_priorities(&self) -> (eff: Vec<BeadPriority>)
        requires
            self.inv(),
        ensures
            eff@.len() == self.beads@.len(),
            forall|i: int|
                0 <= i < eff@.len() ==> (#[trigger] eff@[i]).valid_spec(),
            forall|i: int|
                0 <= i < eff@.len() ==> (#[trigger] eff@[i]).0 <= self.beads@[i].priority.0,
            forall|k: int|
                0 <= k < self.edges@.len() ==> (
                    eff@[((#[trigger] self.edges@[k]).blocker_idx as int)].0
                        <= eff@[self.edges@[k].child_idx as int].0
                ),
            forall|u: int, v: int|
                0 <= u < self.beads@.len()
                    && 0 <= v < self.beads@.len()
                    && reaches_within_steps_spec(self.edges@, u, v, self.beads@.len() as nat) ==> (
                    (#[trigger] eff@[v]).0 <= (#[trigger] self.beads@[u]).priority.0
                ),
            forall|v: int|
                0 <= v < eff@.len() ==> has_bead_priority_ancestor_spec(
                    self.edges@,
                    self.beads@,
                    #[trigger] eff@[v],
                    self.beads@.len() as int,
                    v,
                ),
            forall|v: int, p: u8|
                0 <= v < eff@.len()
                    && (#[trigger] is_lower_bound_of_dependents_spec(
                        self.edges@,
                        self.beads@,
                        v,
                        p,
                    )) ==> p <= eff@[v].0,
            forall|alt: Seq<BeadPriority>, v: int|
                0 <= v < eff@.len()
                    && (#[trigger] is_valid_priority_assignment_spec(
                        self.beads@,
                        self.edges@,
                        alt,
                    )) ==> (#[trigger] alt[v]).0 <= eff@[v].0,
    {
        let n = self.beads.len();
        let mut eff: Vec<BeadPriority> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                self.inv(),
                n == self.beads.len(),
                0 <= i <= n,
                eff@.len() == i as int,
                forall|j: int|
                    0 <= j < (i as int) ==> (#[trigger] eff@[j]) == self.beads@[j].priority,
            decreases n - i,
        {
            eff.push(self.beads[i].priority);
            i = i + 1;
        }

        proof {
            assert forall|v: int|
                0 <= v < (n as int)
                implies has_bead_priority_ancestor_spec(
                    self.edges@,
                    self.beads@,
                    #[trigger] eff@[v],
                    n as int,
                    v,
                ) by {
                assert(reaches_within_steps_spec(self.edges@, v, v, 0));
                lemma_reaches_monotone(self.edges@, v, v, 0, n as nat);
                assert(eff@[v] == self.beads@[v].priority);
            };
        }

        let mut round: usize = 0;
        while round < n
            invariant
                self.inv(),
                n == self.beads.len(),
                0 <= round <= n,
                eff@.len() == n as int,
                forall|j: int|
                    0 <= j < (n as int) ==> (#[trigger] eff@[j]).valid_spec(),
                forall|j: int|
                    0 <= j < (n as int) ==> (#[trigger] eff@[j]).0 <= self.beads@[j].priority.0,
                forall|u: int, v: int|
                    0 <= u < (n as int)
                        && 0 <= v < (n as int)
                        && reaches_within_steps_spec(self.edges@, u, v, round as nat) ==> (
                        (#[trigger] eff@[v]).0 <= (#[trigger] self.beads@[u]).priority.0
                    ),
                forall|v: int|
                    0 <= v < (n as int) ==> has_bead_priority_ancestor_spec(
                        self.edges@,
                        self.beads@,
                        #[trigger] eff@[v],
                        n as int,
                        v,
                    ),
            decreases n - round,
        {
            let ghost prev_eff = eff@;
            let changed = effective_priority_step(&mut eff, self.edges.as_slice());
            if !changed {
                proof {
                    assert(is_valid_priority_assignment_spec(self.beads@, self.edges@, eff@));
                    assert forall|u: int, v: int|
                        0 <= u < (n as int)
                            && 0 <= v < (n as int)
                            && reaches_within_steps_spec(self.edges@, u, v, n as nat)
                        implies (#[trigger] eff@[v]).0 <= (#[trigger] self.beads@[u]).priority.0 by {
                        lemma_valid_priority_assignment_le_reaches(
                            self.beads@,
                            self.edges@,
                            eff@,
                            u,
                            v,
                            n as nat,
                        );
                    };
                    assert forall|v: int, p: u8|
                        0 <= v < (n as int)
                            && (#[trigger] is_lower_bound_of_dependents_spec(
                                self.edges@,
                                self.beads@,
                                v,
                                p,
                            ))
                        implies p <= eff@[v].0 by {
                        assert(has_bead_priority_ancestor_spec(
                            self.edges@,
                            self.beads@,
                            eff@[v],
                            n as int,
                            v,
                        ));
                        let u = choose|u: int|
                            0 <= u < (n as int)
                                && reaches_within_steps_spec(self.edges@, u, v, n as nat)
                                && eff@[v] == (#[trigger] self.beads@[u]).priority;
                        assert(p <= self.beads@[u].priority.0);
                    };
                    assert forall|alt: Seq<BeadPriority>, v: int|
                        0 <= v < (n as int)
                            && (#[trigger] is_valid_priority_assignment_spec(
                                self.beads@,
                                self.edges@,
                                alt,
                            ))
                        implies (#[trigger] alt[v]).0 <= eff@[v].0 by {
                        lemma_effective_priority_least_change_fixed_point(
                            self.beads@,
                            self.edges@,
                            eff@,
                            alt,
                        );
                    };
                }
                return eff;
            }
            proof {
                assert forall|u: int, v: int|
                    0 <= u < (n as int)
                        && 0 <= v < (n as int)
                        && reaches_within_steps_spec(self.edges@, u, v, (round + 1) as nat)
                    implies (#[trigger] eff@[v]).0 <= (#[trigger] self.beads@[u]).priority.0 by {
                    if reaches_within_steps_spec(self.edges@, u, v, round as nat) {
                        assert(prev_eff[v].0 <= self.beads@[u].priority.0);
                        assert(eff@[v].0 <= prev_eff[v].0);
                    } else {
                        let k = choose|k: int|
                            0 <= k < self.edges@.len()
                                && (self.edges@[k].blocker_idx as int) == v
                                && reaches_within_steps_spec(
                                    self.edges@,
                                    u,
                                    (#[trigger] self.edges@[k]).child_idx as int,
                                    round as nat,
                                );
                        let c = self.edges@[k].child_idx as int;
                        assert(0 <= c < (n as int));
                        assert(prev_eff[c].0 <= self.beads@[u].priority.0);
                        assert(eff@[v].0 <= prev_eff[c].0);
                    }
                };
                assert forall|v: int|
                    0 <= v < (n as int)
                    implies has_bead_priority_ancestor_spec(
                        self.edges@,
                        self.beads@,
                        #[trigger] eff@[v],
                        n as int,
                        v,
                    ) by {
                    assert(has_priority_ancestor_spec(
                        self.edges@,
                        prev_eff,
                        eff@[v],
                        n as int,
                        v,
                    ));
                    let w = choose|w: int|
                        0 <= w < (n as int)
                            && reaches_within_steps_spec(self.edges@, w, v, n as nat)
                            && eff@[v] == (#[trigger] prev_eff[w]);
                    assert(has_bead_priority_ancestor_spec(
                        self.edges@,
                        self.beads@,
                        prev_eff[w],
                        n as int,
                        w,
                    ));
                    let u = choose|u: int|
                        0 <= u < (n as int)
                            && reaches_within_steps_spec(self.edges@, u, w, n as nat)
                            && prev_eff[w] == (#[trigger] self.beads@[u]).priority;
                    lemma_reaches_trans_stabilized(
                        n as int,
                        self.edges@,
                        u,
                        w,
                        v,
                        n as nat,
                        n as nat,
                    );
                    assert(eff@[v] == self.beads@[u].priority);
                };
            }
            round = round + 1;
        }
        proof {
            assert forall|k: int|
                0 <= k < self.edges@.len()
                implies eff@[((#[trigger] self.edges@[k]).blocker_idx as int)].0
                    <= eff@[self.edges@[k].child_idx as int].0 by {
                let c = self.edges@[k].child_idx as int;
                let b = self.edges@[k].blocker_idx as int;
                assert(0 <= c < (n as int));
                assert(0 <= b < (n as int));
                assert(has_bead_priority_ancestor_spec(
                    self.edges@,
                    self.beads@,
                    eff@[c],
                    n as int,
                    c,
                ));
                let u = choose|u: int|
                    0 <= u < (n as int)
                        && reaches_within_steps_spec(self.edges@, u, c, n as nat)
                        && eff@[c] == (#[trigger] self.beads@[u]).priority;
                assert(reaches_within_steps_spec(self.edges@, u, b, (n + 1) as nat));
                lemma_reaches_stabilizes_at_n(n as int, self.edges@, u, b, (n + 1) as nat);
                assert(eff@[b].0 <= self.beads@[u].priority.0);
            };
            assert forall|v: int, p: u8|
                0 <= v < (n as int)
                    && (#[trigger] is_lower_bound_of_dependents_spec(
                        self.edges@,
                        self.beads@,
                        v,
                        p,
                    ))
                implies p <= eff@[v].0 by {
                assert(has_bead_priority_ancestor_spec(
                    self.edges@,
                    self.beads@,
                    eff@[v],
                    n as int,
                    v,
                ));
                let u = choose|u: int|
                    0 <= u < (n as int)
                        && reaches_within_steps_spec(self.edges@, u, v, n as nat)
                        && eff@[v] == (#[trigger] self.beads@[u]).priority;
                assert(p <= self.beads@[u].priority.0);
            };
            assert forall|alt: Seq<BeadPriority>, v: int|
                0 <= v < (n as int)
                    && (#[trigger] is_valid_priority_assignment_spec(
                        self.beads@,
                        self.edges@,
                        alt,
                    ))
                implies (#[trigger] alt[v]).0 <= eff@[v].0 by {
                lemma_effective_priority_least_change_fixed_point(
                    self.beads@,
                    self.edges@,
                    eff@,
                    alt,
                );
            };
        }
        eff
    }

    /// Verified Parent-Epic Completion Rollup predicate:
    /// returns `true` **iff** `epic_idx < self.beads.len()` and EVERY child bead with
    /// `parent_idx == Some(epic_idx)` has `status == BeadStatus::Closed`.
    pub fn is_epic_complete(&self, epic_idx: usize) -> (res: bool)
        ensures
            res == epic_complete_spec(self.beads@, epic_idx as int),
            (epic_idx as int) < self.beads@.len() ==> (
                res <==> forall|i: int|
                    0 <= i < self.beads@.len()
                        && (#[trigger] self.beads@[i]).parent_idx == Some(epic_idx)
                        ==> self.beads@[i].status == BeadStatus::Closed
            ),
    {
        if epic_idx >= self.beads.len() {
            return false;
        }
        let target = Some(epic_idx);
        let mut i: usize = 0;
        while i < self.beads.len()
            invariant
                epic_idx < self.beads.len(),
                target == Some(epic_idx),
                0 <= i <= self.beads.len(),
                forall|j: int|
                    0 <= j < (i as int) && (#[trigger] self.beads@[j]).parent_idx == Some(epic_idx)
                        ==> self.beads@[j].status == BeadStatus::Closed,
            decreases self.beads.len() - i,
        {
            if opt_usize_eq(self.beads[i].parent_idx, target)
                && self.beads[i].status != BeadStatus::Closed
            {
                assert(self.beads@[i as int].parent_idx == Some(epic_idx));
                assert(self.beads@[i as int].status != BeadStatus::Closed);
                return false;
            }
            i = i + 1;
        }
        true
    }

    /// Count `(closed_children, total_children)` for `epic_idx`.
    /// Proves `closed_children <= total_children` and
    /// `(epic_idx < self.beads.len() && closed_children == total_children) <==> is_epic_complete(epic_idx)`.
    pub fn epic_child_progress(&self, epic_idx: usize) -> (res: (usize, usize))
        ensures
            res.0 <= res.1,
            res.1 <= self.beads@.len(),
            ((epic_idx as int) < self.beads@.len() && res.0 == res.1)
                <==> epic_complete_spec(self.beads@, epic_idx as int),
    {
        if epic_idx >= self.beads.len() {
            return (0, 0);
        }
        let target = Some(epic_idx);
        let mut closed_count: usize = 0;
        let mut total_count: usize = 0;
        let mut i: usize = 0;
        while i < self.beads.len()
            invariant
                epic_idx < self.beads.len(),
                target == Some(epic_idx),
                0 <= i <= self.beads.len(),
                closed_count <= total_count,
                total_count <= i,
                (closed_count == total_count) <==> (
                    forall|j: int|
                        0 <= j < (i as int)
                            && (#[trigger] self.beads@[j]).parent_idx == Some(epic_idx)
                            ==> self.beads@[j].status == BeadStatus::Closed
                ),
            decreases self.beads.len() - i,
        {
            if opt_usize_eq(self.beads[i].parent_idx, target) {
                total_count = total_count + 1;
                if self.beads[i].status == BeadStatus::Closed {
                    closed_count = closed_count + 1;
                } else {
                    assert(self.beads@[i as int].parent_idx == Some(epic_idx));
                    assert(self.beads@[i as int].status != BeadStatus::Closed);
                }
            }
            i = i + 1;
        }
        (closed_count, total_count)
    }
}

} // verus!
