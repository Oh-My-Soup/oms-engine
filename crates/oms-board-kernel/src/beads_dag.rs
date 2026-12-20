use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::clock::{AgentId, BoardKernelError};

verus! {

/// Maximum valid `BeadPriority` value (`0..=4`, where `0` = P0 highest urgency and `4` = P4 lowest).
pub const MAX_BEAD_PRIORITY: u8 = 4;

/// Helper equality check on `Option<AgentId>` with exact spec correspondence.
pub fn opt_agent_eq(a: Option<AgentId>, b: Option<AgentId>) -> (res: bool)
    ensures
        res == (a == b),
{
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Lifecycle execution state of a `BeadRecord` in the `Beads` issue tracker.
#[derive(Debug, Clone, Copy)]
pub enum BeadStatus {
    /// Unblocked or blocked open work item eligible for ready-frontier evaluation.
    Open,
    /// Work item actively claimed and in progress by an assigned agent.
    InProgress,
    /// Completed work item; unblocks dependent child issues in the `Beads` DAG.
    Closed,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeadStatus {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeadStatus {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (BeadStatus::Open, BeadStatus::Open) => true,
            (BeadStatus::InProgress, BeadStatus::InProgress) => true,
            (BeadStatus::Closed, BeadStatus::Closed) => true,
            _ => false,
        }
    }
}

impl Eq for BeadStatus {}

/// Bounded issue priority (`0..=4`, `P0`..`P4`).
#[derive(Debug, Clone, Copy)]
pub struct BeadPriority(pub u8);

impl BeadPriority {
    /// Pure spec validity predicate: priority lies within `0..=4`.
    pub open spec fn valid_spec(self) -> bool {
        self.0 <= MAX_BEAD_PRIORITY
    }

    /// Checked constructor enforcing `raw <= 4`.
    pub fn new_checked(raw: u8) -> (res: Result<Self, BoardKernelError>)
        ensures
            (raw <= MAX_BEAD_PRIORITY) <==> res.is_ok(),
            raw <= MAX_BEAD_PRIORITY ==>
                res == Ok::<Self, BoardKernelError>(BeadPriority(raw)),
            raw > MAX_BEAD_PRIORITY ==>
                res == Err::<Self, BoardKernelError>(BoardKernelError::InvalidBeadPriority),
            res.is_ok() ==> res.unwrap().valid_spec(),
    {
        if raw <= MAX_BEAD_PRIORITY {
            Ok(BeadPriority(raw))
        } else {
            Err(BoardKernelError::InvalidBeadPriority)
        }
    }

    /// Runtime validity check (`0..=4`).
    pub const fn is_valid(self) -> (res: bool)
        ensures
            res == self.valid_spec(),
    {
        self.0 <= MAX_BEAD_PRIORITY
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeadPriority {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeadPriority {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.0 == other.0
    }
}

impl Eq for BeadPriority {}

/// Core `Beads` issue record tracked by the verified governance reducer.
#[derive(Debug, Clone, Copy)]
pub struct BeadRecord {
    pub id: u64,
    pub status: BeadStatus,
    pub priority: BeadPriority,
    pub assignee: Option<AgentId>,
}

impl BeadRecord {
    /// Structural invariant of a `BeadRecord` (`priority` within `0..=4`).
    pub open spec fn inv(&self) -> bool {
        self.priority.valid_spec()
    }

    /// Construct a new `BeadRecord`.
    pub const fn new(
        id: u64,
        status: BeadStatus,
        priority: BeadPriority,
        assignee: Option<AgentId>,
    ) -> (res: Self)
        ensures
            res == (BeadRecord { id, status, priority, assignee }),
    {
        BeadRecord {
            id,
            status,
            priority,
            assignee,
        }
    }

    /// Construct a fresh unassigned `Open` bead with validated priority.
    pub fn new_open(id: u64, priority: BeadPriority) -> (res: Result<Self, BoardKernelError>)
        ensures
            priority.valid_spec() <==> res.is_ok(),
            !priority.valid_spec() ==>
                res == Err::<Self, BoardKernelError>(BoardKernelError::InvalidBeadPriority),
            res.is_ok() ==> (
                res.unwrap().inv()
                && res.unwrap() == (BeadRecord {
                    id,
                    status: BeadStatus::Open,
                    priority,
                    assignee: None,
                })
            ),
    {
        if !priority.is_valid() {
            return Err(BoardKernelError::InvalidBeadPriority);
        }
        Ok(BeadRecord {
            id,
            status: BeadStatus::Open,
            priority,
            assignee: None,
        })
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for BeadRecord {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for BeadRecord {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.id == other.id
            && self.status == other.status
            && self.priority == other.priority
            && opt_agent_eq(self.assignee, other.assignee)
    }
}

impl Eq for BeadRecord {}

/// Directed blocking dependency edge in the `Beads` DAG:
/// `child_idx` depends on (is blocked by) `blocker_idx` until `beads[blocker_idx].status == Closed`.
#[derive(Debug, Clone, Copy)]
pub struct DepEdge {
    pub child_idx: usize,
    pub blocker_idx: usize,
}

impl DepEdge {
    pub const fn new(child_idx: usize, blocker_idx: usize) -> (res: Self)
        ensures
            res == (DepEdge { child_idx, blocker_idx }),
    {
        DepEdge {
            child_idx,
            blocker_idx,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for DepEdge {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for DepEdge {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.child_idx == other.child_idx && self.blocker_idx == other.blocker_idx
    }
}

impl Eq for DepEdge {}

// ============================================================================
// 1. Atomic Bead Claim Mutual Exclusion & Priority / Lifecycle Promotion
// ============================================================================

/// Pure specification of when `claimer` may atomically claim `bead`.
pub open spec fn can_claim_bead_spec(bead: BeadRecord, claimer: AgentId) -> bool {
    bead.status != BeadStatus::Closed
        && (bead.assignee.is_none() || bead.assignee == Some(claimer))
}

/// Verified atomic `claim = true` contention reducer (`BeadsRepository` claim mutual exclusion).
///
/// Proves **Claim Mutual Exclusion**:
/// - Succeeds (`Ok(())`) **iff** `bead.status != Closed && (bead.assignee.is_none() || bead.assignee == Some(claimer))`.
/// - On success, transitions `bead.status` to `BeadStatus::InProgress` and `bead.assignee` to `Some(claimer)`
///   while preserving `id` and `priority` (idempotent when re-invoked by the same `claimer`).
/// - Any concurrent foreign claimer `other != holder` fails closed with
///   `Err(BoardKernelError::AlreadyClaimed { holder })` leaving `bead` completely unchanged.
/// - Claiming a `Closed` bead fails closed with `Err(BoardKernelError::BeadClosed)` leaving `bead` unchanged.
pub fn atomic_claim_bead(
    bead: &mut BeadRecord,
    claimer: AgentId,
) -> (res: Result<(), BoardKernelError>)
    ensures
        res.is_ok() <==> (
            old(bead).status != BeadStatus::Closed
            && (old(bead).assignee.is_none() || old(bead).assignee == Some(claimer))
        ),
        res.is_ok() <==> can_claim_bead_spec(*old(bead), claimer),
        res.is_ok() ==> (
            res == Ok::<(), BoardKernelError>(())
            && final(bead).id == old(bead).id
            && final(bead).priority == old(bead).priority
            && final(bead).status == BeadStatus::InProgress
            && final(bead).assignee == Some(claimer)
        ),
        res.is_err() ==> *final(bead) == *old(bead),
        old(bead).status == BeadStatus::Closed ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::BeadClosed),
        (old(bead).status != BeadStatus::Closed
            && old(bead).assignee.is_some()
            && old(bead).assignee != Some(claimer)) ==> (
            res == Err::<(), BoardKernelError>(BoardKernelError::AlreadyClaimed {
                holder: old(bead).assignee.unwrap(),
            })
            && *final(bead) == *old(bead)
        ),
{
    if bead.status == BeadStatus::Closed {
        return Err(BoardKernelError::BeadClosed);
    }
    match bead.assignee {
        None => {
            bead.status = BeadStatus::InProgress;
            bead.assignee = Some(claimer);
            Ok(())
        }
        Some(holder) => {
            if holder == claimer {
                bead.status = BeadStatus::InProgress;
                bead.assignee = Some(claimer);
                Ok(())
            } else {
                Err(BoardKernelError::AlreadyClaimed { holder })
            }
        }
    }
}

/// Close a `BeadRecord` (`status = Closed`), unblocking dependent children in the `Beads` DAG.
pub fn close_bead(bead: &mut BeadRecord)
    ensures
        final(bead).id == old(bead).id,
        final(bead).priority == old(bead).priority,
        final(bead).assignee == old(bead).assignee,
        final(bead).status == BeadStatus::Closed,
{
    bead.status = BeadStatus::Closed;
}

/// Verified **Priority Promotion Soundness**: promote a blocking issue's priority so a high-urgency
/// (`P0`..`P4`, smaller numeric rank = higher urgency) child cannot remain starved behind a lower-urgency blocker.
///
/// Proves boundedness (`0..=4`), urgency monotonicity (`final <= old` and `final <= child`), and
/// preservation of `id`, `status`, and `assignee`.
pub fn promote_blocker_priority(
    child: &BeadRecord,
    blocker: &mut BeadRecord,
) -> (res: Result<BeadPriority, BoardKernelError>)
    ensures
        (child.priority.valid_spec() && old(blocker).priority.valid_spec()) <==> res.is_ok(),
        res.is_err() ==> (
            res == Err::<BeadPriority, BoardKernelError>(BoardKernelError::InvalidBeadPriority)
            && *final(blocker) == *old(blocker)
        ),
        res.is_ok() ==> (
            res.unwrap().valid_spec()
            && final(blocker).priority == res.unwrap()
            && final(blocker).priority.0 <= old(blocker).priority.0
            && final(blocker).priority.0 <= child.priority.0
            && (final(blocker).priority == old(blocker).priority
                || final(blocker).priority == child.priority)
            && final(blocker).id == old(blocker).id
            && final(blocker).status == old(blocker).status
            && final(blocker).assignee == old(blocker).assignee
        ),
{
    if !child.priority.is_valid() || !blocker.priority.is_valid() {
        return Err(BoardKernelError::InvalidBeadPriority);
    }
    let promoted = if child.priority.0 < blocker.priority.0 {
        child.priority
    } else {
        blocker.priority
    };
    blocker.priority = promoted;
    Ok(promoted)
}

// ============================================================================
// 2. Ready-Frontier Exactness & Ready Promotion Soundness
// ============================================================================

/// Pure specification of Ready-Frontier membership for `beads[idx]`:
/// `idx` is in bounds, `beads[idx].status == Open`, and every edge with `child_idx == idx`
/// points to an in-bounds `Closed` blocker.
pub open spec fn bead_ready_spec(
    beads: Seq<BeadRecord>,
    edges: Seq<DepEdge>,
    idx: int,
) -> bool {
    &&& 0 <= idx < beads.len()
    &&& beads[idx].status == BeadStatus::Open
    &&& forall|k: int|
        0 <= k < edges.len() && (#[trigger] edges[k]).child_idx as int == idx ==> (
            (edges[k].blocker_idx as int) < beads.len()
            && beads[edges[k].blocker_idx as int].status == BeadStatus::Closed
        )
}

/// Verified Ready-Frontier evaluator (`beads ready`).
///
/// Proves **Ready-Frontier Exactness**: returns `true` **iff**
/// `idx < beads.len() && beads[idx].status == Open && forall|k| 0 <= k < edges.len() && edges[k].child_idx == idx ==> (edges[k].blocker_idx < beads.len() && beads[edges[k].blocker_idx].status == Closed)`.
pub fn is_bead_ready(
    beads: &[BeadRecord],
    edges: &[DepEdge],
    idx: usize,
) -> (res: bool)
    ensures
        res <==> (
            (idx as int) < beads@.len()
            && beads@[idx as int].status == BeadStatus::Open
            && forall|k: int|
                0 <= k < edges@.len() && (#[trigger] edges@[k]).child_idx == idx ==> (
                    (edges@[k].blocker_idx as int) < beads@.len()
                    && beads@[edges@[k].blocker_idx as int].status == BeadStatus::Closed
                )
        ),
        res == bead_ready_spec(beads@, edges@, idx as int),
{
    if idx >= beads.len() {
        return false;
    }
    if beads[idx].status != BeadStatus::Open {
        return false;
    }
    let mut k: usize = 0;
    while k < edges.len()
        invariant
            idx < beads.len(),
            beads@[idx as int].status == BeadStatus::Open,
            0 <= k <= edges.len(),
            forall|j: int|
                0 <= j < (k as int) && (#[trigger] edges@[j]).child_idx == idx ==> (
                    (edges@[j].blocker_idx as int) < beads@.len()
                    && beads@[edges@[j].blocker_idx as int].status == BeadStatus::Closed
                ),
        decreases edges.len() - k,
    {
        let edge = edges[k];
        if edge.child_idx == idx {
            if edge.blocker_idx >= beads.len() {
                assert(edges@[k as int].child_idx == idx);
                assert((edges@[k as int].blocker_idx as int) >= beads@.len());
                return false;
            }
            if beads[edge.blocker_idx].status != BeadStatus::Closed {
                assert(edges@[k as int].child_idx == idx);
                assert(beads@[edges@[k as int].blocker_idx as int].status != BeadStatus::Closed);
                return false;
            }
        }
        k = k + 1;
    }
    true
}

/// Verified Ready-Frontier collector returning all ready bead indices in strictly increasing order.
///
/// Proves both **Soundness** (every returned index satisfies `bead_ready_spec`) and **Completeness**
/// (every index in `0..beads.len()` satisfying `bead_ready_spec` is included).
pub fn collect_ready_frontier(
    beads: &[BeadRecord],
    edges: &[DepEdge],
) -> (ready: Vec<usize>)
    ensures
        forall|m: int|
            0 <= m < ready@.len() ==> (
                ((#[trigger] ready@[m]) as int) < beads@.len()
                && bead_ready_spec(beads@, edges@, ready@[m] as int)
            ),
        forall|a: int, b: int|
            0 <= a < b < ready@.len() ==> (#[trigger] ready@[a]) < (#[trigger] ready@[b]),
        forall|idx: usize|
            (idx as int) < beads@.len() && bead_ready_spec(beads@, edges@, idx as int)
                ==> exists|m: int| 0 <= m < ready@.len() && (#[trigger] ready@[m]) == idx,
{
    let mut ready: Vec<usize> = Vec::new();
    let mut i: usize = 0;
    while i < beads.len()
        invariant
            0 <= i <= beads.len(),
            forall|m: int|
                0 <= m < ready@.len() ==> (
                    ((#[trigger] ready@[m]) as int) < (i as int)
                    && bead_ready_spec(beads@, edges@, ready@[m] as int)
                ),
            forall|a: int, b: int|
                0 <= a < b < ready@.len() ==> (#[trigger] ready@[a]) < (#[trigger] ready@[b]),
            forall|idx: usize|
                (idx as int) < (i as int) && bead_ready_spec(beads@, edges@, idx as int)
                    ==> exists|m: int| 0 <= m < ready@.len() && (#[trigger] ready@[m]) == idx,
        decreases beads.len() - i,
    {
        if is_bead_ready(beads, edges, i) {
            let ghost prev_ready = ready@;
            ready.push(i);
            proof {
                let new_len = ready@.len();
                assert(ready@[new_len - 1] == i);
                assert forall|idx: usize|
                    (idx as int) < (i as int + 1) && bead_ready_spec(beads@, edges@, idx as int)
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
            }
        } else {
            proof {
                assert forall|idx: usize|
                    (idx as int) < (i as int + 1) && bead_ready_spec(beads@, edges@, idx as int)
                    implies exists|m: int| 0 <= m < ready@.len() && (#[trigger] ready@[m]) == idx by {
                    assert((idx as int) < (i as int));
                };
            }
        }
        i = i + 1;
    }
    ready
}

/// Proof lemma (**Ready-Frontier Unblocking Promotion Soundness**):
/// 1. Any non-`Closed` blocker prevents `child_idx` from entering the ready frontier.
/// 2. Any claimed (`InProgress`) or `Closed` bead is strictly excluded from the ready frontier.
pub proof fn lemma_ready_frontier_promotion_soundness(
    beads: Seq<BeadRecord>,
    edges: Seq<DepEdge>,
    edge_idx: int,
)
    requires
        0 <= edge_idx < edges.len(),
        (edges[edge_idx].blocker_idx as int) < beads.len(),
        beads[edges[edge_idx].blocker_idx as int].status != BeadStatus::Closed,
    ensures
        !bead_ready_spec(beads, edges, edges[edge_idx].child_idx as int),
{
}

// ============================================================================
// 3. Topological & Bounded-Reachability DAG Acyclicity
// ============================================================================

/// Pure specification of a strict topological rank witness for a dependency DAG:
/// every edge `(child_idx -> blocker_idx)` has in-bounds endpoints `< num_nodes` and satisfies
/// `topo_rank[blocker_idx] < topo_rank[child_idx]`.
pub open spec fn strict_dag_order_spec(
    num_nodes: int,
    topo_rank: Seq<u64>,
    edges: Seq<DepEdge>,
) -> bool {
    &&& topo_rank.len() == num_nodes
    &&& forall|k: int|
        0 <= k < edges.len() ==> (
            ((#[trigger] edges[k]).child_idx as int) < num_nodes
            && (edges[k].blocker_idx as int) < num_nodes
            && topo_rank[edges[k].blocker_idx as int] < topo_rank[edges[k].child_idx as int]
        )
}

/// Pure specification of a dependency chain `[v_0, v_1, ..., v_m]` (`chain.len() >= 2`) in `edges`,
/// where each consecutive pair `(chain[s], chain[s + 1])` corresponds to an edge
/// `DepEdge { child_idx: chain[s], blocker_idx: chain[s + 1] }` in `edges`.
pub open spec fn is_dep_chain_spec(edges: Seq<DepEdge>, chain: Seq<usize>) -> bool {
    &&& chain.len() >= 2
    &&& forall|s: int|
        0 <= s < chain.len() - 1 ==> exists|k: int|
            0 <= k < edges.len()
                && (#[trigger] edges[k]).child_idx == (#[trigger] chain[s])
                && edges[k].blocker_idx == chain[s + 1]
}

/// Proof theorem: every edge set satisfying `strict_dag_order_spec` has **zero self-loops**
/// (`child_idx != blocker_idx`).
pub proof fn lemma_strict_dag_no_self_loops(
    num_nodes: int,
    topo_rank: Seq<u64>,
    edges: Seq<DepEdge>,
)
    requires
        strict_dag_order_spec(num_nodes, topo_rank, edges),
    ensures
        forall|k: int|
            0 <= k < edges.len() ==> (#[trigger] edges[k]).child_idx != edges[k].blocker_idx,
{
    assert forall|k: int| 0 <= k < edges.len()
        implies (#[trigger] edges[k]).child_idx != edges[k].blocker_idx by {
        assert(topo_rank[edges[k].blocker_idx as int] < topo_rank[edges[k].child_idx as int]);
    };
}

/// Proof theorem: every edge set satisfying `strict_dag_order_spec` has **zero 2-cycles**
/// (no pair of opposite edges `a -> b` and `b -> a` can coexist).
pub proof fn lemma_strict_dag_no_two_cycles(
    num_nodes: int,
    topo_rank: Seq<u64>,
    edges: Seq<DepEdge>,
    i: int,
    j: int,
)
    requires
        strict_dag_order_spec(num_nodes, topo_rank, edges),
        0 <= i < edges.len(),
        0 <= j < edges.len(),
    ensures
        !(edges[i].child_idx == edges[j].blocker_idx
            && edges[i].blocker_idx == edges[j].child_idx),
{
    assert(topo_rank[edges[i].blocker_idx as int] < topo_rank[edges[i].child_idx as int]);
    assert(topo_rank[edges[j].blocker_idx as int] < topo_rank[edges[j].child_idx as int]);
}

/// Inductive proof theorem: along **every** dependency chain `chain` (`chain.len() >= 2`) of
/// arbitrary length in an edge set satisfying `strict_dag_order_spec`, topological rank
/// strictly decreases (`topo_rank[chain.last()] < topo_rank[chain[0]]`).
pub proof fn lemma_dep_chain_strictly_decreasing_rank(
    num_nodes: int,
    topo_rank: Seq<u64>,
    edges: Seq<DepEdge>,
    chain: Seq<usize>,
)
    requires
        strict_dag_order_spec(num_nodes, topo_rank, edges),
        is_dep_chain_spec(edges, chain),
    ensures
        (chain[0] as int) < num_nodes,
        (chain[chain.len() - 1] as int) < num_nodes,
        topo_rank[chain[chain.len() - 1] as int] < topo_rank[chain[0] as int],
    decreases chain.len(),
{
    let last_step = chain.len() - 2;
    assert(0 <= last_step < chain.len() - 1);
    let _u = chain[last_step];
    let k = choose|k: int|
        0 <= k < edges.len()
            && (#[trigger] edges[k]).child_idx == chain[last_step]
            && edges[k].blocker_idx == chain[last_step + 1];
    assert((edges[k].child_idx as int) < num_nodes);
    assert((edges[k].blocker_idx as int) < num_nodes);
    assert(topo_rank[chain[chain.len() - 1] as int] < topo_rank[chain[chain.len() - 2] as int]);

    if chain.len() > 2 {
        let prefix = chain.subrange(0, chain.len() - 1);
        assert(prefix.len() == chain.len() - 1);
        assert(prefix.len() >= 2);
        assert forall|s: int| 0 <= s < prefix.len() - 1 implies exists|m: int|
            0 <= m < edges.len()
                && (#[trigger] edges[m]).child_idx == (#[trigger] prefix[s])
                && edges[m].blocker_idx == prefix[s + 1] by {
            assert(prefix[s] == chain[s]);
            assert(prefix[s + 1] == chain[s + 1]);
            let m = choose|m: int|
                0 <= m < edges.len()
                    && (#[trigger] edges[m]).child_idx == chain[s]
                    && edges[m].blocker_idx == chain[s + 1];
            assert(edges[m].child_idx == prefix[s] && edges[m].blocker_idx == prefix[s + 1]);
        };
        assert(is_dep_chain_spec(edges, prefix));
        lemma_dep_chain_strictly_decreasing_rank(num_nodes, topo_rank, edges, prefix);
        assert(prefix[0] == chain[0]);
        assert(prefix[prefix.len() - 1] == chain[chain.len() - 2]);
    }
}

/// Corollary (**Arbitrary-Length Cycle Impossibility**):
/// Under `strict_dag_order_spec`, NO dependency chain of ANY length `>= 2` can form a cycle
/// (`chain[chain.len() - 1] != chain[0]`).
pub proof fn lemma_strict_dag_no_cycles_any_length(
    num_nodes: int,
    topo_rank: Seq<u64>,
    edges: Seq<DepEdge>,
    chain: Seq<usize>,
)
    requires
        strict_dag_order_spec(num_nodes, topo_rank, edges),
        is_dep_chain_spec(edges, chain),
    ensures
        chain[chain.len() - 1] != chain[0],
{
    lemma_dep_chain_strictly_decreasing_rank(num_nodes, topo_rank, edges, chain);
}

/// Verified runtime validator for strict topological rank DAG ordering.
///
/// Proves `res == strict_dag_order_spec(num_nodes as int, topo_rank@, edges@)`.
pub fn validate_strict_dag_order(
    num_nodes: usize,
    topo_rank: &[u64],
    edges: &[DepEdge],
) -> (res: bool)
    ensures
        res == strict_dag_order_spec(num_nodes as int, topo_rank@, edges@),
{
    if topo_rank.len() != num_nodes {
        return false;
    }
    let mut k: usize = 0;
    while k < edges.len()
        invariant
            topo_rank@.len() == num_nodes as int,
            0 <= k <= edges.len(),
            forall|j: int|
                0 <= j < (k as int) ==> (
                    ((#[trigger] edges@[j]).child_idx as int) < (num_nodes as int)
                    && (edges@[j].blocker_idx as int) < (num_nodes as int)
                    && topo_rank@[edges@[j].blocker_idx as int]
                        < topo_rank@[edges@[j].child_idx as int]
                ),
        decreases edges.len() - k,
    {
        let e = edges[k];
        if e.child_idx >= num_nodes || e.blocker_idx >= num_nodes {
            assert((edges@[k as int].child_idx as int) >= (num_nodes as int)
                || (edges@[k as int].blocker_idx as int) >= (num_nodes as int));
            return false;
        }
        if topo_rank[e.blocker_idx] >= topo_rank[e.child_idx] {
            assert(topo_rank@[edges@[k as int].blocker_idx as int]
                >= topo_rank@[edges@[k as int].child_idx as int]);
            return false;
        }
        k = k + 1;
    }
    true
}

/// Verified dynamic edge-admission check preserving strict topological rank ordering.
///
/// Proves that whenever `Ok(())` is returned, `edges@.push(candidate)` satisfies
/// `strict_dag_order_spec(num_nodes as int, topo_rank@, edges@.push(candidate))` (ruling out
/// self-loops, 2-cycles, and cycles of arbitrary length).
pub fn can_add_edge_preserving_ranks(
    num_nodes: usize,
    topo_rank: &[u64],
    edges: &[DepEdge],
    candidate: DepEdge,
) -> (res: Result<(), BoardKernelError>)
    ensures
        res.is_ok() <==> (
            strict_dag_order_spec(num_nodes as int, topo_rank@, edges@)
            && (candidate.child_idx as int) < (num_nodes as int)
            && (candidate.blocker_idx as int) < (num_nodes as int)
            && topo_rank@[candidate.blocker_idx as int] < topo_rank@[candidate.child_idx as int]
        ),
        res.is_ok() ==> (
            res == Ok::<(), BoardKernelError>(())
            && strict_dag_order_spec(num_nodes as int, topo_rank@, edges@.push(candidate))
            && candidate.child_idx != candidate.blocker_idx
        ),
        (topo_rank@.len() != (num_nodes as int)) ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::InvalidDagIndex),
        (strict_dag_order_spec(num_nodes as int, topo_rank@, edges@)
            && ((candidate.child_idx as int) >= (num_nodes as int)
                || (candidate.blocker_idx as int) >= (num_nodes as int))) ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::InvalidDagIndex),
        (strict_dag_order_spec(num_nodes as int, topo_rank@, edges@)
            && (candidate.child_idx as int) < (num_nodes as int)
            && (candidate.blocker_idx as int) < (num_nodes as int)
            && topo_rank@[candidate.blocker_idx as int] >= topo_rank@[candidate.child_idx as int]) ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected),
{
    if topo_rank.len() != num_nodes {
        return Err(BoardKernelError::InvalidDagIndex);
    }
    if !validate_strict_dag_order(num_nodes, topo_rank, edges) {
        return Err(BoardKernelError::DependencyCycleDetected);
    }
    if candidate.child_idx >= num_nodes || candidate.blocker_idx >= num_nodes {
        return Err(BoardKernelError::InvalidDagIndex);
    }
    if topo_rank[candidate.blocker_idx] >= topo_rank[candidate.child_idx] {
        return Err(BoardKernelError::DependencyCycleDetected);
    }
    proof {
        let extended = edges@.push(candidate);
        assert forall|k: int| 0 <= k < extended.len() implies (
            ((#[trigger] extended[k]).child_idx as int) < (num_nodes as int)
            && (extended[k].blocker_idx as int) < (num_nodes as int)
            && topo_rank@[extended[k].blocker_idx as int] < topo_rank@[extended[k].child_idx as int]
        ) by {
            if k < edges@.len() {
                assert(extended[k] == edges@[k]);
            } else {
                assert(extended[k] == candidate);
            }
        };
    }
    Ok(())
}

/// Verified mutating DAG edge-admission reducer preserving `strict_dag_order_spec`.
pub fn admit_dep_edge_preserving_ranks(
    num_nodes: usize,
    topo_rank: &[u64],
    edges: &mut Vec<DepEdge>,
    candidate: DepEdge,
) -> (res: Result<(), BoardKernelError>)
    requires
        strict_dag_order_spec(num_nodes as int, topo_rank@, old(edges)@),
    ensures
        strict_dag_order_spec(num_nodes as int, topo_rank@, final(edges)@),
        res.is_ok() <==> (
            (candidate.child_idx as int) < (num_nodes as int)
            && (candidate.blocker_idx as int) < (num_nodes as int)
            && topo_rank@[candidate.blocker_idx as int] < topo_rank@[candidate.child_idx as int]
        ),
        res.is_ok() ==> (
            res == Ok::<(), BoardKernelError>(())
            && final(edges)@ == old(edges)@.push(candidate)
        ),
        res.is_err() ==> final(edges)@ == old(edges)@,
{
    match can_add_edge_preserving_ranks(num_nodes, topo_rank, edges.as_slice(), candidate) {
        Ok(()) => {
            edges.push(candidate);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

// ============================================================================
// 4. Bounded Multi-Hop Reachability & Cycle Detection (Rank-Free Check)
// ============================================================================

/// Pure specification of `<= steps`-hop directed dependency reachability from `start` to `v`
/// over in-bounds vertices `0..num_nodes`.
pub open spec fn reaches_within_steps_spec(
    num_nodes: int,
    edges: Seq<DepEdge>,
    start: int,
    v: int,
    steps: nat,
) -> bool
    decreases steps,
{
    if steps == 0 {
        0 <= start < num_nodes && v == start
    } else {
        reaches_within_steps_spec(num_nodes, edges, start, v, (steps - 1) as nat)
            || exists|k: int|
                0 <= k < edges.len()
                    && ((#[trigger] edges[k]).child_idx as int) < num_nodes
                    && (edges[k].blocker_idx as int) < num_nodes
                    && (edges[k].blocker_idx as int) == v
                    && reaches_within_steps_spec(
                        num_nodes,
                        edges,
                        start,
                        edges[k].child_idx as int,
                        (steps - 1) as nat,
                    )
    }
}

/// Proof helper: out-of-bounds `start` or `v` is never reachable under `reaches_within_steps_spec`.
pub proof fn lemma_reaches_within_steps_bounds(
    num_nodes: int,
    edges: Seq<DepEdge>,
    start: int,
    v: int,
    steps: nat,
)
    ensures
        reaches_within_steps_spec(num_nodes, edges, start, v, steps)
            ==> (0 <= start < num_nodes && 0 <= v < num_nodes),
    decreases steps,
{
    if steps > 0 {
        lemma_reaches_within_steps_bounds(num_nodes, edges, start, v, (steps - 1) as nat);
        if reaches_within_steps_spec(num_nodes, edges, start, v, steps)
            && !reaches_within_steps_spec(num_nodes, edges, start, v, (steps - 1) as nat)
        {
            let k = choose|k: int|
                0 <= k < edges.len()
                    && ((#[trigger] edges[k]).child_idx as int) < num_nodes
                    && (edges[k].blocker_idx as int) < num_nodes
                    && (edges[k].blocker_idx as int) == v
                    && reaches_within_steps_spec(
                        num_nodes,
                        edges,
                        start,
                        edges[k].child_idx as int,
                        (steps - 1) as nat,
                    );
            lemma_reaches_within_steps_bounds(
                num_nodes,
                edges,
                start,
                edges[k].child_idx as int,
                (steps - 1) as nat,
            );
        }
    }
}

/// Proof helper: `reaches_within_steps_spec` is monotone in the hop budget (`s1 <= s2`).
pub proof fn lemma_reaches_within_steps_monotone(
    num_nodes: int,
    edges: Seq<DepEdge>,
    start: int,
    v: int,
    s1: nat,
    s2: nat,
)
    requires
        s1 <= s2,
        reaches_within_steps_spec(num_nodes, edges, start, v, s1),
    ensures
        reaches_within_steps_spec(num_nodes, edges, start, v, s2),
    decreases s2 - s1,
{
    if s1 < s2 {
        lemma_reaches_within_steps_monotone(
            num_nodes,
            edges,
            start,
            v,
            s1,
            (s2 - 1) as nat,
        );
    }
}

/// Proof theorem (**Bounded Reachability Completeness for Chains**):
/// Every in-bounds dependency chain `chain` (`chain.len() >= 2`) from `chain[0]` to
/// `chain[chain.len() - 1]` is witnessed by `reaches_within_steps_spec` within
/// `chain.len() - 1` steps (and therefore within any budget `max_steps >= chain.len() - 1`).
pub proof fn lemma_dep_chain_implies_bounded_reachability(
    num_nodes: int,
    edges: Seq<DepEdge>,
    chain: Seq<usize>,
    max_steps: nat,
)
    requires
        is_dep_chain_spec(edges, chain),
        forall|s: int| 0 <= s < chain.len() ==> ((#[trigger] chain[s]) as int) < num_nodes,
        (chain.len() - 1) <= (max_steps as int),
    ensures
        reaches_within_steps_spec(
            num_nodes,
            edges,
            chain[0] as int,
            chain[chain.len() - 1] as int,
            max_steps,
        ),
    decreases chain.len(),
{
    let hops = (chain.len() - 1) as nat;
    let last_step = chain.len() - 2;
    assert(0 <= last_step < chain.len() - 1);
    let _u = chain[last_step];
    let k = choose|k: int|
        0 <= k < edges.len()
            && (#[trigger] edges[k]).child_idx == chain[last_step]
            && edges[k].blocker_idx == chain[last_step + 1];
    assert((chain[0] as int) < num_nodes);
    assert((chain[last_step] as int) < num_nodes);
    assert((chain[last_step + 1] as int) < num_nodes);

    if chain.len() == 2 {
        assert(reaches_within_steps_spec(
            num_nodes,
            edges,
            chain[0] as int,
            chain[0] as int,
            0,
        ));
        assert((edges[k].child_idx as int) < num_nodes);
        assert((edges[k].blocker_idx as int) < num_nodes);
        assert((edges[k].blocker_idx as int) == (chain[1] as int));
        assert(reaches_within_steps_spec(
            num_nodes,
            edges,
            chain[0] as int,
            edges[k].child_idx as int,
            0,
        ));
        assert(reaches_within_steps_spec(
            num_nodes,
            edges,
            chain[0] as int,
            chain[1] as int,
            1,
        ));
    } else {
        let prefix = chain.subrange(0, chain.len() - 1);
        assert(prefix.len() == chain.len() - 1);
        assert forall|s: int| 0 <= s < prefix.len() implies ((#[trigger] prefix[s]) as int) < num_nodes by {
            assert(prefix[s] == chain[s]);
        };
        assert forall|s: int| 0 <= s < prefix.len() - 1 implies exists|m: int|
            0 <= m < edges.len()
                && (#[trigger] edges[m]).child_idx == (#[trigger] prefix[s])
                && edges[m].blocker_idx == prefix[s + 1] by {
            assert(prefix[s] == chain[s]);
            assert(prefix[s + 1] == chain[s + 1]);
            let m = choose|m: int|
                0 <= m < edges.len()
                    && (#[trigger] edges[m]).child_idx == chain[s]
                    && edges[m].blocker_idx == chain[s + 1];
            assert(edges[m].child_idx == prefix[s] && edges[m].blocker_idx == prefix[s + 1]);
        };
        lemma_dep_chain_implies_bounded_reachability(
            num_nodes,
            edges,
            prefix,
            (hops - 1) as nat,
        );
        assert(prefix[0] == chain[0]);
        assert(prefix[prefix.len() - 1] == chain[last_step]);
        assert(reaches_within_steps_spec(
            num_nodes,
            edges,
            chain[0] as int,
            edges[k].child_idx as int,
            (hops - 1) as nat,
        ));
        assert(reaches_within_steps_spec(
            num_nodes,
            edges,
            chain[0] as int,
            chain[chain.len() - 1] as int,
            hops,
        ));
    }
    lemma_reaches_within_steps_monotone(
        num_nodes,
        edges,
        chain[0] as int,
        chain[chain.len() - 1] as int,
        hops,
        max_steps,
    );
}

/// Verified bounded multi-hop reachability check (`start ->* target` in `<= max_steps` hops).
///
/// Proves exact equivalence:
/// `res == reaches_within_steps_spec(num_nodes as int, edges@, start as int, target as int, max_steps as nat)`.
pub fn is_reachable_within_steps(
    num_nodes: usize,
    edges: &[DepEdge],
    start: usize,
    target: usize,
    max_steps: usize,
) -> (res: bool)
    ensures
        res == reaches_within_steps_spec(
            num_nodes as int,
            edges@,
            start as int,
            target as int,
            max_steps as nat,
        ),
{
    if start >= num_nodes || target >= num_nodes {
        proof {
            lemma_reaches_within_steps_bounds(
                num_nodes as int,
                edges@,
                start as int,
                target as int,
                max_steps as nat,
            );
        }
        return false;
    }

    let mut reach: Vec<bool> = Vec::new();
    let mut v0: usize = 0;
    while v0 < num_nodes
        invariant
            start < num_nodes,
            0 <= v0 <= num_nodes,
            reach@.len() == v0 as int,
            forall|u: int|
                0 <= u < (v0 as int) ==> (#[trigger] reach@[u])
                    == reaches_within_steps_spec(
                        num_nodes as int,
                        edges@,
                        start as int,
                        u,
                        0,
                    ),
        decreases num_nodes - v0,
    {
        reach.push(v0 == start);
        v0 = v0 + 1;
    }

    let mut step: usize = 0;
    while step < max_steps
        invariant
            start < num_nodes,
            target < num_nodes,
            0 <= step <= max_steps,
            reach@.len() == num_nodes as int,
            forall|u: int|
                0 <= u < (num_nodes as int) ==> (#[trigger] reach@[u])
                    == reaches_within_steps_spec(
                        num_nodes as int,
                        edges@,
                        start as int,
                        u,
                        step as nat,
                    ),
        decreases max_steps - step,
    {
        let mut next_reach: Vec<bool> = Vec::new();
        let mut v: usize = 0;
        while v < num_nodes
            invariant
                start < num_nodes,
                0 <= step < max_steps,
                0 <= v <= num_nodes,
                reach@.len() == num_nodes as int,
                next_reach@.len() == v as int,
                forall|u: int|
                    0 <= u < (num_nodes as int) ==> (#[trigger] reach@[u])
                        == reaches_within_steps_spec(
                            num_nodes as int,
                            edges@,
                            start as int,
                            u,
                            step as nat,
                        ),
                forall|u: int|
                    0 <= u < (v as int) ==> (#[trigger] next_reach@[u])
                        == reaches_within_steps_spec(
                            num_nodes as int,
                            edges@,
                            start as int,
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
                                == reaches_within_steps_spec(
                                    num_nodes as int,
                                    edges@,
                                    start as int,
                                    u,
                                    step as nat,
                                ),
                        rv <==> exists|j: int|
                            0 <= j < (k as int)
                                && ((#[trigger] edges@[j]).child_idx as int) < (num_nodes as int)
                                && (edges@[j].blocker_idx as int) < (num_nodes as int)
                                && (edges@[j].blocker_idx as int) == (v as int)
                                && reaches_within_steps_spec(
                                    num_nodes as int,
                                    edges@,
                                    start as int,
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
                        assert(reaches_within_steps_spec(
                            num_nodes as int,
                            edges@,
                            start as int,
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
    reach[target]
}

/// Verified rank-free bounded-reachability cycle guard for `candidate = (child_idx -> blocker_idx)`.
///
/// Rejects fail-closed with `Err(DependencyCycleDetected)` iff `blocker_idx` already reaches
/// `child_idx` within `<= num_nodes` hops (immediately rejecting self-loops `child_idx == blocker_idx`,
/// 2-cycles, and every elementary dependency cycle on `0..num_nodes`).
pub fn can_add_edge_bounded_acyclic(
    num_nodes: usize,
    edges: &[DepEdge],
    candidate: DepEdge,
) -> (res: Result<(), BoardKernelError>)
    ensures
        ((candidate.child_idx as int) >= (num_nodes as int)
            || (candidate.blocker_idx as int) >= (num_nodes as int)) ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::InvalidDagIndex),
        ((candidate.child_idx as int) < (num_nodes as int)
            && candidate.child_idx == candidate.blocker_idx) ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected),
        ((candidate.child_idx as int) < (num_nodes as int)
            && (candidate.blocker_idx as int) < (num_nodes as int)
            && reaches_within_steps_spec(
                num_nodes as int,
                edges@,
                candidate.blocker_idx as int,
                candidate.child_idx as int,
                num_nodes as nat,
            )) ==>
            res == Err::<(), BoardKernelError>(BoardKernelError::DependencyCycleDetected),
        res.is_ok() <==> (
            (candidate.child_idx as int) < (num_nodes as int)
            && (candidate.blocker_idx as int) < (num_nodes as int)
            && !reaches_within_steps_spec(
                num_nodes as int,
                edges@,
                candidate.blocker_idx as int,
                candidate.child_idx as int,
                num_nodes as nat,
            )
        ),
        res.is_ok() ==> res == Ok::<(), BoardKernelError>(()),
{
    if candidate.child_idx >= num_nodes || candidate.blocker_idx >= num_nodes {
        return Err(BoardKernelError::InvalidDagIndex);
    }
    if is_reachable_within_steps(
        num_nodes,
        edges,
        candidate.blocker_idx,
        candidate.child_idx,
        num_nodes,
    ) {
        return Err(BoardKernelError::DependencyCycleDetected);
    }
    proof {
        if candidate.child_idx == candidate.blocker_idx {
            assert(reaches_within_steps_spec(
                num_nodes as int,
                edges@,
                candidate.blocker_idx as int,
                candidate.child_idx as int,
                0,
            ));
            lemma_reaches_within_steps_monotone(
                num_nodes as int,
                edges@,
                candidate.blocker_idx as int,
                candidate.child_idx as int,
                0,
                num_nodes as nat,
            );
            assert(false);
        }
    }
    Ok(())
}

} // verus!
