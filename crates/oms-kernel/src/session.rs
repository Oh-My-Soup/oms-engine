use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::{
    ids::{BranchId, Digest256, KernelError, LeaseEpoch, Revision, WriterId},
    invariants::KernelMachine,
};

verus! {

/// Classification of an entry in the append-only Canonical Transcript arena.
#[derive(Debug, Clone, Copy)]
pub enum EntryKind {
    Root,
    UserTurn,
    AssistantTurn,
    ToolExchange,
    InjectionReceipt,
    CompactionEpoch,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for EntryKind {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for EntryKind {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (EntryKind::Root, EntryKind::Root) => true,
            (EntryKind::UserTurn, EntryKind::UserTurn) => true,
            (EntryKind::AssistantTurn, EntryKind::AssistantTurn) => true,
            (EntryKind::ToolExchange, EntryKind::ToolExchange) => true,
            (EntryKind::InjectionReceipt, EntryKind::InjectionReceipt) => true,
            (EntryKind::CompactionEpoch, EntryKind::CompactionEpoch) => true,
            _ => false,
        }
    }
}

impl Eq for EntryKind {}

/// Session move-protocol state (RFC-0001 §4.4 Slot 4).
#[derive(Debug, Clone, Copy)]
pub enum MoveState {
    /// Normal active session; mutations permitted under valid lease and CAS revision.
    Active,
    /// Two-phase move in preparation; mutations blocked.
    PreparingMove,
    /// Session moved out to another storage authority; mutations permanently blocked here.
    MovedOut,
}

impl MoveState {
    pub open spec fn permits_mutation_spec(self) -> bool {
        self == MoveState::Active
    }

    pub fn permits_mutation(self) -> (res: bool)
        ensures
            res == self.permits_mutation_spec(),
    {
        match self {
            MoveState::Active => true,
            MoveState::PreparingMove | MoveState::MovedOut => false,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for MoveState {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for MoveState {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (MoveState::Active, MoveState::Active) => true,
            (MoveState::PreparingMove, MoveState::PreparingMove) => true,
            (MoveState::MovedOut, MoveState::MovedOut) => true,
            _ => false,
        }
    }
}

impl Eq for MoveState {}

/// Authoritative session lease state held by storage/coordinator.
#[derive(Debug, Clone, Copy)]
pub struct LeaseState {
    pub holder: WriterId,
    pub epoch: LeaseEpoch,
    pub is_valid: bool,
}

/// Expected fencing CAS parameters supplied by a writer attempting a mutation.
#[derive(Debug, Clone, Copy)]
pub struct FencedWriteGuard {
    pub expected_rev: Revision,
    pub writer_id: WriterId,
    pub expected_epoch: LeaseEpoch,
}

/// Exact RFC-0001 §3.2 / §4.4 transactional fencing CAS predicate:
/// `observed_rev == expected_rev && lease.holder == writer_id && lease.epoch == expected_epoch && lease.is_valid && move_state.permits_mutation()`.
pub open spec fn fenced_cas_admitted_spec(
    observed_rev: Revision,
    lease: LeaseState,
    move_state: MoveState,
    guard: FencedWriteGuard,
) -> bool {
    observed_rev == guard.expected_rev
        && lease.holder == guard.writer_id
        && lease.epoch == guard.expected_epoch
        && lease.is_valid
        && move_state.permits_mutation_spec()
}

/// Evaluates transactional fencing CAS and computes the checked non-wrapping next revision.
pub fn check_fenced_cas(
    observed_rev: Revision,
    lease: &LeaseState,
    move_state: MoveState,
    guard: &FencedWriteGuard,
) -> (res: Result<Revision, KernelError>)
    ensures
        res.is_ok() <==> (
            fenced_cas_admitted_spec(observed_rev, *lease, move_state, *guard)
            && observed_rev.0 < u64::MAX
        ),
        res.is_ok() ==> res == Ok::<Revision, KernelError>(Revision((observed_rev.0 + 1) as u64)),
        !move_state.permits_mutation_spec() ==>
            res == Err::<Revision, KernelError>(KernelError::SessionMoveBlocksMutation),
        (move_state.permits_mutation_spec()
            && (!lease.is_valid || lease.holder != guard.writer_id || lease.epoch != guard.expected_epoch)) ==>
            res == Err::<Revision, KernelError>(KernelError::StaleLeaseFence),
        (move_state.permits_mutation_spec()
            && lease.is_valid
            && lease.holder == guard.writer_id
            && lease.epoch == guard.expected_epoch
            && observed_rev != guard.expected_rev) ==>
            res == Err::<Revision, KernelError>(KernelError::RevisionMismatch),
        (fenced_cas_admitted_spec(observed_rev, *lease, move_state, *guard)
            && observed_rev.0 == u64::MAX) ==>
            res == Err::<Revision, KernelError>(KernelError::IdExhausted),
{
    if !move_state.permits_mutation() {
        return Err(KernelError::SessionMoveBlocksMutation);
    }
    if !lease.is_valid || lease.holder != guard.writer_id || lease.epoch != guard.expected_epoch {
        return Err(KernelError::StaleLeaseFence);
    }
    if observed_rev != guard.expected_rev {
        return Err(KernelError::RevisionMismatch);
    }
    observed_rev.checked_next()
}

/// Immutable entry inside the append-only indexed arena DAG.
#[derive(Debug, Clone, Copy)]
pub struct ArenaEntry {
    pub idx: usize,
    pub parent: Option<usize>,
    pub branch_id: BranchId,
    pub kind: EntryKind,
    pub payload_digest: Digest256,
    pub token_cost: u64,
    /// Non-zero groups contiguous entries belonging to an atomic exchange that compaction may NOT split.
    pub exchange_group_id: u64,
    /// Protected spans/attachments (e.g., pinned system instructions / signed blocks) preserved by compaction.
    pub protected: bool,
}

/// Parent edge in the arena DAG (`parent < child`).
pub open spec fn arena_parent_edge(entries: Seq<ArenaEntry>, child: int, parent: int) -> bool {
    0 <= child < entries.len()
        && 0 <= parent < child
        && entries[child].parent == Some(parent as usize)
}

/// Valid directed parent-pointer path of length >= 1 in the arena.
pub open spec fn is_valid_parent_path(entries: Seq<ArenaEntry>, path: Seq<int>) -> bool {
    path.len() >= 2
        && forall|k: int| 0 <= k < path.len() - 1 ==>
            arena_parent_edge(entries, #[trigger] path[k], path[k + 1])
}

/// Acyclicity proof by strictly decreasing index:
/// Every valid parent-pointer path satisfies `path.last() < path[0]`, hence `path.last() != path[0]`.
pub proof fn lemma_arena_acyclic(entries: Seq<ArenaEntry>, path: Seq<int>)
    requires
        is_valid_parent_path(entries, path),
    ensures
        path[path.len() - 1] < path[0],
        path[path.len() - 1] != path[0],
    decreases path.len(),
{
    if path.len() == 2 {
        assert(arena_parent_edge(entries, path[0], path[1]));
    } else {
        let prefix = path.subrange(0, path.len() - 1);
        assert forall|k: int| 0 <= k < prefix.len() - 1 implies
            arena_parent_edge(entries, #[trigger] prefix[k], prefix[k + 1])
        by {
            assert(prefix[k] == path[k]);
            assert(prefix[k + 1] == path[k + 1]);
        };
        lemma_arena_acyclic(entries, prefix);
        assert(arena_parent_edge(entries, path[path.len() - 2], path[path.len() - 1]));
    }
}

/// Append-only indexed arena DAG representing a session's Canonical Transcript history.
///
/// Guarantees:
/// - Every entry `i` has `entries[i].idx == i`.
/// - Every non-root entry `i` with `parent == Some(p)` satisfies `p < i` (DAG acyclicity!).
/// - Every fenced append checks `check_fenced_cas` and increments `revision` monotonically.
#[derive(Clone)]
pub struct SessionArena {
    entries: Vec<ArenaEntry>,
    revision: Revision,
}

impl SessionArena {
    pub closed spec fn entries_view(&self) -> Seq<ArenaEntry> {
        self.entries@
    }

    pub closed spec fn revision_spec(&self) -> Revision {
        self.revision
    }

    pub open spec fn well_formed(&self) -> bool {
        forall|i: int| 0 <= i < self.entries_view().len() ==> {
            let e = #[trigger] self.entries_view()[i];
            &&& e.idx == i
            &&& match e.parent {
                None => true,
                Some(p) => (p as int) < i,
            }
        }
    }

    /// Creates a new empty `SessionArena` at `initial_revision` (typically `Revision(0)`).
    pub fn new(initial_revision: Revision) -> (res: Self)
        ensures
            res.well_formed(),
            res.entries_view().len() == 0,
            res.revision_spec() == initial_revision,
    {
        SessionArena {
            entries: Vec::new(),
            revision: initial_revision,
        }
    }

    pub fn len(&self) -> (res: usize)
        ensures
            res == self.entries_view().len(),
    {
        self.entries.len()
    }

    pub fn is_empty(&self) -> (res: bool)
        ensures
            res == (self.entries_view().len() == 0),
    {
        self.entries.len() == 0
    }

    pub fn revision(&self) -> (res: Revision)
        ensures
            res == self.revision_spec(),
    {
        self.revision
    }

    pub fn entries(&self) -> (res: &[ArenaEntry])
        ensures
            res@ == self.entries_view(),
    {
        self.entries.as_slice()
    }

    /// Fenced transactional append into the arena DAG.
    ///
    /// Succeeds iff `check_fenced_cas` succeeds AND `parent` is either `None` or `Some(p)` with `p < len`.
    pub fn append_fenced(
        &mut self,
        parent: Option<usize>,
        branch_id: BranchId,
        kind: EntryKind,
        payload_digest: Digest256,
        token_cost: u64,
        exchange_group_id: u64,
        protected: bool,
        lease: &LeaseState,
        move_state: MoveState,
        guard: &FencedWriteGuard,
    ) -> (res: Result<usize, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            (fenced_cas_admitted_spec(old(self).revision_spec(), *lease, move_state, *guard)
                && old(self).revision_spec().0 < u64::MAX
                && match parent {
                    None => true,
                    Some(p) => (p as int) < old(self).entries_view().len(),
                }) ==> res.is_ok(),
            res.is_ok() ==> {
                let idx = res.unwrap();
                &&& fenced_cas_admitted_spec(old(self).revision_spec(), *lease, move_state, *guard)
                &&& idx == old(self).entries_view().len()
                &&& final(self).entries_view().len() == old(self).entries_view().len() + 1
                &&& final(self).revision_spec() == Revision((old(self).revision_spec().0 + 1) as u64)
                &&& final(self).entries_view()[idx as int].idx == idx
                &&& final(self).entries_view()[idx as int].parent == parent
                &&& match parent {
                    None => true,
                    Some(p) => (p as int) < (idx as int),
                }
                &&& forall|i: int| 0 <= i < old(self).entries_view().len() ==>
                    final(self).entries_view()[i] == old(self).entries_view()[i]
            },
            res.is_ok() ==> final(self).entries_view() == old(self).entries_view().push(ArenaEntry {
                idx: res.unwrap(),
                parent,
                branch_id,
                kind,
                payload_digest,
                token_cost,
                exchange_group_id,
                protected,
            }),
            res.is_err() ==> (
                final(self).entries_view() == old(self).entries_view()
                && final(self).revision_spec() == old(self).revision_spec()
            ),
    {
        let next_rev = match check_fenced_cas(self.revision, lease, move_state, guard) {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
        let new_idx = self.entries.len();
        if let Some(p) = parent {
            if p >= new_idx {
                return Err(KernelError::InvalidParentIndex);
            }
        }
        let entry = ArenaEntry {
            idx: new_idx,
            parent,
            branch_id,
            kind,
            payload_digest,
            token_cost,
            exchange_group_id,
            protected,
        };
        self.entries.push(entry);
        self.revision = next_rev;
        Ok(new_idx)
    }

    proof fn lemma_reversed_walk_valid(
        entries: Seq<ArenaEntry>,
        rev: Seq<usize>,
        branch: Seq<usize>,
        tip: usize,
    )
        requires
            rev.len() > 0,
            branch.len() == rev.len(),
            rev[0] == tip,
            forall|k: int| 0 <= k < rev.len() ==> (#[trigger] rev[k] as int) < entries.len(),
            entries[rev[rev.len() - 1] as int].parent.is_none(),
            forall|k: int| #![trigger rev[k]]
                0 <= k < rev.len() - 1 ==> {
                    &&& rev[k + 1] < rev[k]
                    &&& entries[rev[k] as int].parent == Some(rev[k + 1])
                },
            forall|k: int| #![trigger branch[k]]
                0 <= k < branch.len() ==> branch[k] == rev[rev.len() - 1 - k],
        ensures
            branch_chain_valid_spec(entries, branch, tip),
    {
        let n = rev.len();
        assert(branch[0] == rev[n - 1]);
        assert(branch[n - 1] == rev[0]);
        assert forall|k: int| 0 <= k < n implies (#[trigger] branch[k] as int) < entries.len() by {
            let r = n - 1 - k;
            assert(0 <= r < n);
            assert(branch[k] == rev[r]);
            assert((rev[r] as int) < entries.len());
        };
        assert forall|k: int| 0 <= k < n - 1 implies
            branch[k] < branch[k + 1]
            && entries[branch[k + 1] as int].parent == Some(branch[k])
        by {
            let r_idx = n - 1 - (k + 1);
            assert(0 <= r_idx < n - 1);
            assert(branch[k + 1] == rev[r_idx]);
            assert(branch[k] == rev[r_idx + 1]);
            assert(rev[r_idx + 1] < rev[r_idx]);
            assert(entries[rev[r_idx] as int].parent == Some(rev[r_idx + 1]));
        };
    }

    fn reverse_parent_walk(rev: &Vec<usize>) -> (res: Vec<usize>)
        ensures
            res@.len() == rev@.len(),
            forall|k: int| 0 <= k < res@.len() ==> (#[trigger] res@[k]) == rev@[rev@.len() - 1 - k],
    {
        let n = rev.len();
        let mut branch: Vec<usize> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == rev@.len(),
                branch@.len() == i,
                forall|k: int| 0 <= k < i ==> (#[trigger] branch@[k]) == rev@[n - 1 - k],
            decreases n - i,
        {
            let idx_val = rev[n - 1 - i];
            branch.push(idx_val);
            i = i + 1;
        }
        branch
    }

    /// Walks from `tip` back to its root (`parent == None`) and returns the selected branch's
    /// entry indices ordered strictly oldest-to-newest (`branch[0]` is root, `branch.last()` is `tip`).
    ///
    /// Termination is proven directly by decreasing index (`parent < cur`).
    pub fn walk_branch_oldest_first(&self, tip: usize) -> (res: Result<Vec<usize>, KernelError>)
        requires
            self.well_formed(),
        ensures
            tip >= self.entries_view().len() ==>
                res == Err::<Vec<usize>, KernelError>(KernelError::EmptyBranch),
            tip < self.entries_view().len() ==> {
                &&& res.is_ok()
                &&& branch_chain_valid_spec(self.entries_view(), res.unwrap()@, tip)
            },
    {
        if tip >= self.entries.len() {
            return Err(KernelError::EmptyBranch);
        }
        let mut rev: Vec<usize> = Vec::new();
        let mut cur: usize = tip;
        loop
            invariant_except_break
                self.well_formed(),
                (cur as int) < self.entries@.len(),
                rev@.len() == 0 ==> cur == tip,
                rev@.len() > 0 ==> {
                    &&& rev@[0] == tip
                    &&& (rev@[rev@.len() - 1] as int) < self.entries@.len()
                    &&& self.entries@[rev@[rev@.len() - 1] as int].parent == Some(cur)
                    &&& cur < rev@[rev@.len() - 1]
                },
            invariant
                self.well_formed(),
                rev@.len() > 0 ==> rev@[0] == tip,
                forall|k: int| 0 <= k < rev@.len() ==> (#[trigger] rev@[k] as int) < self.entries@.len(),
                forall|k: int| #![trigger rev@[k]]
                    0 <= k < rev@.len() - 1 ==> {
                        &&& rev@[k + 1] < rev@[k]
                        &&& self.entries@[rev@[k] as int].parent == Some(rev@[k + 1])
                    },
            ensures
                rev@.len() > 0,
                rev@[0] == tip,
                self.entries@[rev@[rev@.len() - 1] as int].parent.is_none(),
            decreases cur,
        {
            rev.push(cur);
            match self.entries[cur].parent {
                None => break,
                Some(p) => {
                    assert(p < cur);
                    cur = p;
                },
            }
        }

        let branch = Self::reverse_parent_walk(&rev);
        proof {
            Self::lemma_reversed_walk_valid(self.entries@, rev@, branch@, tip);
        }
        Ok(branch)
    }
}

impl KernelMachine for SessionArena {
    open spec fn inv(&self) -> bool {
        self.well_formed()
    }
}

// ---------------------------------------------------------------------------
// Widened Integer Compaction Bounds & Branch-Respecting Planner
// ---------------------------------------------------------------------------

/// Spec helper: consecutive elements at `k, k+1` in `branch` are linked by parent pointer.
pub open spec fn branch_link_valid(entries: Seq<ArenaEntry>, branch: Seq<usize>, k: int) -> bool {
    branch[k] < branch[k + 1]
        && entries[branch[k + 1] as int].parent == Some(branch[k])
}

/// Spec predicate: `branch` is a valid oldest-to-newest root-to-`tip` chain inside `entries`.
pub open spec fn branch_chain_valid_spec(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    tip: usize,
) -> bool {
    &&& branch.len() > 0
    &&& branch[branch.len() - 1] == tip
    &&& (branch[0] as int) < entries.len()
    &&& entries[branch[0] as int].parent.is_none()
    &&& forall|k: int| 0 <= k < branch.len() ==> (#[trigger] branch[k] as int) < entries.len()
    &&& forall|k: int| 0 <= k < branch.len() - 1 ==> #[trigger] branch_link_valid(entries, branch, k)
}

/// Widened integer compaction budget bound (RFC-0001 §3.2):
/// `5 * retained_cost <= 4 * context_limit` (exact 80% threshold without floating point or overflow).
pub open spec fn fits_compaction_budget(retained_cost: int, context_limit: int) -> bool {
    5 * retained_cost <= 4 * context_limit
}

/// Spec predicate: `cut_idx` does not split an atomic exchange group (`exchange_group_id != 0`).
pub open spec fn cut_respects_atomic_exchanges(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
) -> bool {
    if 0 < cut_idx && cut_idx < branch.len() {
        let prev_g = entries[branch[cut_idx - 1] as int].exchange_group_id;
        let next_g = entries[branch[cut_idx] as int].exchange_group_id;
        prev_g == 0 || prev_g != next_g
    } else {
        true
    }
}

/// Spec: whether branch position `k` is retained under cut `cut_idx`
/// (retained suffix `k >= cut_idx` OR any `protected` entry in `0..cut_idx`).
pub open spec fn is_retained_position(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
    k: int,
) -> bool {
    0 <= k < branch.len() && (k >= cut_idx || entries[branch[k] as int].protected)
}

/// Exact recursive spec sum of token costs of all retained entries in `branch[0..prefix_len]`
/// under compaction cut `cut_idx`.
pub open spec fn retained_entries_cost_prefix(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
    prefix_len: int,
) -> int
    decreases prefix_len,
{
    if prefix_len <= 0 || prefix_len > branch.len() {
        0
    } else {
        let prev = retained_entries_cost_prefix(entries, branch, cut_idx, prefix_len - 1);
        let k = prefix_len - 1;
        if is_retained_position(entries, branch, cut_idx, k) {
            prev + (entries[branch[k] as int].token_cost as int)
        } else {
            prev
        }
    }
}

/// Total retained cost for a compaction plan at `cut_idx` (adds `summary_cost` whenever `cut_idx > 0`).
pub open spec fn total_retained_cost_spec(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
    summary_cost: u64,
) -> int {
    retained_entries_cost_prefix(entries, branch, cut_idx, branch.len() as int)
        + if cut_idx > 0 { summary_cost as int } else { 0 }
}

/// Arena indices of the retained entries in `branch[0..prefix_len]`, in branch order.
pub open spec fn retained_indices_prefix(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
    prefix_len: int,
) -> Seq<usize>
    decreases prefix_len,
{
    if prefix_len <= 0 || prefix_len > branch.len() {
        Seq::<usize>::empty()
    } else {
        let prev = retained_indices_prefix(entries, branch, cut_idx, prefix_len - 1);
        let k = prefix_len - 1;
        if is_retained_position(entries, branch, cut_idx, k) {
            prev.push(branch[k])
        } else {
            prev
        }
    }
}

/// Spec: `cut_idx` is a usable cut. It splits no exchange and its real cost fits the budget.
pub open spec fn compaction_cut_feasible(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    cut_idx: int,
    summary_cost: u64,
    context_limit: u64,
) -> bool {
    &&& 0 <= cut_idx
    &&& cut_idx <= branch.len()
    &&& cut_respects_atomic_exchanges(entries, branch, cut_idx)
    &&& fits_compaction_budget(
        total_retained_cost_spec(entries, branch, cut_idx, summary_cost),
        context_limit as int,
    )
}

/// Verified compaction projection plan over a selected session branch.
#[derive(Debug, Clone)]
pub struct CompactionPlan {
    pub source_revision: Revision,
    pub branch_tip: usize,
    /// Declared compacted span is `0..cut_idx` (excluding `protected` entries, which stay retained).
    pub cut_idx: usize,
    pub compacted_entry_count: usize,
    pub retained_indices: Vec<usize>,
    pub retained_cost: u64,
    pub context_limit: u64,
}

/// Spec: `plan` is the exact projection of `branch` at the first usable cut.
pub open spec fn compaction_plan_valid_spec(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    summary_cost: u64,
    plan: CompactionPlan,
) -> bool {
    // The cut lies on the branch, splits no exchange and fits the budget.
    &&& compaction_cut_feasible(entries, branch, plan.cut_idx as int, summary_cost, plan.context_limit)
    // `retained_cost` is the real sum.
    &&& (plan.retained_cost as int)
        == total_retained_cost_spec(entries, branch, plan.cut_idx as int, summary_cost)
    // The retained entries are the suffix after the cut plus every protected entry before it.
    &&& plan.retained_indices@
        == retained_indices_prefix(entries, branch, plan.cut_idx as int, branch.len() as int)
    // Every other branch entry is counted as compacted.
    &&& plan.retained_indices@.len() + plan.compacted_entry_count == branch.len()
    // No smaller cut would do.
    &&& forall|earlier: int| 0 <= earlier < plan.cut_idx ==>
        !(#[trigger] compaction_cut_feasible(entries, branch, earlier, summary_cost, plan.context_limit))
}

/// Spec: `res` is a valid plan for `branch`, or no usable cut of `branch` exists.
pub open spec fn compaction_outcome_spec(
    entries: Seq<ArenaEntry>,
    branch: Seq<usize>,
    summary_cost: u64,
    context_limit: u64,
    res: Result<CompactionPlan, KernelError>,
) -> bool {
    match res {
        Ok(plan) => {
            &&& plan.context_limit == context_limit
            &&& compaction_plan_valid_spec(entries, branch, summary_cost, plan)
        },
        Err(error) => {
            &&& error == KernelError::CompactionBudgetInfeasible
            &&& forall|cut_idx: int|
                !(#[trigger] compaction_cut_feasible(entries, branch, cut_idx, summary_cost, context_limit))
        },
    }
}

/// Evaluates retained cost for a candidate `cut_idx` without arithmetic overflow.
///
/// Returns `Some(cost)` if `cost <= context_limit` and `5 * cost <= 4 * context_limit`;
/// returns `None` if `5 * total_retained_cost_spec > 4 * context_limit`.
fn evaluate_cut_budget(
    arena: &SessionArena,
    branch: &[usize],
    cut_idx: usize,
    summary_cost: u64,
    context_limit: u64,
) -> (res: Option<u64>)
    requires
        arena.well_formed(),
        branch@.len() > 0,
        cut_idx <= branch@.len(),
        forall|k: int| 0 <= k < branch@.len() ==> (#[trigger] branch@[k] as int) < arena.entries_view().len(),
    ensures
        match res {
            Some(c) => {
                &&& (c as int) == total_retained_cost_spec(arena.entries_view(), branch@, cut_idx as int, summary_cost)
                &&& fits_compaction_budget(c as int, context_limit as int)
            },
            None => !fits_compaction_budget(
                total_retained_cost_spec(arena.entries_view(), branch@, cut_idx as int, summary_cost),
                context_limit as int,
            ),
        },
{
    let n = branch.len();
    let limit_u128: u128 = context_limit as u128;
    let mut acc: u128 = 0;
    let mut exceeded_limit: bool = false;
    let mut k: usize = 0;

    while k < n
        invariant
            arena.well_formed(),
            0 <= k <= n,
            n == branch@.len(),
            cut_idx <= n,
            limit_u128 == context_limit as u128,
            forall|j: int| 0 <= j < n ==> (#[trigger] branch@[j] as int) < arena.entries_view().len(),
            !exceeded_limit ==> (
                (acc as int) == retained_entries_cost_prefix(arena.entries_view(), branch@, cut_idx as int, k as int)
                && acc <= limit_u128
            ),
            exceeded_limit ==>
                retained_entries_cost_prefix(arena.entries_view(), branch@, cut_idx as int, k as int)
                    > (context_limit as int),
        decreases n - k,
    {
        let entry = arena.entries()[branch[k]];
        let retained = k >= cut_idx || entry.protected;
        if retained {
            let cost_u128: u128 = entry.token_cost as u128;
            if !exceeded_limit {
                if cost_u128 > limit_u128 - acc {
                    exceeded_limit = true;
                } else {
                    acc = acc + cost_u128;
                }
            }
        }
        k = k + 1;
    }

    if cut_idx > 0 {
        let sum_u128: u128 = summary_cost as u128;
        if !exceeded_limit {
            if sum_u128 > limit_u128 - acc {
                exceeded_limit = true;
            } else {
                acc = acc + sum_u128;
            }
        }
    }

    if exceeded_limit {
        None
    } else {
        // Since `acc <= limit_u128 <= u64::MAX`, `acc * 5` and `limit_u128 * 4` NEVER overflow `u128`.
        if acc * 5u128 <= limit_u128 * 4u128 {
            Some(acc as u64)
        } else {
            None
        }
    }
}

/// Helper building `retained_indices` and `compacted_count` for a chosen `cut_idx`.
fn build_retained_indices(
    arena: &SessionArena,
    branch: &[usize],
    cut_idx: usize,
) -> (res: (Vec<usize>, usize))
    requires
        arena.well_formed(),
        cut_idx <= branch@.len(),
        forall|k: int| 0 <= k < branch@.len() ==> (#[trigger] branch@[k] as int) < arena.entries_view().len(),
    ensures
        forall|j: int| 0 <= j < res.0@.len() ==>
            (#[trigger] res.0@[j] as int) < arena.entries_view().len(),
        res.0@.len() + res.1 == branch@.len(),
        // Every protected entry on the branch appears in `retained_indices`.
        forall|k: int| 0 <= k < branch@.len()
            && arena.entries_view()[#[trigger] branch@[k] as int].protected ==>
                exists|j: int| 0 <= j < res.0@.len() && (#[trigger] res.0@[j]) == branch@[k],
        // The result is exactly the retained part of the branch, in branch order.
        res.0@ == retained_indices_prefix(
            arena.entries_view(),
            branch@,
            cut_idx as int,
            branch@.len() as int,
        ),
{
    let n = branch.len();
    let entries = arena.entries();
    let mut retained_indices: Vec<usize> = Vec::new();
    let mut compacted_count: usize = 0;
    let mut k: usize = 0;
    while k < n
        invariant
            0 <= k <= n,
            n == branch@.len(),
            cut_idx <= n,
            entries@ == arena.entries_view(),
            retained_indices@.len() + compacted_count == k,
            forall|i: int| 0 <= i < n ==> (#[trigger] branch@[i] as int) < arena.entries_view().len(),
            forall|j: int| 0 <= j < retained_indices@.len() ==>
                (#[trigger] retained_indices@[j] as int) < arena.entries_view().len(),
            forall|i: int| 0 <= i < k
                && arena.entries_view()[#[trigger] branch@[i] as int].protected ==>
                    exists|j: int| 0 <= j < retained_indices@.len() && (#[trigger] retained_indices@[j]) == branch@[i],
            retained_indices@ == retained_indices_prefix(
                arena.entries_view(),
                branch@,
                cut_idx as int,
                k as int,
            ),
        decreases n - k,
    {
        let ghost kept_before = retained_indices@;
        let idx_in_arena = branch[k];
        if k >= cut_idx || entries[idx_in_arena].protected {
            let ghost old_len = retained_indices@.len();
            let ghost old_ret = retained_indices@;
            retained_indices.push(idx_in_arena);
            proof {
                assert forall|i: int| 0 <= i < (k + 1)
                    && arena.entries_view()[#[trigger] branch@[i] as int].protected
                    implies exists|j: int| 0 <= j < retained_indices@.len() && (#[trigger] retained_indices@[j]) == branch@[i]
                by {
                    if i == k as int {
                        assert(retained_indices@[old_len as int] == branch@[k as int]);
                    } else {
                        let j = choose|j: int| 0 <= j < old_ret.len() && (#[trigger] old_ret[j]) == branch@[i];
                        assert(retained_indices@[j] == old_ret[j]);
                    }
                };
            }
        } else {
            compacted_count = compacted_count + 1;
        }
        proof {
            let position = k as int;
            assert(kept_before
                == retained_indices_prefix(arena.entries_view(), branch@, cut_idx as int, position));
            assert(retained_indices@
                == if is_retained_position(arena.entries_view(), branch@, cut_idx as int, position) {
                    kept_before.push(branch@[position])
                } else {
                    kept_before
                });
            assert(retained_indices@
                == retained_indices_prefix(arena.entries_view(), branch@, cut_idx as int, position + 1));
        }
        k = k + 1;
    }
    (retained_indices, compacted_count)
}

/// Helper searching `cut_idx in 0..=branch.len()` without pulling parent-link quantifiers into the loop.
fn search_compaction_cut(
    arena: &SessionArena,
    branch: &[usize],
    branch_tip: usize,
    expected_source_rev: Revision,
    context_limit: u64,
    summary_cost: u64,
) -> (res: Result<CompactionPlan, KernelError>)
    requires
        arena.well_formed(),
        arena.revision_spec() == expected_source_rev,
        branch@.len() > 0,
        forall|j: int| 0 <= j < branch@.len() ==> (#[trigger] branch@[j] as int) < arena.entries_view().len(),
    ensures
        res.is_ok() ==> {
            let plan = res.unwrap();
            &&& plan.source_revision == expected_source_rev
            &&& plan.branch_tip == branch_tip
            &&& plan.context_limit == context_limit
            &&& fits_compaction_budget(plan.retained_cost as int, context_limit as int)
            &&& forall|j: int| 0 <= j < plan.retained_indices@.len() ==>
                (#[trigger] plan.retained_indices@[j] as int) < arena.entries_view().len()
        },
        res.is_err() ==> res == Err::<CompactionPlan, KernelError>(KernelError::CompactionBudgetInfeasible),
        compaction_outcome_spec(arena.entries_view(), branch@, summary_cost, context_limit, res),
{
    let n = branch.len();
    let entries = arena.entries();
    let mut cut_idx: usize = 0;
    while cut_idx <= n
        invariant
            arena.well_formed(),
            entries@ == arena.entries_view(),
            0 <= cut_idx <= n,
            n == branch@.len(),
            n > 0,
            forall|j: int| 0 <= j < n ==> (#[trigger] branch@[j] as int) < arena.entries_view().len(),
            forall|c: int| 0 <= c < cut_idx ==>
                !(#[trigger] compaction_cut_feasible(arena.entries_view(), branch@, c, summary_cost, context_limit)),
        ensures
            forall|c: int|
                !(#[trigger] compaction_cut_feasible(arena.entries_view(), branch@, c, summary_cost, context_limit)),
        decreases n - cut_idx,
    {
        let respects_atomic = if cut_idx > 0 && cut_idx < n {
            let prev_g = entries[branch[cut_idx - 1]].exchange_group_id;
            let next_g = entries[branch[cut_idx]].exchange_group_id;
            prev_g == 0 || prev_g != next_g
        } else {
            true
        };
        proof {
            assert(respects_atomic
                == cut_respects_atomic_exchanges(arena.entries_view(), branch@, cut_idx as int));
        }

        if respects_atomic {
            if let Some(retained_cost) =
                evaluate_cut_budget(arena, branch, cut_idx, summary_cost, context_limit)
            {
                let (retained_indices, compacted_count) =
                    build_retained_indices(arena, branch, cut_idx);
                proof {
                    assert(compaction_cut_feasible(
                        arena.entries_view(),
                        branch@,
                        cut_idx as int,
                        summary_cost,
                        context_limit,
                    ));
                }

                return Ok(CompactionPlan {
                    source_revision: expected_source_rev,
                    branch_tip,
                    cut_idx,
                    compacted_entry_count: compacted_count,
                    retained_indices,
                    retained_cost,
                    context_limit,
                });
            }
        }
        proof {
            assert(!compaction_cut_feasible(
                arena.entries_view(),
                branch@,
                cut_idx as int,
                summary_cost,
                context_limit,
            ));
        }
        if cut_idx == n {
            break;
        }
        cut_idx = cut_idx + 1;
    }

    Err(KernelError::CompactionBudgetInfeasible)
}

/// Plans a verified compaction over the branch ending at `branch_tip`.
///
/// Guarantees:
/// 1. Rejects stale source revisions (`arena.revision() != expected_source_rev` -> `StaleSourceRevision`).
/// 2. Compaction projection belongs strictly to the selected branch ancestry (`walk_branch_oldest_first`).
/// 3. Never cuts between two neighbours of the same exchange group (`cut_respects_atomic_exchanges`).
///    Exchanges stay whole when the caller keeps the entries of a group adjacent and protects all
///    or none of them (`proof::session::lemma_compaction_plan_keeps_exchanges_whole`).
/// 4. Preserves all `protected` entries in `retained_indices`, in branch order.
/// 5. Terminates under strictly decreasing measure `branch.len() - cut_idx`.
/// 6. Satisfies exact widened integer bound `5 * retained_cost <= 4 * context_limit`, where
///    `retained_cost` is the real sum of the retained entries and the summary.
/// 7. Returns a plan whenever a valid cut fits the budget, and typed
///    `Err(KernelError::CompactionBudgetInfeasible)` only when none does.
pub fn plan_compaction(
    arena: &SessionArena,
    branch_tip: usize,
    expected_source_rev: Revision,
    context_limit: u64,
    summary_cost: u64,
) -> (res: Result<CompactionPlan, KernelError>)
    requires
        arena.well_formed(),
    ensures
        arena.revision_spec() != expected_source_rev ==>
            res == Err::<CompactionPlan, KernelError>(KernelError::StaleSourceRevision),
        res.is_ok() ==> {
            let plan = res.unwrap();
            &&& arena.revision_spec() == expected_source_rev
            &&& plan.source_revision == expected_source_rev
            &&& plan.branch_tip == branch_tip
            &&& plan.context_limit == context_limit
            &&& fits_compaction_budget(plan.retained_cost as int, context_limit as int)
            &&& forall|j: int| 0 <= j < plan.retained_indices@.len() ==>
                (#[trigger] plan.retained_indices@[j] as int) < arena.entries_view().len()
        },
        (arena.revision_spec() == expected_source_rev && branch_tip >= arena.entries_view().len()) ==>
            res == Err::<CompactionPlan, KernelError>(KernelError::EmptyBranch),
        // `lemma_branch_chain_unique` shows that a tip has only one such branch.
        (arena.revision_spec() == expected_source_rev && branch_tip < arena.entries_view().len()) ==>
            exists|branch: Seq<usize>|
                (#[trigger] branch_chain_valid_spec(arena.entries_view(), branch, branch_tip))
                    && compaction_outcome_spec(
                    arena.entries_view(),
                    branch,
                    summary_cost,
                    context_limit,
                    res,
                ),
{
    if arena.revision() != expected_source_rev {
        return Err(KernelError::StaleSourceRevision);
    }
    let branch = match arena.walk_branch_oldest_first(branch_tip) {
        Ok(b) => b,
        Err(e) => return Err(e),
    };
    proof {
        assert(branch_chain_valid_spec(arena.entries_view(), branch@, branch_tip));
    }
    search_compaction_cut(
        arena,
        branch.as_slice(),
        branch_tip,
        expected_source_rev,
        context_limit,
        summary_cost,
    )
}

} // verus!
