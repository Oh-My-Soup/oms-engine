use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

use crate::{
    ids::{KernelError, LogicalCallId},
    invariants::KernelMachine,
};

verus! {

/// Scheduling class controlling concurrent execution barriers (RFC-0001 §4.3).
///
/// Preserves concurrent `Read`s and non-serializable concurrent `Exec`s while serializing `Write`
/// and preventing `Read` from racing ahead of an unfinished earlier `Exec`.
#[derive(Debug, Clone, Copy)]
pub enum SchedulingClass {
    Read,
    Write,
    Exec,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for SchedulingClass {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for SchedulingClass {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (SchedulingClass::Read, SchedulingClass::Read) => true,
            (SchedulingClass::Write, SchedulingClass::Write) => true,
            (SchedulingClass::Exec, SchedulingClass::Exec) => true,
            _ => false,
        }
    }
}

impl Eq for SchedulingClass {}

/// Execution state of a scheduled operation.
#[derive(Debug, Clone, Copy)]
pub enum OpStatus {
    /// Waiting to be launched once eligible under the scheduling frontier.
    Pending,
    /// Currently executing.
    Running,
    /// Explicitly classified external dependency block (e.g., awaiting trusted user approval).
    ExternalBlocked,
    /// Finished (terminal; no longer blocks any later operation).
    Done,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for OpStatus {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for OpStatus {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (OpStatus::Pending, OpStatus::Pending) => true,
            (OpStatus::Running, OpStatus::Running) => true,
            (OpStatus::ExternalBlocked, OpStatus::ExternalBlocked) => true,
            (OpStatus::Done, OpStatus::Done) => true,
            _ => false,
        }
    }
}

impl Eq for OpStatus {}

/// One operation managed by the compact frontier scheduler.
#[derive(Debug, Clone, Copy)]
pub struct ScheduledOp {
    pub call_id: LogicalCallId,
    pub class: SchedulingClass,
    pub status: OpStatus,
}

/// Constructive classification of scheduler progress (RFC-0001 B2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressClassification {
    /// Every scheduled operation is `Done`.
    AllDone,
    /// At least one operation (witnessed at `idx`) is currently `Running`.
    HasRunning { idx: usize },
    /// At least one operation (witnessed at `idx`) is `Pending` and eligible to launch now.
    HasEligible { idx: usize },
    /// Unfinished work is explicitly blocked on an external dependency (witnessed at `idx`).
    ExternalDependencyBlocked { idx: usize },
}

/// Reference pairwise barrier relation from RFC-0001 §3.2 / §4.3:
/// `effect_waits_for(later, earlier) = (later == Write) || (earlier == Write) || (later == Read && earlier == Exec)`.
pub open spec fn effect_waits_for(later: SchedulingClass, earlier: SchedulingClass) -> bool {
    later == SchedulingClass::Write
        || earlier == SchedulingClass::Write
        || (later == SchedulingClass::Read && earlier == SchedulingClass::Exec)
}

/// Executable mirror of `effect_waits_for`.
pub fn effect_waits_for_exec(later: SchedulingClass, earlier: SchedulingClass) -> (res: bool)
    ensures
        res == effect_waits_for(later, earlier),
{
    later == SchedulingClass::Write
        || earlier == SchedulingClass::Write
        || (later == SchedulingClass::Read && earlier == SchedulingClass::Exec)
}

/// Pairwise blocking relation: unfinished operation `earlier` blocks `later`.
pub open spec fn pairwise_blocked_by(ops: Seq<ScheduledOp>, later: int, earlier: int) -> bool {
    0 <= earlier < later < ops.len()
        && ops[earlier].status != OpStatus::Done
        && effect_waits_for(ops[later].class, ops[earlier].class)
}

/// Reference pairwise eligibility: `ops[i]` is `Pending` and not blocked by any unfinished `j < i`.
pub open spec fn pairwise_eligible(ops: Seq<ScheduledOp>, i: int) -> bool {
    0 <= i < ops.len()
        && ops[i].status == OpStatus::Pending
        && forall|j: int| 0 <= j < i ==> !pairwise_blocked_by(ops, i, j)
}

/// Dependency edge in the scheduling DAG (`earlier < later` and `effect_waits_for(later, earlier)`).
pub open spec fn dep_edge(ops: Seq<ScheduledOp>, earlier: int, later: int) -> bool {
    0 <= earlier < later < ops.len()
        && effect_waits_for(ops[later].class, ops[earlier].class)
}

/// A valid directed path of length >= 1 in the dependency graph.
pub open spec fn is_valid_dep_path(ops: Seq<ScheduledOp>, path: Seq<int>) -> bool {
    path.len() >= 2
        && forall|k: int| 0 <= k < path.len() - 1 ==>
            dep_edge(ops, #[trigger] path[k], path[k + 1])
}

/// Acyclicity theorem: every valid dependency path strictly increases index (`path[0] < path.last()`),
/// so no directed cycle can exist.
pub proof fn lemma_dep_path_strictly_increasing(ops: Seq<ScheduledOp>, path: Seq<int>)
    requires
        is_valid_dep_path(ops, path),
    ensures
        path[0] < path[path.len() - 1],
        path[0] != path[path.len() - 1],
    decreases path.len(),
{
    if path.len() == 2 {
        assert(dep_edge(ops, path[0], path[1]));
    } else {
        let prefix = path.subrange(0, path.len() - 1);
        assert forall|k: int| 0 <= k < prefix.len() - 1 implies
            dep_edge(ops, #[trigger] prefix[k], prefix[k + 1])
        by {
            assert(prefix[k] == path[k]);
            assert(prefix[k + 1] == path[k + 1]);
        };
        lemma_dep_path_strictly_increasing(ops, prefix);
        assert(dep_edge(ops, path[path.len() - 2], path[path.len() - 1]));
    }
}

/// Compact O(1)-check barrier/frontier scheduler refining `effect_waits_for`.
///
/// Tracks three exact frontier cursors:
/// - `first_unfinished_any`: earliest index with `status != Done` (or `ops.len()`)
/// - `first_unfinished_write`: earliest index with `status != Done && class == Write` (or `ops.len()`)
/// - `first_unfinished_write_or_exec`: earliest index with `status != Done && (Write | Exec)` (or `ops.len()`)
#[derive(Clone)]
pub struct FrontierScheduler {
    ops: Vec<ScheduledOp>,
    first_unfinished_any: usize,
    first_unfinished_write: usize,
    first_unfinished_write_or_exec: usize,
}

impl FrontierScheduler {
    pub closed spec fn ops_view(&self) -> Seq<ScheduledOp> {
        self.ops@
    }

    pub closed spec fn first_unfinished_any_spec(&self) -> usize {
        self.first_unfinished_any
    }

    pub closed spec fn first_unfinished_write_spec(&self) -> usize {
        self.first_unfinished_write
    }

    pub closed spec fn first_unfinished_write_or_exec_spec(&self) -> usize {
        self.first_unfinished_write_or_exec
    }

    /// Inductive frontier invariant.
    pub open spec fn well_formed(&self) -> bool {
        let ops = self.ops_view();
        let f_any = self.first_unfinished_any_spec() as int;
        let f_w = self.first_unfinished_write_spec() as int;
        let f_we = self.first_unfinished_write_or_exec_spec() as int;
        &&& 0 <= f_any <= ops.len()
        &&& forall|j: int| 0 <= j < f_any ==> (#[trigger] ops[j]).status == OpStatus::Done
        &&& (f_any < ops.len() ==> ops[f_any].status != OpStatus::Done)
        &&& 0 <= f_w <= ops.len()
        &&& forall|j: int| 0 <= j < f_w ==>
            ((#[trigger] ops[j]).status == OpStatus::Done || ops[j].class != SchedulingClass::Write)
        &&& (f_w < ops.len() ==>
            (ops[f_w].status != OpStatus::Done && ops[f_w].class == SchedulingClass::Write))
        &&& 0 <= f_we <= ops.len()
        &&& forall|j: int| 0 <= j < f_we ==>
            ((#[trigger] ops[j]).status == OpStatus::Done || ops[j].class == SchedulingClass::Read)
        &&& (f_we < ops.len() ==>
            (ops[f_we].status != OpStatus::Done
                && (ops[f_we].class == SchedulingClass::Write || ops[f_we].class == SchedulingClass::Exec)))
    }

    /// O(1) compact frontier eligibility predicate.
    pub open spec fn compact_eligible_spec(&self, i: int) -> bool {
        0 <= i < self.ops_view().len()
            && self.ops_view()[i].status == OpStatus::Pending
            && match self.ops_view()[i].class {
                SchedulingClass::Write => i <= (self.first_unfinished_any_spec() as int),
                SchedulingClass::Read => i <= (self.first_unfinished_write_or_exec_spec() as int),
                SchedulingClass::Exec => i <= (self.first_unfinished_write_spec() as int),
            }
    }

    /// Equivalence proof: O(1) compact frontier eligibility is EXACTLY equivalent (`<==>`)
    /// to the reference pairwise `effect_waits_for` relation!
    pub proof fn lemma_compact_equiv_pairwise(&self, i: int)
        requires
            self.well_formed(),
        ensures
            self.compact_eligible_spec(i) <==> pairwise_eligible(self.ops_view(), i),
    {
        if 0 <= i < self.ops_view().len() && self.ops_view()[i].status == OpStatus::Pending {
            let ops = self.ops_view();
            match ops[i].class {
                SchedulingClass::Write => {
                    if self.compact_eligible_spec(i) {
                        assert forall|j: int| 0 <= j < i implies !pairwise_blocked_by(ops, i, j) by {
                            assert(j < self.first_unfinished_any_spec() as int);
                            assert(ops[j].status == OpStatus::Done);
                        };
                    }
                    if pairwise_eligible(ops, i) {
                        let f = self.first_unfinished_any_spec() as int;
                        if f < i {
                            assert(pairwise_blocked_by(ops, i, f));
                            assert(false);
                        }
                    }
                },
                SchedulingClass::Read => {
                    if self.compact_eligible_spec(i) {
                        assert forall|j: int| 0 <= j < i implies !pairwise_blocked_by(ops, i, j) by {
                            assert(j < self.first_unfinished_write_or_exec_spec() as int);
                            assert(ops[j].status == OpStatus::Done || ops[j].class == SchedulingClass::Read);
                        };
                    }
                    if pairwise_eligible(ops, i) {
                        let f = self.first_unfinished_write_or_exec_spec() as int;
                        if f < i {
                            assert(pairwise_blocked_by(ops, i, f));
                            assert(false);
                        }
                    }
                },
                SchedulingClass::Exec => {
                    if self.compact_eligible_spec(i) {
                        assert forall|j: int| 0 <= j < i implies !pairwise_blocked_by(ops, i, j) by {
                            assert(j < self.first_unfinished_write_spec() as int);
                            assert(ops[j].status == OpStatus::Done || ops[j].class != SchedulingClass::Write);
                        };
                    }
                    if pairwise_eligible(ops, i) {
                        let f = self.first_unfinished_write_spec() as int;
                        if f < i {
                            assert(pairwise_blocked_by(ops, i, f));
                            assert(false);
                        }
                    }
                },
            }
        }
    }

    /// Conditional Progress Theorem (RFC-0001 B2):
    /// If any unfinished work exists, then either an operation is currently `Running`,
    /// an operation is `Eligible` (ready to launch under pairwise `effect_waits_for`),
    /// or an explicitly classified `ExternalBlocked` state holds.
    pub proof fn lemma_conditional_progress(&self)
        requires
            self.well_formed(),
            exists|k: int| 0 <= k < self.ops_view().len()
                && (#[trigger] self.ops_view()[k]).status != OpStatus::Done,
        ensures
            (exists|r: int| 0 <= r < self.ops_view().len()
                && (#[trigger] self.ops_view()[r]).status == OpStatus::Running)
            || (exists|e: int| 0 <= e < self.ops_view().len()
                && pairwise_eligible(self.ops_view(), e))
            || (exists|b: int| 0 <= b < self.ops_view().len()
                && (#[trigger] self.ops_view()[b]).status == OpStatus::ExternalBlocked),
    {
        let k = choose|k: int| 0 <= k < self.ops_view().len()
            && (#[trigger] self.ops_view()[k]).status != OpStatus::Done;
        let m = self.first_unfinished_any_spec() as int;
        if m == self.ops_view().len() {
            assert(k < m);
            assert(self.ops_view()[k].status == OpStatus::Done);
            assert(false);
        }
        assert(0 <= m < self.ops_view().len());
        assert(self.ops_view()[m].status != OpStatus::Done);
        match self.ops_view()[m].status {
            OpStatus::Running => {
                assert(self.ops_view()[m].status == OpStatus::Running);
            },
            OpStatus::ExternalBlocked => {
                assert(self.ops_view()[m].status == OpStatus::ExternalBlocked);
            },
            OpStatus::Pending => {
                assert forall|j: int| 0 <= j < m implies !pairwise_blocked_by(self.ops_view(), m, j) by {
                    assert(self.ops_view()[j].status == OpStatus::Done);
                };
                assert(pairwise_eligible(self.ops_view(), m));
            },
            OpStatus::Done => {
                assert(false);
            },
        }
    }

    /// Initializes an empty `FrontierScheduler`.
    pub fn new() -> (res: Self)
        ensures
            res.well_formed(),
            res.ops_view().len() == 0,
            res.first_unfinished_any_spec() == 0,
            res.first_unfinished_write_spec() == 0,
            res.first_unfinished_write_or_exec_spec() == 0,
    {
        FrontierScheduler {
            ops: Vec::new(),
            first_unfinished_any: 0,
            first_unfinished_write: 0,
            first_unfinished_write_or_exec: 0,
        }
    }

    pub fn len(&self) -> (res: usize)
        ensures
            res == self.ops_view().len(),
    {
        self.ops.len()
    }

    pub fn is_empty(&self) -> (res: bool)
        ensures
            res == (self.ops_view().len() == 0),
    {
        self.ops.len() == 0
    }

    pub fn ops(&self) -> (res: &[ScheduledOp])
        ensures
            res@ == self.ops_view(),
    {
        self.ops.as_slice()
    }

    /// Appends a new `Pending` operation in O(1), maintaining the exact compact frontier.
    pub fn enqueue(
        &mut self,
        call_id: LogicalCallId,
        class: SchedulingClass,
    ) -> (res: Result<usize, KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            old(self).ops_view().len() < usize::MAX ==> res.is_ok(),
            res.is_ok() ==> {
                let idx = res.unwrap();
                &&& idx == old(self).ops_view().len()
                &&& final(self).ops_view().len() == old(self).ops_view().len() + 1
                &&& final(self).ops_view()[idx as int] == (ScheduledOp {
                    call_id,
                    class,
                    status: OpStatus::Pending,
                })
                &&& forall|j: int| 0 <= j < old(self).ops_view().len() ==>
                    final(self).ops_view()[j] == old(self).ops_view()[j]
            },
            res.is_err() ==> final(self).ops_view() == old(self).ops_view(),
    {
        let old_len = self.ops.len();
        if old_len == usize::MAX {
            return Err(KernelError::IdExhausted);
        }
        let op = ScheduledOp {
            call_id,
            class,
            status: OpStatus::Pending,
        };
        self.ops.push(op);
        let new_len = self.ops.len();
        // If a frontier cursor was previously at `old_len` (no unfinished op of that category),
        // keep it at `old_len` if the new op belongs to that category, else advance to `new_len`.
        if self.first_unfinished_write == old_len && class != SchedulingClass::Write {
            self.first_unfinished_write = new_len;
        }
        if self.first_unfinished_write_or_exec == old_len && class == SchedulingClass::Read {
            self.first_unfinished_write_or_exec = new_len;
        }
        Ok(old_len)
    }

    /// O(1) compact eligibility check, proven equivalent to pairwise `effect_waits_for` eligibility.
    pub fn is_eligible(&self, idx: usize) -> (res: bool)
        requires
            self.well_formed(),
        ensures
            res == self.compact_eligible_spec(idx as int),
            res == pairwise_eligible(self.ops_view(), idx as int),
    {
        proof {
            self.lemma_compact_equiv_pairwise(idx as int);
        }
        if idx >= self.ops.len() {
            return false;
        }
        let op = self.ops[idx];
        if op.status != OpStatus::Pending {
            return false;
        }
        match op.class {
            SchedulingClass::Write => idx <= self.first_unfinished_any,
            SchedulingClass::Read => idx <= self.first_unfinished_write_or_exec,
            SchedulingClass::Exec => idx <= self.first_unfinished_write,
        }
    }

    /// Launches an eligible `Pending` operation (`Pending -> Running`).
    pub fn start_op(&mut self, idx: usize) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).ops_view().len() == old(self).ops_view().len(),
            idx >= old(self).ops_view().len() ==> (
                res == Err::<(), KernelError>(KernelError::ScheduleIndexOutOfBounds)
                && final(self).ops_view() == old(self).ops_view()
            ),
            (idx < old(self).ops_view().len() && !pairwise_eligible(old(self).ops_view(), idx as int)) ==> (
                res == Err::<(), KernelError>(KernelError::OperationNotEligible)
                && final(self).ops_view() == old(self).ops_view()
            ),
            (idx < old(self).ops_view().len() && pairwise_eligible(old(self).ops_view(), idx as int)) ==> (
                res.is_ok()
                && final(self).ops_view()[idx as int].status == OpStatus::Running
                && final(self).ops_view()[idx as int].class == old(self).ops_view()[idx as int].class
                && final(self).ops_view()[idx as int].call_id == old(self).ops_view()[idx as int].call_id
                && forall|j: int| 0 <= j < old(self).ops_view().len() && j != (idx as int) ==>
                    final(self).ops_view()[j] == old(self).ops_view()[j]
            ),
    {
        if idx >= self.ops.len() {
            return Err(KernelError::ScheduleIndexOutOfBounds);
        }
        if !self.is_eligible(idx) {
            return Err(KernelError::OperationNotEligible);
        }
        let mut op = self.ops[idx];
        op.status = OpStatus::Running;
        self.ops.set(idx, op);
        Ok(())
    }

    /// Explicitly marks a `Pending` operation as blocked on an external dependency (`B2`).
    pub fn mark_external_blocked(&mut self, idx: usize) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).ops_view().len() == old(self).ops_view().len(),
            (idx < old(self).ops_view().len() && old(self).ops_view()[idx as int].status == OpStatus::Pending) ==> (
                res.is_ok()
                && final(self).ops_view()[idx as int].status == OpStatus::ExternalBlocked
                && forall|j: int| 0 <= j < old(self).ops_view().len() && j != (idx as int) ==>
                    final(self).ops_view()[j] == old(self).ops_view()[j]
            ),
    {
        if idx >= self.ops.len() {
            return Err(KernelError::ScheduleIndexOutOfBounds);
        }
        if self.ops[idx].status != OpStatus::Pending {
            return Err(KernelError::InvalidStateTransition);
        }
        let mut op = self.ops[idx];
        op.status = OpStatus::ExternalBlocked;
        self.ops.set(idx, op);
        Ok(())
    }

    /// Unblocks an `ExternalBlocked` operation back to `Pending`.
    pub fn unblock_external(&mut self, idx: usize) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).ops_view().len() == old(self).ops_view().len(),
            (idx < old(self).ops_view().len() && old(self).ops_view()[idx as int].status == OpStatus::ExternalBlocked) ==> (
                res.is_ok()
                && final(self).ops_view()[idx as int].status == OpStatus::Pending
                && forall|j: int| 0 <= j < old(self).ops_view().len() && j != (idx as int) ==>
                    final(self).ops_view()[j] == old(self).ops_view()[j]
            ),
    {
        if idx >= self.ops.len() {
            return Err(KernelError::ScheduleIndexOutOfBounds);
        }
        if self.ops[idx].status != OpStatus::ExternalBlocked {
            return Err(KernelError::InvalidStateTransition);
        }
        let mut op = self.ops[idx];
        op.status = OpStatus::Pending;
        self.ops.set(idx, op);
        Ok(())
    }

    /// Completes a `Running` operation (`Running -> Done`) and advances compact frontiers monotonically.
    pub fn complete_op(&mut self, idx: usize) -> (res: Result<(), KernelError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).ops_view().len() == old(self).ops_view().len(),
            final(self).first_unfinished_any_spec() >= old(self).first_unfinished_any_spec(),
            final(self).first_unfinished_write_spec() >= old(self).first_unfinished_write_spec(),
            final(self).first_unfinished_write_or_exec_spec() >= old(self).first_unfinished_write_or_exec_spec(),
            (idx < old(self).ops_view().len() && old(self).ops_view()[idx as int].status == OpStatus::Running) ==> (
                res.is_ok()
                && final(self).ops_view()[idx as int].status == OpStatus::Done
                && forall|j: int| 0 <= j < old(self).ops_view().len() && j != (idx as int) ==>
                    final(self).ops_view()[j] == old(self).ops_view()[j]
            ),
    {
        if idx >= self.ops.len() {
            return Err(KernelError::ScheduleIndexOutOfBounds);
        }
        if self.ops[idx].status != OpStatus::Running {
            return Err(KernelError::InvalidStateTransition);
        }
        let mut op = self.ops[idx];
        op.status = OpStatus::Done;
        self.ops.set(idx, op);

        let n = self.ops.len();
        while self.first_unfinished_any < n && self.ops[self.first_unfinished_any].status == OpStatus::Done
            invariant
                0 <= self.first_unfinished_any <= n,
                n == self.ops@.len(),
                self.first_unfinished_any >= old(self).first_unfinished_any,
                forall|j: int| 0 <= j < self.first_unfinished_any ==> (#[trigger] self.ops@[j]).status == OpStatus::Done,
            decreases n - self.first_unfinished_any,
        {
            self.first_unfinished_any = self.first_unfinished_any + 1;
        }

        while self.first_unfinished_write < n
            && (self.ops[self.first_unfinished_write].status == OpStatus::Done
                || self.ops[self.first_unfinished_write].class != SchedulingClass::Write)
            invariant
                0 <= self.first_unfinished_write <= n,
                n == self.ops@.len(),
                self.first_unfinished_write >= old(self).first_unfinished_write,
                forall|j: int| 0 <= j < self.first_unfinished_write ==>
                    ((#[trigger] self.ops@[j]).status == OpStatus::Done || self.ops@[j].class != SchedulingClass::Write),
            decreases n - self.first_unfinished_write,
        {
            self.first_unfinished_write = self.first_unfinished_write + 1;
        }

        while self.first_unfinished_write_or_exec < n
            && (self.ops[self.first_unfinished_write_or_exec].status == OpStatus::Done
                || self.ops[self.first_unfinished_write_or_exec].class == SchedulingClass::Read)
            invariant
                0 <= self.first_unfinished_write_or_exec <= n,
                n == self.ops@.len(),
                self.first_unfinished_write_or_exec >= old(self).first_unfinished_write_or_exec,
                forall|j: int| 0 <= j < self.first_unfinished_write_or_exec ==>
                    ((#[trigger] self.ops@[j]).status == OpStatus::Done || self.ops@[j].class == SchedulingClass::Read),
            decreases n - self.first_unfinished_write_or_exec,
        {
            self.first_unfinished_write_or_exec = self.first_unfinished_write_or_exec + 1;
        }

        Ok(())
    }

    /// Constructive executable witness of Conditional Progress (`B2`) in O(1)!
    pub fn classify_progress(&self) -> (res: ProgressClassification)
        requires
            self.well_formed(),
        ensures
            match res {
                ProgressClassification::AllDone => {
                    &&& self.first_unfinished_any_spec() == self.ops_view().len()
                    &&& forall|k: int| 0 <= k < self.ops_view().len() ==> (#[trigger] self.ops_view()[k]).status == OpStatus::Done
                },
                ProgressClassification::HasRunning { idx } => {
                    &&& idx == self.first_unfinished_any_spec()
                    &&& (idx as int) < self.ops_view().len()
                    &&& self.ops_view()[idx as int].status == OpStatus::Running
                },
                ProgressClassification::HasEligible { idx } => {
                    &&& idx == self.first_unfinished_any_spec()
                    &&& (idx as int) < self.ops_view().len()
                    &&& pairwise_eligible(self.ops_view(), idx as int)
                },
                ProgressClassification::ExternalDependencyBlocked { idx } => {
                    &&& idx == self.first_unfinished_any_spec()
                    &&& (idx as int) < self.ops_view().len()
                    &&& self.ops_view()[idx as int].status == OpStatus::ExternalBlocked
                },
            },
    {
        if self.first_unfinished_any == self.ops.len() {
            ProgressClassification::AllDone
        } else {
            let m = self.first_unfinished_any;
            match self.ops[m].status {
                OpStatus::Running => ProgressClassification::HasRunning { idx: m },
                OpStatus::ExternalBlocked => ProgressClassification::ExternalDependencyBlocked { idx: m },
                OpStatus::Pending => {
                    proof {
                        assert forall|j: int| 0 <= j < (m as int) implies
                            !pairwise_blocked_by(self.ops_view(), m as int, j)
                        by {
                            assert(self.ops_view()[j].status == OpStatus::Done);
                        };
                    }
                    ProgressClassification::HasEligible { idx: m }
                },
                OpStatus::Done => {
                    // Impossible by invariant: `self.ops[first_unfinished_any].status != Done`.
                    ProgressClassification::AllDone
                },
            }
        }
    }
}

impl KernelMachine for FrontierScheduler {
    open spec fn inv(&self) -> bool {
        self.well_formed()
    }
}

} // verus!
