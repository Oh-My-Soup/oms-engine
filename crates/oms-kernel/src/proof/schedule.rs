use vstd::prelude::*;

#[cfg(verus_only)]
use crate::schedule::{
    OpStatus, ProgressClassification, ScheduledOp, effect_waits_for, is_valid_dep_path,
    lemma_dep_path_strictly_increasing, pairwise_eligible,
};
use crate::{
    ids::LogicalCallId,
    schedule::{FrontierScheduler, SchedulingClass},
};

verus! {

/// Proves the exact barrier matrix for `SchedulingClass::{Read, Write, Exec}`:
/// concurrent `Read`s and concurrent `Exec`s do not wait for each other, `Write` serializes
/// everything, and `Read` waits for earlier `Exec`.
pub proof fn lemma_scheduling_barrier_matrix()
    ensures
        !effect_waits_for(SchedulingClass::Read, SchedulingClass::Read),
        !effect_waits_for(SchedulingClass::Exec, SchedulingClass::Read),
        !effect_waits_for(SchedulingClass::Exec, SchedulingClass::Exec),
        effect_waits_for(SchedulingClass::Read, SchedulingClass::Exec),
        effect_waits_for(SchedulingClass::Write, SchedulingClass::Read),
        effect_waits_for(SchedulingClass::Write, SchedulingClass::Write),
        effect_waits_for(SchedulingClass::Write, SchedulingClass::Exec),
        effect_waits_for(SchedulingClass::Read, SchedulingClass::Write),
        effect_waits_for(SchedulingClass::Exec, SchedulingClass::Write),
{
}

/// Proves equivalence between the O(1) compact frontier and pairwise `effect_waits_for`.
pub proof fn lemma_scheduler_compact_refines_pairwise(sched: &FrontierScheduler, i: int)
    requires
        sched.well_formed(),
    ensures
        sched.compact_eligible_spec(i) <==> pairwise_eligible(sched.ops_view(), i),
{
    sched.lemma_compact_equiv_pairwise(i);
}

/// Proves acyclicity of the scheduling dependency graph.
pub proof fn lemma_scheduler_dag_acyclic(ops: Seq<ScheduledOp>, path: Seq<int>)
    requires
        is_valid_dep_path(ops, path),
    ensures
        path[0] < path[path.len() - 1],
        path[0] != path[path.len() - 1],
{
    lemma_dep_path_strictly_increasing(ops, path);
}

/// Proves Conditional Progress (RFC-0001 B2).
pub proof fn lemma_scheduler_b2_conditional_progress(sched: &FrontierScheduler)
    requires
        sched.well_formed(),
        exists|k: int| 0 <= k < sched.ops_view().len()
            && (#[trigger] sched.ops_view()[k]).status != OpStatus::Done,
    ensures
        (exists|r: int| 0 <= r < sched.ops_view().len()
            && (#[trigger] sched.ops_view()[r]).status == OpStatus::Running)
        || (exists|e: int| 0 <= e < sched.ops_view().len()
            && pairwise_eligible(sched.ops_view(), e))
        || (exists|b: int| 0 <= b < sched.ops_view().len()
            && (#[trigger] sched.ops_view()[b]).status == OpStatus::ExternalBlocked),
{
    sched.lemma_conditional_progress();
}

/// Verified executable non-vacuity trace exercising concurrent `Read`s, `Exec` concurrency,
/// `Read`-after-`Exec` blocking, `Write` barrier, `ExternalBlocked`, and `AllDone`.
pub fn verified_scheduler_trace() -> (res: FrontierScheduler)
    ensures
        res.well_formed(),
        res.ops_view().len() == 4,
        forall|k: int| 0 <= k < res.ops_view().len() ==> (#[trigger] res.ops_view()[k]).status == OpStatus::Done,
{
    let mut s = FrontierScheduler::new();
    let _ = s.enqueue(LogicalCallId::new(1), SchedulingClass::Read);
    let _ = s.enqueue(LogicalCallId::new(2), SchedulingClass::Exec);
    let _ = s.enqueue(LogicalCallId::new(3), SchedulingClass::Read);
    let _ = s.enqueue(LogicalCallId::new(4), SchedulingClass::Write);

    // Op 0 (Read) and Op 1 (Exec) are BOTH eligible concurrently, while Op 2 (Read) waits for Op 1 (Exec),
    // and Op 3 (Write) waits for all earlier ops!
    let _e0 = s.is_eligible(0);
    let _e1 = s.is_eligible(1);
    let _e2 = s.is_eligible(2);
    let _e3 = s.is_eligible(3);
    assert(_e0);
    assert(_e1);
    assert(!_e2);
    assert(!_e3);

    let _ = s.start_op(0);
    let _ = s.start_op(1);
    let _p_run = s.classify_progress();
    assert(_p_run matches ProgressClassification::HasRunning { .. });

    let _ = s.complete_op(1);
    let _ = s.complete_op(0);

    // Now Op 2 (Read) is eligible; mark it ExternalBlocked and verify B2 classification.
    let _e2_now = s.is_eligible(2);
    assert(_e2_now);
    let _ = s.mark_external_blocked(2);
    let _p_blk = s.classify_progress();
    assert(_p_blk matches ProgressClassification::ExternalDependencyBlocked { .. });
    let _ = s.unblock_external(2);
    let _p_elig = s.classify_progress();
    assert(_p_elig matches ProgressClassification::HasEligible { .. });

    let _ = s.start_op(2);
    let _ = s.complete_op(2);

    let _e3_now = s.is_eligible(3);
    assert(_e3_now);
    let _ = s.start_op(3);
    let _ = s.complete_op(3);
    let _p_done = s.classify_progress();
    assert(_p_done == ProgressClassification::AllDone);

    s
}

} // verus!
