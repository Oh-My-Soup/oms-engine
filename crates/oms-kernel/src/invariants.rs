use vstd::prelude::*;

verus! {

/// Shared inductive invariant discipline across `oms-kernel` state machines.
///
/// Every state machine in `oms-kernel` proves:
/// 1. `Init ==> Inv` (constructors establish `well_formed()`),
/// 2. `Inv && Step ==> Inv` (every transition — including denials, cancellations,
///    post-commit broker rejections, uncertain recoveries, and stale inputs — preserves `well_formed()`),
/// 3. Non-vacuity (verified constructive traces demonstrating reachable happy paths
///    alongside rejection/recovery paths).
pub trait KernelMachine {
    spec fn inv(&self) -> bool;
}

/// Proof helper asserting that an invariant preserved across two consecutive steps
/// holds across their composition.
pub proof fn lemma_inductive_step_composition(
    inv_0: bool,
    inv_1: bool,
    inv_2: bool,
)
    requires
        inv_0,
        inv_0 ==> inv_1,
        inv_1 ==> inv_2,
    ensures
        inv_2,
{
}

} // verus!
