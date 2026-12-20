use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Typed error surface for the verified Mnemopi Belief & Reward Kernel (RFC-0001 §3.1, §7 Phase 4).
#[derive(Debug, Clone, Copy)]
pub enum MnemopiKernelError {
    /// Checked non-wrapping `u64` or capacity counter reached its upper bound.
    CounterOverflow,
    /// Confidence basis points exceeded `10_000` (`100.00%`).
    InvalidConfidenceBp,
    /// Target `BeliefId` does not exist in the ledger (`id == 0` or `id > entries.len()`).
    BeliefNotFound,
    /// Target `BeliefEntry` is no longer `Active` (already superseded, contradicted, or retracted).
    BeliefNotActive,
    /// Causal ordering violation (`by_belief.0 <= target.id.0`).
    InvalidCausalOrder,
    /// Prior parameters violated `prior_helpful <= prior_total`, `safety_margin_bp <= 10_000`,
    /// or total denominator `helpful + harmful + prior_total > 0`.
    InvalidPriorParameters,
    /// Reciprocal Rank Fusion input violated `rank_1based >= 1` or `weight_bp <= MAX_VOICE_WEIGHT_BP`.
    InvalidRrfParameter,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for MnemopiKernelError {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for MnemopiKernelError {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (MnemopiKernelError::CounterOverflow, MnemopiKernelError::CounterOverflow) => true,
            (MnemopiKernelError::InvalidConfidenceBp, MnemopiKernelError::InvalidConfidenceBp) => true,
            (MnemopiKernelError::BeliefNotFound, MnemopiKernelError::BeliefNotFound) => true,
            (MnemopiKernelError::BeliefNotActive, MnemopiKernelError::BeliefNotActive) => true,
            (MnemopiKernelError::InvalidCausalOrder, MnemopiKernelError::InvalidCausalOrder) => true,
            (MnemopiKernelError::InvalidPriorParameters, MnemopiKernelError::InvalidPriorParameters) => true,
            (MnemopiKernelError::InvalidRrfParameter, MnemopiKernelError::InvalidRrfParameter) => true,
            _ => false,
        }
    }
}

impl Eq for MnemopiKernelError {}

} // verus!

macro_rules! define_checked_u64_wrapper {
    ($(#[$meta:meta])* $name:ident) => {
        verus! {
            $(#[$meta])*
            #[derive(Debug, Clone, Copy)]
            pub struct $name(pub u64);

            impl $name {
                pub const fn new(raw: u64) -> (res: Self)
                    ensures
                        res == $name(raw),
                {
                    $name(raw)
                }

                pub const fn as_u64(self) -> (res: u64)
                    ensures
                        res == self.0,
                {
                    self.0
                }

                /// Checked non-wrapping increment (`+1`), returning `Err(MnemopiKernelError::CounterOverflow)` at `u64::MAX`.
                pub fn checked_next(self) -> (res: Result<Self, MnemopiKernelError>)
                    ensures
                        self.0 == u64::MAX ==> res == Err::<Self, MnemopiKernelError>(MnemopiKernelError::CounterOverflow),
                        self.0 < u64::MAX ==> res == Ok::<Self, MnemopiKernelError>($name((self.0 + 1) as u64)),
                {
                    if self.0 == u64::MAX {
                        Err(MnemopiKernelError::CounterOverflow)
                    } else {
                        Ok($name(self.0 + 1))
                    }
                }
            }

            #[cfg(verus_only)]
            impl PartialEqSpecImpl for $name {
                open spec fn obeys_eq_spec() -> bool {
                    true
                }

                open spec fn eq_spec(&self, other: &Self) -> bool {
                    *self == *other
                }
            }

            impl PartialEq for $name {
                fn eq(&self, other: &Self) -> (res: bool)
                    ensures
                        res == (*self == *other),
                {
                    self.0 == other.0
                }
            }

            impl Eq for $name {}
        }
    };
}

define_checked_u64_wrapper!(
    /// Monotonically assigned 1-based belief identifier (`id.0 >= 1`).
    BeliefId
);

define_checked_u64_wrapper!(
    /// Monotonically advancing logical belief ledger epoch.
    BeliefEpoch
);

define_checked_u64_wrapper!(
    /// Canonical 64-bit hash identifying a normalized `(scope, subject, predicate_slot)` claim key.
    SubjectSlotHash
);
