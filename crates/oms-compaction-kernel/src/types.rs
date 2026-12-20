use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Typed error surface for the verified `ShakeCompaction` & Scalar/Index Projection Kernel
/// (RFC-0001 §3.1, §4.4 Slot 5, §7 Phase 4).
#[derive(Debug, Clone, Copy)]
pub enum CompactionKernelError {
    /// A [`crate::shake::ShakeSpanItem`] violated `stage3 <= stage2 <= stage1 <= base`
    /// or `protected ==> stage3 == base`.
    InvalidSpanItemHierarchy,
    /// Total token summation across span items exceeded `u64::MAX`.
    TokenOverflow,
    /// Even [`crate::shake::ShakeStage::Stage4AggressiveTailOnly`] (retaining only `protected`
    /// items) exceeded the 80% hysteresis ceiling `5 * retained_tokens <= 4 * context_limit`.
    BudgetInfeasible,
    /// Requested cut search range violated `min_cut <= desired_cut <= max_cut <= items.len()`.
    InvalidCutBounds,
    /// Every candidate cut within `[min_cut, max_cut]` would split a non-zero `exchange_group_id`.
    NoAtomicCutInBounds,
    /// Display, capture, or ring-buffer capacity dimension was zero.
    ZeroDimension,
    /// Model screenshot coordinate fell outside `[0..cap_w) x [0..cap_h)`.
    CoordinateOutOfBounds,
    /// Ring-buffer parameters violated `head < capacity`, `len <= capacity`, or `logical_idx < len`.
    RingIndexOutOfBounds,
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for CompactionKernelError {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for CompactionKernelError {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (
                CompactionKernelError::InvalidSpanItemHierarchy,
                CompactionKernelError::InvalidSpanItemHierarchy,
            ) => true,
            (CompactionKernelError::TokenOverflow, CompactionKernelError::TokenOverflow) => true,
            (CompactionKernelError::BudgetInfeasible, CompactionKernelError::BudgetInfeasible) => {
                true
            }
            (CompactionKernelError::InvalidCutBounds, CompactionKernelError::InvalidCutBounds) => {
                true
            }
            (
                CompactionKernelError::NoAtomicCutInBounds,
                CompactionKernelError::NoAtomicCutInBounds,
            ) => true,
            (CompactionKernelError::ZeroDimension, CompactionKernelError::ZeroDimension) => true,
            (
                CompactionKernelError::CoordinateOutOfBounds,
                CompactionKernelError::CoordinateOutOfBounds,
            ) => true,
            (
                CompactionKernelError::RingIndexOutOfBounds,
                CompactionKernelError::RingIndexOutOfBounds,
            ) => true,
            _ => false,
        }
    }
}

impl Eq for CompactionKernelError {}

} // verus!
