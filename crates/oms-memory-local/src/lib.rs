//! `oms-memory-local` — Local SQLite [`MemorySystem`] and deterministic runtime
//! [`PromptPlanner`] for OMS v2 (RFC-0001 §4.4 Slot 2, R12, B1, Scenario 11).
//!
//! # Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Memory modules submit typed [`oms_contracts::PromptContribution`]s and NEVER gain
//!   `SystemInstructions` authority unless explicitly allowlisted in trusted [`PromptPlannerConfig`].
//! - Deterministic stable ordering by `(placement_region_rank, priority_desc, module_id, contribution_id)`.
//! - Frozen pre-dispatch [`oms_contracts::InjectionReceipt`]s replay byte-for-byte identically on
//!   resume without re-querying `MemorySystem::retrieve_contributions`, while honoring user
//!   deletion overrides with cache-epoch invalidation.

#![forbid(unsafe_code)]

mod memory;
mod planner;

pub use memory::{LocalMemorySystem, MemoryNote, scope_key};
pub use planner::{
    FrozenPromptPlan, PromptPlanner, PromptPlannerConfig, RenderedPromptSegment, ReplayResult,
    UnauthorizedSystemPlacementPolicy, canonical_ordering_key, compute_scoped_injection_id,
    placement_region_rank, render_contribution_canonical,
};
