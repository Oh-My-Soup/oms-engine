//! `oms-memory-local` — Local SQLite [`MemorySystem`](oms_sdk::MemorySystem) and deterministic runtime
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

mod consolidator;
mod memory;
mod planner;

pub use consolidator::{
    ConsolidationInput, ConsolidationOutput, ConsolidationReport, DeterministicOfflineSummarizer,
    LEARNED_MD_FILENAME, LocalMemoryConsolidator, MAX_CONSOLIDATED_MARKDOWN_BYTES,
    MAX_PHASE2_ACTIVE_NOTES, MAX_PHASE2_ROLLOUT_INPUTS, MAX_REDACTED_LITERALS,
    MAX_ROLLOUT_SNIPPET_BYTES, MAX_ROLLOUTS_PER_PASS, MEMORY_MD_FILENAME,
    MEMORY_REDACTION_SENTINEL, MIN_REDACTED_KEY_BYTES, MemorySecretRedactor, MemorySummarizer,
    RolloutExtractionInput, RolloutSummaryOutput,
};
pub use memory::{
    LocalMemorySystem, MemoryDiagnosticsReport, MemoryIndexRebuildReport, MemoryMaintenanceStats,
    MemoryNote, database_has_scope_rows, scope_key,
};
pub use planner::{
    FrozenPromptPlan, PromptPlanner, PromptPlannerConfig, RenderedPromptSegment, ReplayResult,
    UnauthorizedSystemPlacementPolicy, render_contribution_canonical,
};
