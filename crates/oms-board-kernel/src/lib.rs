#![forbid(unsafe_code)]

pub mod beads_dag;
pub mod clock;
pub mod proof;
pub mod turf;

pub use beads_dag::{
    BeadPriority, BeadRecord, BeadStatus, DepEdge, MAX_BEAD_PRIORITY,
    admit_dep_edge_preserving_ranks, atomic_claim_bead, can_add_edge_bounded_acyclic,
    can_add_edge_preserving_ranks, close_bead, collect_ready_frontier, is_bead_ready,
    is_reachable_within_steps, opt_agent_eq, promote_blocker_priority, validate_strict_dag_order,
};
#[cfg(verus_only)]
pub use beads_dag::{
    bead_ready_spec, can_claim_bead_spec, is_dep_chain_spec, reaches_within_steps_spec,
    strict_dag_order_spec,
};
pub use clock::{
    AgentId, BoardKernelError, FileHash, RollupCitation, ScopeHash, SymbolHash, Watermark,
    WatermarkClock, validate_rollup_provenance,
};
#[cfg(verus_only)]
pub use clock::rollup_provenance_valid_spec;
pub use turf::{
    BoardGovernanceState, DibsLease, TurfScope, WriteGateDecision, scopes_overlap,
    theorem_1_halt_blocks_non_moderator_writes, theorem_2_dibs_turf_mutual_exclusion,
};
#[cfg(verus_only)]
pub use turf::{
    has_foreign_live_overlapping_dibs_spec, no_conflicting_live_dibs_at_spec, scopes_overlap_spec,
};
