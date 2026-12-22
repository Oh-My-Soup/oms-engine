#![forbid(unsafe_code)]

pub mod claim;
pub mod dag;
pub mod paging;
pub mod proof;
pub mod types;

pub use claim::{atomic_claim_bead, close_bead, release_claim, reopen_bead};
#[cfg(verus_only)]
pub use claim::{
    can_atomic_claim_spec, can_close_bead_spec, can_release_claim_spec, can_reopen_bead_spec,
};
pub use dag::{
    BeadsGraphState, check_edge_would_create_cycle, effective_priority_step, is_reachable_exact,
};
#[cfg(verus_only)]
pub use dag::{
    acyclic_spec, all_edges_in_bounds_spec, bead_blocked_spec, bead_ready_spec, epic_complete_spec,
    has_bead_priority_ancestor_spec, has_cycle_at_spec, has_edge_spec, has_priority_ancestor_spec,
    has_unclosed_blocker_spec, is_lower_bound_of_dependents_spec, is_unique_unclosed_blocker_spec,
    is_valid_priority_assignment_spec, is_valid_walk_spec, reaches_in_graph_within_steps_spec,
    reaches_pos_within_steps_spec, reaches_within_steps_spec,
};
pub use paging::{PageBounds, compute_page_bounds};
pub use types::{
    AgentId, BeadId, BeadIssueType, BeadNode, BeadPriority, BeadRev, BeadStatus, BeadsKernelError,
    DepEdge, DepKind, MAX_BEAD_PRIORITY, opt_agent_eq, opt_usize_eq,
};
