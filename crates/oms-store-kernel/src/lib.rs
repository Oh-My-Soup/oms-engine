#![forbid(unsafe_code)]

pub mod archive;
pub mod proof;
pub mod shadowing;
pub mod tuf;
pub mod types;

pub use archive::{
    ArchiveBudget, MAX_COMPONENT_LEN, MAX_DEPTH, ascii_lower, component_norm_id,
    is_builtin_reserved_name, normalized_path_hash, validate_relative_components,
};
#[cfg(verus_only)]
pub use archive::{
    ascii_lower_spec, component_norm_id_spec, is_builtin_reserved_name_spec,
    path_components_valid_spec,
};
pub use shadowing::{
    CandidateOrigin, GrantAdmissionRequest, HostGrant, ModuleCandidate, ProjectModuleState,
    ScopeDecision, ScopeDenyReason, evaluate_grant_admission, evaluate_grant_store_admission,
    resolve_project_shadowing,
};
#[cfg(verus_only)]
pub use shadowing::grant_admits_request_spec;
pub use tuf::{
    ActivatedTarget, RootMeta, SnapshotMeta, TargetsMeta, TimestampMeta, TufVerifierState,
    all_distinct_u64,
};
#[cfg(verus_only)]
pub use tuf::all_distinct_u64_spec;
pub use types::{Digest256, StoreCapFlags, StoreKernelError};
