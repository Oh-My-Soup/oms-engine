//! Local, context-bound Host Grant Store backed by SQLite WAL (`grants.sqlite`)
//! (RFC-0001 §5.2, R21, B5, Scenario 14).
//!
//! # Security Guarantees
//! - Stored strictly outside project repositories (user/admin local data root, `0o600` file
//!   in `0o700` directory).
//! - Every grant binds the complete cryptographic identity tuple
//!   `(store_trust_root_id, publisher_id, module_id, artifact_digest, version, target_triple, transport)`
//!   together with the exact `execution_context_scope`, `capability_grants_json`, `policy_epoch`,
//!   and `approved_at` timestamp.
//! - **Context-Bound Non-Inheritance (`R21`, `B5`)**: A grant approved for
//!   [`ExecutionContextScope::UserGlobal`] or `Project("/path/a")` NEVER implicitly authorizes
//!   `Project("/path/b")`. Exact context match is mandatory!
//! - **Cryptographic Identity Non-Inheritance**: Changing `store_trust_root_id`, `publisher_id`,
//!   or `artifact_digest` NEVER inherits prior grants!
//! - The default data directories of `oms` and `oms-next` share one grant store, and both can
//!   revoke a grant. See [`HostGrantStore::open_for_data_dir`].
//!
//! [`ExecutionContextScope::UserGlobal`]: oms_contracts::ExecutionContextScope::UserGlobal

mod authorization;
mod capability_containment;
mod context_scope;
mod grant_import;
mod grant_record;
mod grant_store;
mod tool_capabilities;
mod workspace_handle;

pub use capability_containment::capability_is_satisfied_by;
pub use context_scope::{
    canonicalize_project_root, execution_context_key, project_context_scope, relocate_context_scope,
};
pub use grant_record::{GrantCheck, HostGrantRecord};
pub use grant_store::HostGrantStore;
pub use tool_capabilities::{limit_to_grant, tools_exceeding_capabilities};
pub use workspace_handle::with_workspace_handle;
