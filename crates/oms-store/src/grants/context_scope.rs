//! Project scopes, and the key under which grants of a scope are stored.
//!
//! Re-exports the single canonical project scope and path relocation helpers from
//! [`oms_security_runtime::project_scope`] (`CS-85`) alongside [`execution_context_key`].

use oms_contracts::ExecutionContextScope;
pub use oms_security_runtime::project_scope::{
    canonicalize_project_root, project_context_scope, relocate_context_scope,
};

/// Canonical unique key for an [`ExecutionContextScope`] used as the exact-match binding
/// key in `grants.sqlite`.
///
/// Note: For `ExecutionContextScope::Project`, identity is the cryptographic
/// `project_fingerprint` (the optional human-readable `label` is display metadata only).
pub fn execution_context_key(context: &ExecutionContextScope) -> String {
    match context {
        ExecutionContextScope::UserGlobal => "user_global".to_owned(),
        ExecutionContextScope::Profile { profile_id } => format!("profile:{profile_id}"),
        ExecutionContextScope::Project {
            project_fingerprint,
            ..
        } => format!("project:{}", project_fingerprint.as_hex()),
        ExecutionContextScope::Session {
            session_id,
            branch_id,
        } => format!("session:{}:{}", session_id.as_u64(), branch_id.as_u64()),
    }
}
