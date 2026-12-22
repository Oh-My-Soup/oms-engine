//! Project scopes, and the key under which grants of a scope are stored.

use std::{fs, path::Path};

use oms_contracts::{ContentDigest, ExecutionContextScope};

/// Deterministic helper constructing an [`ExecutionContextScope::Project`] from a project
/// root directory path (canonicalizing when present on disk, falling back to normalized path
/// string so virtual test paths remain deterministic).
pub fn project_context_scope(project_path: impl AsRef<Path>) -> ExecutionContextScope {
    let raw = project_path.as_ref();
    let resolved = fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf());
    let display = resolved.to_string_lossy().into_owned();
    let project_fingerprint = ContentDigest::sha256_of(display.as_bytes());
    ExecutionContextScope::Project {
        project_fingerprint,
        label: Some(display),
    }
}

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
