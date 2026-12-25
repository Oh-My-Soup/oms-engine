//! Transactional project-scope relocation (`mv`).
//!
//! Relocates workspace/project scope paths across sessions, blob scopes, injection receipts,
//! and retention outbox records inside a single `BEGIN IMMEDIATE` transaction without altering
//! the Verus-verified 2PC single-session move protocol (`move_2pc`).
//!
//! Guarantees:
//! - Canonicalizes paths via `oms_platform_user::canonicalize` / `shell_path` (matching
//!   `oms_store::project_context_scope` across Linux, macOS, relative paths, and Windows, `CS-48`).
//! - Verifies `move_state.permits_mutation()` across EVERY session touched via `sessions`,
//!   `injection_receipts`, OR `retention_outbox` before mutating any row (protects 2PC digests).
//! - Bumps `lease_epoch` and `revision` on every affected session (`R13`).
//! - Uses two-phase disjoint staging keys for `blob_scopes` / `blobs` remaps so overlapping or
//!   nested moves and target collisions never double-move or corrupt data.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use oms_contracts::{
    ContentDigest, ExecutionContextScope, InjectionReceipt, LeaseEpoch, SessionHeader, SessionId,
};
use oms_platform_user::{canonicalize, shell_path};
use oms_sdk::SdkError;
use rusqlite::{Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::SqliteSessionStore;
use crate::schema::{
    MoveState, context_blob_scope, i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64,
};

/// Summary report returned by [`SqliteSessionStore::move_project_scope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMoveReport {
    pub old_root: String,
    pub new_root: String,
    pub virtual_only: bool,
    pub sessions_relocated: usize,
    pub blob_scopes_relocated: usize,
    pub receipts_relocated: usize,
    pub retention_records_relocated: usize,
    pub relocated_session_ids: Vec<SessionId>,
}

/// Canonicalize a project root path consistently with `oms_store::project_context_scope` (`CS-48`).
///
/// Resolves relative paths against the current working directory first, resolves existing paths
/// via `oms_platform_user::canonicalize`, and normalizes non-existent targets (including bare
/// relative names and `..`/`.` segments) by walking components left-to-right while canonicalizing
/// every existing prefix.
pub fn canonicalize_project_root(raw: &str) -> Result<String, SdkError> {
    let raw_norm = normalize_raw_project_root(raw)?;
    // On Windows, a single leading `/` (without a drive letter or UNC `//` prefix) denotes a
    // portable virtual POSIX-style scope root (e.g. `/repos/old-workspace`); keep it portable
    // instead of joining it against the current Windows drive.
    #[cfg(windows)]
    if raw_norm.starts_with('/') && !raw_norm.starts_with("//") {
        return Ok(normalize_posix_virtual_path(&raw_norm));
    }
    let path = Path::new(&raw_norm);
    let abs_path = if path.is_relative() {
        let cwd = std::env::current_dir().map_err(|error| {
            SdkError::Internal(format!(
                "failed to resolve current directory for relative project root `{raw_norm}`: {error}"
            ))
        })?;
        shell_path(&cwd.join(path))
    } else {
        shell_path(path)
    };
    let resolved = if let Ok(canon) = canonicalize(&abs_path) {
        canon
    } else {
        canonicalize_components_left_to_right(&abs_path)
    };
    let text = resolved.to_str().ok_or_else(|| {
        SdkError::InvalidArgument(format!(
            "canonicalized project root `{}` is not valid UTF-8",
            resolved.display()
        ))
    })?;
    normalize_raw_project_root(text)
}

fn canonicalize_components_left_to_right(abs_path: &Path) -> PathBuf {
    let mut current = PathBuf::new();
    for component in abs_path.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(canon) = canonicalize(&current) {
                    current = canon;
                }
                if current.file_name().is_some() {
                    current.pop();
                }
            }
            Component::Normal(part) => {
                current.push(part);
                if let Ok(canon) = canonicalize(&current) {
                    current = canon;
                }
            }
        }
    }
    shell_path(&current)
}

#[cfg(windows)]
fn normalize_posix_virtual_path(raw_norm: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw_norm.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

struct SessionRowInfo {
    sid_i64: i64,
    header: SessionHeader,
    revision: u64,
    lease_epoch: LeaseEpoch,
    move_state: MoveState,
}

struct PlannedProjectMove {
    old_norm: String,
    new_norm: String,
    session_updates: Vec<(SessionId, i64, SessionHeader, u64, LeaseEpoch)>,
    receipt_updates: Vec<(String, String)>,
    retention_updates: Vec<(String, String)>,
    scope_blob_remap: BTreeMap<String, String>,
    relocated_session_ids: Vec<SessionId>,
}

impl SqliteSessionStore {
    /// Pre-flight check verifying that relocating `old_root` -> `new_root` is valid and does not
    /// touch any session in a non-`Active` [`MoveState`].
    pub fn validate_move_project_scope(
        &self,
        old_root: &str,
        new_root: &str,
    ) -> Result<(), SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sqlite_err)?;
        let _plan = plan_project_move_tx(&tx, old_root, new_root, now_unix_ms())?;
        Ok(())
    }

    /// Transactionally relocate all sessions, blob scopes, injection receipts, and retention
    /// records bound to `old_root` (or subdirectories below `old_root`) onto `new_root`.
    ///
    /// Fails closed if ANY affected session (matched via session header, injection receipt, or
    /// retention outbox) is in a non-`Active` [`MoveState`], and bumps `lease_epoch` and
    /// `revision` on every affected session (`R13`).
    pub fn move_project_scope(
        &self,
        old_root: &str,
        new_root: &str,
        virtual_only: bool,
    ) -> Result<ProjectMoveReport, SdkError> {
        let now = now_unix_ms();

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let plan = plan_project_move_tx(&tx, old_root, new_root, now)?;

        let sessions_relocated = plan.relocated_session_ids.len();
        for (_sid, sid_i64, header, next_rev, next_epoch) in &plan.session_updates {
            let header_json = serde_json::to_string(header).map_err(|error| {
                SdkError::Internal(format!(
                    "failed to serialize relocated SessionHeader: {error}"
                ))
            })?;
            let next_rev_i64 = u64_to_i64(*next_rev, "revision")?;
            let next_epoch_i64 = u64_to_i64(next_epoch.as_u64(), "lease_epoch")?;
            tx.execute(
                "UPDATE sessions
                 SET header_json = ?1, revision = ?2, lease_epoch = ?3
                 WHERE session_id = ?4",
                params![header_json, next_rev_i64, next_epoch_i64, sid_i64],
            )
            .map_err(sqlite_err)?;
        }

        let receipts_relocated = plan.receipt_updates.len();
        for (injection_id, updated_json) in &plan.receipt_updates {
            tx.execute(
                "UPDATE injection_receipts SET receipt_json = ?1 WHERE injection_id = ?2",
                params![updated_json, injection_id],
            )
            .map_err(sqlite_err)?;
        }

        let retention_records_relocated = plan.retention_updates.len();
        for (idempotency_key, updated_json) in &plan.retention_updates {
            tx.execute(
                "UPDATE retention_outbox SET scope_json = ?1 WHERE idempotency_key = ?2",
                params![updated_json, idempotency_key],
            )
            .map_err(sqlite_err)?;
        }

        // Two-phase disjoint staging keys ensure overlapping/nested moves (e.g. `/a` -> `/a/sub`
        // or `/a/sub` -> `/a`) and target collisions never double-move or clobber rows.
        let mut staged: Vec<(String, String)> = Vec::with_capacity(plan.scope_blob_remap.len());
        let mut blob_scopes_relocated = 0usize;
        for (idx, (old_scope_key, new_scope_key)) in plan.scope_blob_remap.iter().enumerate() {
            if old_scope_key == new_scope_key {
                continue;
            }
            let stage_key = format!("__oms_mv_stage__:{idx}:{new_scope_key}");
            let moved_count = move_blob_scope_key_tx(&tx, old_scope_key, &stage_key)?;
            blob_scopes_relocated = blob_scopes_relocated.saturating_add(moved_count);
            staged.push((stage_key, new_scope_key.clone()));
        }
        for (stage_key, new_scope_key) in &staged {
            let _finalized = move_blob_scope_key_tx(&tx, stage_key, new_scope_key)?;
        }

        tx.commit().map_err(sqlite_err)?;

        Ok(ProjectMoveReport {
            old_root: plan.old_norm,
            new_root: plan.new_norm,
            virtual_only,
            sessions_relocated,
            blob_scopes_relocated,
            receipts_relocated,
            retention_records_relocated,
            relocated_session_ids: plan.relocated_session_ids,
        })
    }
}

fn move_blob_scope_key_tx(
    tx: &Transaction<'_>,
    from_scope: &str,
    to_scope: &str,
) -> Result<usize, SdkError> {
    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM blob_scopes WHERE session_scope = ?1",
            params![from_scope],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    tx.execute(
        "INSERT OR IGNORE INTO blob_scopes (blob_ref, session_scope, stored_at)
         SELECT blob_ref, ?1, stored_at FROM blob_scopes WHERE session_scope = ?2",
        params![to_scope, from_scope],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM blob_scopes WHERE session_scope = ?1",
        params![from_scope],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "UPDATE blobs SET session_scope = ?1 WHERE session_scope = ?2",
        params![to_scope, from_scope],
    )
    .map_err(sqlite_err)?;
    Ok(usize::try_from(count).unwrap_or(0))
}

fn plan_project_move_tx(
    tx: &Transaction<'_>,
    old_root: &str,
    new_root: &str,
    now: u64,
) -> Result<PlannedProjectMove, SdkError> {
    let old_norm = canonicalize_project_root(old_root)?;
    let new_norm = canonicalize_project_root(new_root)?;
    if old_norm == new_norm {
        return Err(SdkError::InvalidArgument(
            "old_root and new_root must be distinct".to_owned(),
        ));
    }
    let old_exact_fp = ContentDigest::sha256_of(old_norm.as_bytes());

    // 1. Load every session's current state so we can check move_state and bump lease_epoch
    //    across sessions matched directly OR via receipts/retention outbox.
    let mut sessions_by_id: BTreeMap<SessionId, SessionRowInfo> = BTreeMap::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT session_id, header_json, revision, lease_epoch, move_state
                 FROM sessions ORDER BY session_id ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let (sid_i64, header_json, rev_i64, epoch_i64, move_state_str) =
                row.map_err(sqlite_err)?;
            let header: SessionHeader = serde_json::from_str(&header_json)
                .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
            let sid = SessionId::new(i64_to_u64(sid_i64, "session_id")?);
            sessions_by_id.insert(
                sid,
                SessionRowInfo {
                    sid_i64,
                    header,
                    revision: i64_to_u64(rev_i64, "revision")?,
                    lease_epoch: LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?),
                    move_state: MoveState::from_db_str(&move_state_str)?,
                },
            );
        }
    }

    let mut scope_blob_remap: BTreeMap<String, String> = BTreeMap::new();
    let mut relocated_header_scopes: BTreeMap<SessionId, ExecutionContextScope> = BTreeMap::new();
    let mut touched_sessions: BTreeSet<SessionId> = BTreeSet::new();

    for (&sid, info) in &sessions_by_id {
        let Some(relocated_scope) = relocate_context_scope(
            &info.header.context_scope,
            &old_norm,
            &new_norm,
            &old_exact_fp,
        ) else {
            continue;
        };
        if !info.move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot relocate project scope while session {sid} has move_state {}",
                info.move_state.as_str()
            )));
        }
        scope_blob_remap.insert(
            context_blob_scope(&info.header.context_scope),
            context_blob_scope(&relocated_scope),
        );
        relocated_header_scopes.insert(sid, relocated_scope);
        touched_sessions.insert(sid);
    }

    // 2. Scan `injection_receipts` and enforce owning session `move_state` BEFORE mutating.
    let mut receipt_updates: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT injection_id, session_id, receipt_json
                 FROM injection_receipts ORDER BY injection_id ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let (injection_id, sid_i64, receipt_json) = row.map_err(sqlite_err)?;
            let sid = SessionId::new(i64_to_u64(sid_i64, "session_id")?);
            let mut receipt: InjectionReceipt = serde_json::from_str(&receipt_json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            if let Some(relocated_scope) = relocate_context_scope(
                &receipt.visibility_scope,
                &old_norm,
                &new_norm,
                &old_exact_fp,
            ) {
                if let Some(owner) = sessions_by_id.get(&sid) {
                    if !owner.move_state.permits_mutation() {
                        return Err(SdkError::FenceConflict(format!(
                            "cannot relocate injection receipt `{injection_id}` while owning session {sid} has move_state {}",
                            owner.move_state.as_str()
                        )));
                    }
                    touched_sessions.insert(sid);
                }
                scope_blob_remap.insert(
                    context_blob_scope(&receipt.visibility_scope),
                    context_blob_scope(&relocated_scope),
                );
                receipt.visibility_scope = relocated_scope;
                let updated_json = serde_json::to_string(&receipt).map_err(|error| {
                    SdkError::Internal(format!(
                        "failed to serialize relocated InjectionReceipt: {error}"
                    ))
                })?;
                receipt_updates.push((injection_id, updated_json));
            }
        }
    }

    // 3. Scan `retention_outbox` and enforce owning session `move_state` BEFORE mutating.
    let mut retention_updates: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT idempotency_key, session_id, scope_json FROM retention_outbox
                 WHERE scope_json IS NOT NULL ORDER BY idempotency_key ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let (idempotency_key, sid_i64, scope_json) = row.map_err(sqlite_err)?;
            let sid = SessionId::new(i64_to_u64(sid_i64, "session_id")?);
            let scope: ExecutionContextScope =
                serde_json::from_str(&scope_json).map_err(|error| {
                    SdkError::Internal(format!("corrupt retention scope_json: {error}"))
                })?;
            if let Some(relocated_scope) =
                relocate_context_scope(&scope, &old_norm, &new_norm, &old_exact_fp)
            {
                if let Some(owner) = sessions_by_id.get(&sid) {
                    if !owner.move_state.permits_mutation() {
                        return Err(SdkError::FenceConflict(format!(
                            "cannot relocate retention record `{idempotency_key}` while owning session {sid} has move_state {}",
                            owner.move_state.as_str()
                        )));
                    }
                    touched_sessions.insert(sid);
                }
                scope_blob_remap.insert(
                    context_blob_scope(&scope),
                    context_blob_scope(&relocated_scope),
                );
                let updated_json = serde_json::to_string(&relocated_scope).map_err(|error| {
                    SdkError::Internal(format!("failed to serialize relocated scope: {error}"))
                })?;
                retention_updates.push((idempotency_key, updated_json));
            }
        }
    }

    // Also register exact old -> new context blob scope mapping even if zero sessions exist yet
    // (for standalone scoped blobs).
    let exact_old_blob_scope = context_blob_scope(&ExecutionContextScope::Project {
        project_fingerprint: old_exact_fp,
        label: Some(old_norm.clone()),
    });
    let exact_new_blob_scope = context_blob_scope(&ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(new_norm.as_bytes()),
        label: Some(new_norm.clone()),
    });
    scope_blob_remap
        .entry(exact_old_blob_scope)
        .or_insert(exact_new_blob_scope);

    // 4. Plan header, revision, and lease_epoch bumps for EVERY touched session (R13).
    let mut session_updates = Vec::with_capacity(touched_sessions.len());
    let mut relocated_session_ids = Vec::new();
    for sid in touched_sessions {
        let Some(info) = sessions_by_id.get(&sid) else {
            continue;
        };
        let next_rev = info.revision.checked_add(1).ok_or_else(|| {
            SdkError::Internal(format!("revision overflow relocating session {sid}"))
        })?;
        let next_epoch = info.lease_epoch.checked_next()?;
        let mut header = info.header.clone();
        if let Some(new_scope) = relocated_header_scopes.get(&sid) {
            header.context_scope = new_scope.clone();
            relocated_session_ids.push(sid);
        }
        header.revision = next_rev;
        header.lease_epoch = next_epoch;
        header.updated_at_unix_ms = now.max(header.updated_at_unix_ms);
        session_updates.push((sid, info.sid_i64, header, next_rev, next_epoch));
    }

    Ok(PlannedProjectMove {
        old_norm,
        new_norm,
        session_updates,
        receipt_updates,
        retention_updates,
        scope_blob_remap,
        relocated_session_ids,
    })
}

fn normalize_raw_project_root(raw: &str) -> Result<String, SdkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SdkError::InvalidArgument(
            "project root path must not be empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|byte| byte == 0) {
        return Err(SdkError::InvalidArgument(
            "project root path must not contain NUL bytes".to_owned(),
        ));
    }
    let stripped = trimmed.trim_end_matches(['/', '\\']);
    if stripped.is_empty() {
        Ok(if trimmed.starts_with('\\') {
            "\\".to_owned()
        } else {
            "/".to_owned()
        })
    } else if stripped.len() == 2
        && stripped.as_bytes().get(1) == Some(&b':')
        && stripped
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && (trimmed.ends_with('/') || trimmed.ends_with('\\'))
    {
        let sep = if trimmed.ends_with('\\') { '\\' } else { '/' };
        Ok(format!("{stripped}{sep}"))
    } else {
        Ok(stripped.to_owned())
    }
}

fn relocate_nested_path(lbl_norm: &str, old_root: &str, new_root: &str) -> Option<String> {
    let (sep, rel) = if old_root.ends_with(['/', '\\']) {
        let rest = lbl_norm.strip_prefix(old_root)?;
        if rest.is_empty() || rest.starts_with(['/', '\\']) {
            return None;
        }
        let old_sep = if old_root.ends_with('\\') { '\\' } else { '/' };
        (old_sep, rest)
    } else {
        let rest = lbl_norm.strip_prefix(old_root)?;
        let sep = rest.chars().next().filter(|&ch| ch == '/' || ch == '\\')?;
        let rel = rest.get(1..)?;
        if rel.is_empty() {
            return None;
        }
        (sep, rel)
    };

    if new_root.ends_with(['/', '\\']) {
        Some(format!("{new_root}{rel}"))
    } else {
        let join_sep = if new_root.contains('\\') && !new_root.contains('/') {
            '\\'
        } else if new_root.contains('/') && !new_root.contains('\\') {
            '/'
        } else {
            sep
        };
        Some(format!("{new_root}{join_sep}{rel}"))
    }
}

fn relocate_context_scope(
    scope: &ExecutionContextScope,
    old_root: &str,
    new_root: &str,
    old_exact_fp: &ContentDigest,
) -> Option<ExecutionContextScope> {
    let ExecutionContextScope::Project {
        project_fingerprint,
        label,
    } = scope
    else {
        return None;
    };

    if let Some(lbl) = label {
        if let Ok(lbl_norm) = normalize_raw_project_root(lbl) {
            // Bind label-based matching cryptographically to `project_fingerprint` so an untrusted
            // archive or session carrying a spoofed `label` can never hijack another tenant's
            // `project_fingerprint` / `blob_scopes` on move.
            let verified_label = *project_fingerprint
                == ContentDigest::sha256_of(lbl_norm.as_bytes())
                || *project_fingerprint == ContentDigest::sha256_of(lbl.as_bytes());
            if verified_label {
                if lbl_norm == old_root {
                    return Some(ExecutionContextScope::Project {
                        project_fingerprint: ContentDigest::sha256_of(new_root.as_bytes()),
                        label: Some(new_root.to_owned()),
                    });
                }
                if let Some(relocated) = relocate_nested_path(&lbl_norm, old_root, new_root) {
                    return Some(ExecutionContextScope::Project {
                        project_fingerprint: ContentDigest::sha256_of(relocated.as_bytes()),
                        label: Some(relocated),
                    });
                }
            }
        }
    }

    if project_fingerprint == old_exact_fp {
        return Some(ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(new_root.as_bytes()),
            label: Some(new_root.to_owned()),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocate_context_scope_rejects_spoofed_label_and_handles_posix_and_windows_roots() {
        let victim_fp = ContentDigest::sha256_of(b"/tenants/victim");
        let decoy_fp = ContentDigest::sha256_of(b"/tmp/decoy");
        let spoofed = ExecutionContextScope::Project {
            project_fingerprint: victim_fp.clone(),
            label: Some("/tmp/decoy".to_owned()),
        };
        assert_eq!(
            relocate_context_scope(&spoofed, "/tmp/decoy", "/tmp/dst", &decoy_fp),
            None
        );

        let spoofed_nested = ExecutionContextScope::Project {
            project_fingerprint: victim_fp,
            label: Some("/tmp/decoy/sub".to_owned()),
        };
        assert_eq!(
            relocate_context_scope(&spoofed_nested, "/tmp/decoy", "/tmp/dst", &decoy_fp),
            None
        );

        // POSIX root moves: `/` -> `/archive` and `/archive` -> `/` (no double slash).
        let posix_child = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"/sub/deep"),
            label: Some("/sub/deep".to_owned()),
        };
        let moved_from_root = relocate_context_scope(
            &posix_child,
            "/",
            "/archive",
            &ContentDigest::sha256_of(b"/"),
        );
        assert_eq!(
            moved_from_root,
            Some(ExecutionContextScope::Project {
                project_fingerprint: ContentDigest::sha256_of(b"/archive/sub/deep"),
                label: Some("/archive/sub/deep".to_owned()),
            })
        );
        let moved_to_root = relocate_context_scope(
            moved_from_root.as_ref().unwrap_or(&posix_child),
            "/archive",
            "/",
            &ContentDigest::sha256_of(b"/archive"),
        );
        assert_eq!(moved_to_root, Some(posix_child));

        // Windows drive root moves: `C:\` -> `D:\archive` and `C:\archive` -> `C:\` (no `C:\\sub`).
        let win_child = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(br"C:\sub\deep"),
            label: Some(r"C:\sub\deep".to_owned()),
        };
        let win_from_root = relocate_context_scope(
            &win_child,
            r"C:\",
            r"D:\archive",
            &ContentDigest::sha256_of(br"C:\"),
        );
        assert_eq!(
            win_from_root,
            Some(ExecutionContextScope::Project {
                project_fingerprint: ContentDigest::sha256_of(br"D:\archive\sub\deep"),
                label: Some(r"D:\archive\sub\deep".to_owned()),
            })
        );
        let win_to_root = relocate_context_scope(
            win_from_root.as_ref().unwrap_or(&win_child),
            r"D:\archive",
            r"C:\",
            &ContentDigest::sha256_of(br"D:\archive"),
        );
        assert_eq!(win_to_root, Some(win_child));
    }
}
