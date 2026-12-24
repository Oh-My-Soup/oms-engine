//! Transactional project-scope relocation (`mv`, `[P1-02]`).
//!
//! Relocates workspace/project scope paths across sessions, blob scopes, injection receipts,
//! and retention outbox records inside a single `BEGIN IMMEDIATE` transaction without altering
//! the Verus-verified 2PC single-session move protocol (`move_2pc`).

use std::collections::BTreeMap;

use oms_contracts::{
    ContentDigest, ExecutionContextScope, InjectionReceipt, SessionHeader, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{TransactionBehavior, params};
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

impl SqliteSessionStore {
    /// Transactionally relocate all sessions, blob scopes, injection receipts, and retention
    /// records bound to `old_root` (or subdirectories below `old_root`) onto `new_root`.
    ///
    /// Fails closed if any affected session is currently in a non-`Active` [`MoveState`] (such as
    /// `Frozen` or `PreparingMove` during an active 2PC single-session move).
    pub fn move_project_scope(
        &self,
        old_root: &str,
        new_root: &str,
        virtual_only: bool,
    ) -> Result<ProjectMoveReport, SdkError> {
        let old_norm = normalize_project_root(old_root)?;
        let new_norm = normalize_project_root(new_root)?;
        if old_norm == new_norm {
            return Err(SdkError::InvalidArgument(
                "old_root and new_root must be distinct".to_owned(),
            ));
        }

        let old_exact_fp = ContentDigest::sha256_of(old_norm.as_bytes());
        let now = now_unix_ms();

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let mut scope_blob_remap: BTreeMap<String, String> = BTreeMap::new();
        let mut relocated_session_ids: Vec<SessionId> = Vec::new();
        let mut sessions_relocated = 0usize;

        // 1. Scan all sessions and check 2PC move_state before mutating anything (fail-closed!).
        let session_rows: Vec<(i64, String, i64, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT session_id, header_json, revision, move_state
                     FROM sessions ORDER BY session_id ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };

        let mut updates: Vec<(i64, SessionHeader, u64)> = Vec::new();
        for (sid_i64, header_json, rev_i64, move_state_str) in session_rows {
            let mut header: SessionHeader = serde_json::from_str(&header_json)
                .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
            let Some(relocated_scope) =
                relocate_context_scope(&header.context_scope, &old_norm, &new_norm, &old_exact_fp)
            else {
                continue;
            };
            let move_state = MoveState::from_db_str(&move_state_str)?;
            if !move_state.permits_mutation() {
                return Err(SdkError::FenceConflict(format!(
                    "cannot relocate project scope while session {} has move_state {}",
                    header.session_id,
                    move_state.as_str()
                )));
            }

            let old_ctx_scope = context_blob_scope(&header.context_scope);
            let new_ctx_scope = context_blob_scope(&relocated_scope);
            scope_blob_remap.insert(old_ctx_scope, new_ctx_scope);

            let current_rev = i64_to_u64(rev_i64, "revision")?;
            let next_rev = current_rev.checked_add(1).ok_or_else(|| {
                SdkError::Internal(format!(
                    "revision overflow relocating session {}",
                    header.session_id
                ))
            })?;
            header.context_scope = relocated_scope;
            header.revision = next_rev;
            header.updated_at_unix_ms = now.max(header.updated_at_unix_ms);
            updates.push((sid_i64, header, next_rev));
        }

        // Also register exact old -> new context blob scope mapping even if zero sessions exist yet
        // (for standalone scoped blobs).
        let exact_old_blob_scope = context_blob_scope(&ExecutionContextScope::Project {
            project_fingerprint: old_exact_fp.clone(),
            label: Some(old_norm.clone()),
        });
        let exact_new_blob_scope = context_blob_scope(&ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(new_norm.as_bytes()),
            label: Some(new_norm.clone()),
        });
        scope_blob_remap
            .entry(exact_old_blob_scope)
            .or_insert(exact_new_blob_scope);

        for (sid_i64, header, next_rev) in updates {
            let header_json = serde_json::to_string(&header).map_err(|error| {
                SdkError::Internal(format!(
                    "failed to serialize relocated SessionHeader: {error}"
                ))
            })?;
            let next_rev_i64 = u64_to_i64(next_rev, "revision")?;
            tx.execute(
                "UPDATE sessions SET header_json = ?1, revision = ?2 WHERE session_id = ?3",
                params![header_json, next_rev_i64, sid_i64],
            )
            .map_err(sqlite_err)?;
            relocated_session_ids.push(header.session_id);
            sessions_relocated = sessions_relocated.saturating_add(1);
        }

        // 2. Relocate `injection_receipts.receipt_json` visibility_scopes matching `old_root`.
        let receipt_rows: Vec<(String, String)> = {
            let mut stmt = tx
                .prepare("SELECT injection_id, receipt_json FROM injection_receipts ORDER BY injection_id ASC")
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };
        let mut receipts_relocated = 0usize;
        for (injection_id, receipt_json) in receipt_rows {
            let mut receipt: InjectionReceipt = serde_json::from_str(&receipt_json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            if let Some(relocated_scope) = relocate_context_scope(
                &receipt.visibility_scope,
                &old_norm,
                &new_norm,
                &old_exact_fp,
            ) {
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
                tx.execute(
                    "UPDATE injection_receipts SET receipt_json = ?1 WHERE injection_id = ?2",
                    params![updated_json, injection_id],
                )
                .map_err(sqlite_err)?;
                receipts_relocated = receipts_relocated.saturating_add(1);
            }
        }

        // 3. Relocate `retention_outbox.scope_json` entries matching `old_root`.
        let outbox_rows: Vec<(String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT idempotency_key, scope_json FROM retention_outbox
                     WHERE scope_json IS NOT NULL ORDER BY idempotency_key ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };
        let mut retention_records_relocated = 0usize;
        for (idempotency_key, scope_json) in outbox_rows {
            let scope: ExecutionContextScope =
                serde_json::from_str(&scope_json).map_err(|error| {
                    SdkError::Internal(format!("corrupt retention scope_json: {error}"))
                })?;
            if let Some(relocated_scope) =
                relocate_context_scope(&scope, &old_norm, &new_norm, &old_exact_fp)
            {
                scope_blob_remap.insert(
                    context_blob_scope(&scope),
                    context_blob_scope(&relocated_scope),
                );
                let updated_json = serde_json::to_string(&relocated_scope).map_err(|error| {
                    SdkError::Internal(format!("failed to serialize relocated scope: {error}"))
                })?;
                tx.execute(
                    "UPDATE retention_outbox SET scope_json = ?1 WHERE idempotency_key = ?2",
                    params![updated_json, idempotency_key],
                )
                .map_err(sqlite_err)?;
                retention_records_relocated = retention_records_relocated.saturating_add(1);
            }
        }

        // 4. Relocate `blob_scopes` and `blobs.session_scope` for all remapped project scopes.
        let mut blob_scopes_relocated = 0usize;
        for (old_scope_key, new_scope_key) in &scope_blob_remap {
            let moved_scopes = tx
                .execute(
                    "UPDATE OR REPLACE blob_scopes SET session_scope = ?1 WHERE session_scope = ?2",
                    params![new_scope_key, old_scope_key],
                )
                .map_err(sqlite_err)?;
            let _moved_blobs = tx
                .execute(
                    "UPDATE blobs SET session_scope = ?1 WHERE session_scope = ?2",
                    params![new_scope_key, old_scope_key],
                )
                .map_err(sqlite_err)?;
            blob_scopes_relocated = blob_scopes_relocated.saturating_add(moved_scopes);
        }

        tx.commit().map_err(sqlite_err)?;

        Ok(ProjectMoveReport {
            old_root: old_norm,
            new_root: new_norm,
            virtual_only,
            sessions_relocated,
            blob_scopes_relocated,
            receipts_relocated,
            retention_records_relocated,
            relocated_session_ids,
        })
    }
}

fn normalize_project_root(raw: &str) -> Result<String, SdkError> {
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
        Ok(trimmed.to_owned())
    } else {
        Ok(stripped.to_owned())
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
        let lbl_norm = lbl.trim_end_matches(['/', '\\']);
        if lbl_norm == old_root {
            return Some(ExecutionContextScope::Project {
                project_fingerprint: ContentDigest::sha256_of(new_root.as_bytes()),
                label: Some(new_root.to_owned()),
            });
        }
        if let Some(suffix) = lbl_norm
            .strip_prefix(old_root)
            .filter(|rest| rest.starts_with('/') || rest.starts_with('\\'))
        {
            let relocated = format!("{new_root}{suffix}");
            return Some(ExecutionContextScope::Project {
                project_fingerprint: ContentDigest::sha256_of(relocated.as_bytes()),
                label: Some(relocated),
            });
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
