//! Transactional project-scope relocation (`mv`).
//!
//! Relocates workspace/project scope paths across sessions, blob scopes, injection receipts,
//! and retention outbox records inside a single `BEGIN IMMEDIATE` transaction without altering
//! the Verus-verified 2PC single-session move protocol (`move_2pc`).
//!
//! Guarantees:
//! - Canonicalizes paths via `oms_security_runtime::project_scope::canonicalize_project_root`
//!   (matching `oms_store::project_context_scope` across Linux, macOS, relative paths, and Windows, `CS-48`).
//! - Verifies `move_state.permits_mutation()` across EVERY session touched via `sessions`,
//!   `injection_receipts`, OR `retention_outbox` before mutating any row (protects 2PC digests).
//! - Bumps `lease_epoch` and `revision` on every affected session (`R13`).
//! - Uses two-phase disjoint staging keys for `blob_scopes` / `blobs` remaps so overlapping or
//!   nested moves and target collisions never double-move or corrupt data.

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::{
    ContentDigest, ExecutionContextScope, InjectionReceipt, LeaseEpoch, SessionHeader, SessionId,
};
use oms_sdk::SdkError;
pub use oms_security_runtime::project_scope::canonicalize_project_root;
use oms_security_runtime::project_scope::relocate_context_scope;
use rusqlite::{Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::SqliteSessionStore;
use crate::schema::{
    CONTEXT_BLOB_SCOPE_PREFIX, MoveState, context_blob_scope, i64_to_u64, sqlite_err, u64_to_i64,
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
    ///
    /// Returns the keys of all scopes that the sessions have below `old_root`, and of `old_root`
    /// itself, so that the caller can check other stores for them.
    pub fn validate_move_project_scope(
        &self,
        old_root: &str,
        new_root: &str,
    ) -> Result<Vec<String>, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sqlite_err)?;
        let plan = plan_project_move_tx(&tx, old_root, new_root)?;
        let scope_keys = plan
            .scope_blob_remap
            .keys()
            .filter_map(|blob_scope| blob_scope.strip_prefix(CONTEXT_BLOB_SCOPE_PREFIX))
            .map(str::to_owned)
            .collect();
        Ok(scope_keys)
    }

    /// Transactionally relocate all sessions, blob scopes, injection receipts, and retention
    /// records bound to `old_root` (or subdirectories below `old_root`) onto `new_root`.
    ///
    /// Fails closed if ANY affected session (matched via session header, injection receipt, or
    /// retention outbox) is in a non-`Active` [`MoveState`], and bumps `lease_epoch` and
    /// `revision` on every affected session (`R13`). The sessions keep their `updated_at_unix_ms`,
    /// or the last used one could not be told from the others any more.
    pub fn move_project_scope(
        &self,
        old_root: &str,
        new_root: &str,
        virtual_only: bool,
    ) -> Result<ProjectMoveReport, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let plan = plan_project_move_tx(&tx, old_root, new_root)?;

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
