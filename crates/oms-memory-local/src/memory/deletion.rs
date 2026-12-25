//! Scope deletion, confined markdown file cleanup, future-clamped erasure timestamps, and
//! affected-parent-scope discovery for [`LocalMemorySystem`].

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use oms_contracts::ExecutionContextScope;
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    LocalMemorySystem,
    database::{sqlite_err, truncate_wal},
    i64_to_u64, maintenance, now_unix_ms, output_files, prune_orphaned_blobs_tx, scope_key,
    u64_to_i64,
};

/// Result of deleting a memory scope, including the effective future-clamped deletion timestamp
/// and any distinct parent scopes (such as `Project` or `UserGlobal`) whose retained exchanges or
/// rollouts referenced a deleted `Session` scope.
#[derive(Debug, Clone)]
pub(crate) struct ScopeDeletionOutcome {
    pub(crate) deleted_at_ms: u64,
    pub(crate) affected_parent_scopes: Vec<ExecutionContextScope>,
}

impl LocalMemorySystem {
    /// Register a confined memory markdown output directory (`MEMORY.md` / `learned.md`) so scope
    /// and session deletions also remove stale markdown files on disk (`CS-48`, `CS-49`).
    pub fn with_memory_output_dir(&self, output_dir: impl AsRef<Path>) -> Result<(), SdkError> {
        let canonical = output_files::canonical_confined_memory_dir(output_dir.as_ref())?;
        let mut dirs = self.lock_output_dirs()?;
        dirs.insert(canonical);
        Ok(())
    }

    /// Record `(scope_key, canonical_output_dir)` durably in `consolidated_output_dirs` and in
    /// the in-memory registry whenever `consolidate_scope` writes `MEMORY.md` / `learned.md`.
    pub(crate) fn record_consolidated_output_dir(
        &self,
        scope: &ExecutionContextScope,
        output_dir: &Path,
    ) -> Result<(), SdkError> {
        let canonical = output_files::canonical_confined_memory_dir(output_dir)?;
        let dir_text = canonical.to_str().ok_or_else(|| {
            SdkError::InvalidArgument(format!(
                "confined memory output_dir `{}` is not valid UTF-8",
                canonical.display()
            ))
        })?;
        let skey = scope_key(scope);
        {
            let conn = self.lock_conn()?;
            conn.execute(
                "INSERT OR IGNORE INTO consolidated_output_dirs (scope_key, output_dir)
                 VALUES (?1, ?2)",
                params![skey, dir_text],
            )
            .map_err(sqlite_err)?;
        }
        let mut dirs = self.lock_output_dirs()?;
        dirs.insert(canonical);
        Ok(())
    }

    /// Delete all retained data, notes, rollouts, and on-disk consolidated markdown for `scope`,
    /// returning the effective stored deletion timestamp (which may be clamped above future-stamped
    /// retained rows so callers can advance post-erasure timestamps past it).
    pub fn delete_scope_returning_timestamp(
        &self,
        scope: &ExecutionContextScope,
    ) -> Result<u64, SdkError> {
        self.delete_scope_sync(scope)
    }

    /// Return the latest effective erasure or deletion timestamp recorded for `scope` across both
    /// `scope_erasures` and `deleted_scopes`, if any.
    pub fn latest_scope_erasure_ms(
        &self,
        scope: &ExecutionContextScope,
    ) -> Result<Option<u64>, SdkError> {
        let skey = scope_key(scope);
        let conn = self.lock_conn()?;
        let max_ts: Option<i64> = conn
            .query_row(
                "SELECT MAX(ts) FROM (
                     SELECT erased_at AS ts FROM scope_erasures WHERE scope_key = ?1
                     UNION ALL
                     SELECT deleted_at AS ts FROM deleted_scopes WHERE scope_key = ?1
                 )",
                params![skey],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        max_ts.map(|ts| i64_to_u64(ts, "erased_at")).transpose()
    }

    pub(crate) async fn delete_scope_with_outcome(
        &self,
        scope: &ExecutionContextScope,
    ) -> Result<ScopeDeletionOutcome, SdkError> {
        let mem = self.clone();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || mem.delete_scope_detailed_sync(&scope))
            .await
            .map_err(|error| SdkError::Internal(format!("memory blocking task failed: {error}")))?
    }

    pub(super) fn delete_scope_sync(&self, scope: &ExecutionContextScope) -> Result<u64, SdkError> {
        Ok(self.delete_scope_detailed_sync(scope)?.deleted_at_ms)
    }

    pub(super) fn delete_scope_detailed_sync(
        &self,
        scope: &ExecutionContextScope,
    ) -> Result<ScopeDeletionOutcome, SdkError> {
        let skey = scope_key(scope);
        let scope_json = serde_json::to_string(scope)
            .map_err(|error| SdkError::Internal(format!("failed to serialize scope: {error}")))?;
        let now_i64 = u64_to_i64(now_unix_ms(), "deleted_at")?;

        let (deleted_at_ms, affected_parent_scopes, cleanup_targets) = {
            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sqlite_err)?;

            // Preserve monotonicity against any previously stored erasure/deletion timestamp and
            // cover any retained exchange or rollout timestamps already persisted in this scope.
            let existing_erasure_max: Option<i64> = tx
                .query_row(
                    "SELECT MAX(ts) FROM (
                         SELECT deleted_at AS ts FROM deleted_scopes WHERE scope_key = ?1
                         UNION ALL
                         SELECT erased_at AS ts FROM scope_erasures WHERE scope_key = ?1
                     )",
                    params![skey],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let max_scope_created: Option<i64> = tx
                .query_row(
                    "SELECT MAX(MAX(retained_at, COALESCE(CAST(json_extract(record_json, '$.created_at_unix_ms') AS INTEGER), 0)))
                     FROM retained_exchanges WHERE scope_key = ?1",
                    params![skey],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let max_scope_rollout: Option<i64> = tx
                .query_row(
                    "SELECT MAX(MAX(source_created_at, created_at))
                     FROM memory_rollouts WHERE scope_key = ?1",
                    params![skey],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let mut deleted_at_i64 = now_i64
                .max(existing_erasure_max.unwrap_or(0))
                .max(max_scope_created.unwrap_or(0))
                .max(max_scope_rollout.unwrap_or(0));

            let mut affected_parents: BTreeMap<String, Option<String>> = BTreeMap::new();

            if let ExecutionContextScope::Session {
                session_id,
                branch_id,
            } = scope
            {
                let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
                let bid_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
                let max_session_created: Option<i64> = tx
                    .query_row(
                        "SELECT MAX(MAX(retained_at, COALESCE(CAST(json_extract(record_json, '$.created_at_unix_ms') AS INTEGER), 0)))
                         FROM retained_exchanges WHERE session_id = ?1 AND branch_id = ?2",
                        params![sid_i64, bid_i64],
                        |row| row.get(0),
                    )
                    .map_err(sqlite_err)?;
                let max_session_rollout: Option<i64> = tx
                    .query_row(
                        "SELECT MAX(MAX(source_created_at, created_at))
                         FROM memory_rollouts WHERE session_id = ?1 AND branch_id = ?2",
                        params![sid_i64, bid_i64],
                        |row| row.get(0),
                    )
                    .map_err(sqlite_err)?;
                deleted_at_i64 = deleted_at_i64
                    .max(max_session_created.unwrap_or(0))
                    .max(max_session_rollout.unwrap_or(0));

                collect_session_parent_scopes_tx(
                    &tx,
                    sid_i64,
                    bid_i64,
                    &skey,
                    &mut affected_parents,
                )?;

                tx.execute(
                    "DELETE FROM retained_exchanges WHERE session_id = ?1 AND branch_id = ?2",
                    params![sid_i64, bid_i64],
                )
                .map_err(sqlite_err)?;
                tx.execute(
                    "DELETE FROM memory_rollouts WHERE session_id = ?1 AND branch_id = ?2",
                    params![sid_i64, bid_i64],
                )
                .map_err(sqlite_err)?;

                // Mark remaining rollouts of every affected parent scope unconsolidated so the
                // next consolidation pass regenerates parent markdown without deleted session text.
                for parent_key in affected_parents.keys() {
                    tx.execute(
                        "UPDATE memory_rollouts SET consolidated = 0 WHERE scope_key = ?1",
                        params![parent_key],
                    )
                    .map_err(sqlite_err)?;
                }
            }

            tx.execute(
                "DELETE FROM memory_notes WHERE scope_key = ?1",
                params![skey],
            )
            .map_err(sqlite_err)?;
            tx.execute(
                "DELETE FROM retained_exchanges WHERE scope_key = ?1",
                params![skey],
            )
            .map_err(sqlite_err)?;

            tx.execute(
                "INSERT INTO deleted_scopes (scope_key, scope_json, deleted_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(scope_key) DO UPDATE
                     SET deleted_at = MAX(deleted_scopes.deleted_at, excluded.deleted_at)",
                params![skey, scope_json, deleted_at_i64],
            )
            .map_err(sqlite_err)?;
            // The clock can have been set back since the last deletion, which must stay in force.
            // Advance `erasure_gen` monotonically so even same-millisecond repeated erasures are
            // detected by in-flight async Phase 2 consolidation checks.
            tx.execute(
                "INSERT INTO scope_erasures (scope_key, erased_at, erasure_gen) VALUES (?1, ?2, 1)
                 ON CONFLICT(scope_key) DO UPDATE
                     SET erased_at = MAX(scope_erasures.erased_at, excluded.erased_at),
                         erasure_gen = scope_erasures.erasure_gen + 1",
                params![skey, deleted_at_i64],
            )
            .map_err(sqlite_err)?;

            maintenance::remove_scope_index_tx(&tx, &skey)?;
            prune_orphaned_blobs_tx(&tx)?;

            let mut resolved_parents: Vec<ExecutionContextScope> =
                Vec::with_capacity(affected_parents.len());
            let mut scope_subdirs: BTreeMap<String, String> = BTreeMap::new();
            scope_subdirs.insert(skey.clone(), output_files::scope_output_subdir(scope));

            for (parent_key, parent_json) in affected_parents {
                if let Some(parent_scope) =
                    resolve_parent_scope_tx(&tx, &parent_key, parent_json.as_deref())?
                {
                    scope_subdirs
                        .insert(parent_key, output_files::scope_output_subdir(&parent_scope));
                    resolved_parents.push(parent_scope);
                } else if let Some(subdir) = output_files::scope_output_subdir_from_key(&parent_key)
                {
                    scope_subdirs.insert(parent_key, subdir);
                }
            }

            let mut cleanup_targets: Vec<(String, BTreeSet<PathBuf>)> =
                Vec::with_capacity(scope_subdirs.len());
            for (target_key, subdir) in scope_subdirs {
                let recorded_dirs = load_recorded_output_dirs_tx(&tx, &target_key)?;
                cleanup_targets.push((subdir, recorded_dirs));
            }

            tx.execute(
                "DELETE FROM consolidated_output_dirs WHERE scope_key = ?1",
                params![skey],
            )
            .map_err(sqlite_err)?;

            tx.commit().map_err(sqlite_err)?;
            truncate_wal(&conn)?;
            let deleted_at_ms = i64_to_u64(deleted_at_i64, "deleted_at")?;
            (deleted_at_ms, resolved_parents, cleanup_targets)
        };

        let registered_dirs = self.lock_output_dirs()?.clone();
        for (subdir, mut target_dirs) in cleanup_targets {
            target_dirs.extend(registered_dirs.iter().cloned());
            for dir in target_dirs {
                output_files::remove_scope_markdown_files_in_dir(&dir, &subdir)?;
            }
        }

        Ok(ScopeDeletionOutcome {
            deleted_at_ms,
            affected_parent_scopes,
        })
    }

    pub(super) fn lock_output_dirs(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeSet<PathBuf>>, SdkError> {
        self.output_dirs
            .lock()
            .map_err(|_| SdkError::Internal("memory output_dirs mutex poisoned".to_owned()))
    }
}

fn collect_session_parent_scopes_tx(
    tx: &Transaction<'_>,
    sid_i64: i64,
    bid_i64: i64,
    session_skey: &str,
    affected_parents: &mut BTreeMap<String, Option<String>>,
) -> Result<(), SdkError> {
    for sql in [
        "SELECT DISTINCT scope_key, scope_json
         FROM retained_exchanges
         WHERE session_id = ?1 AND branch_id = ?2
           AND scope_key IS NOT NULL AND scope_key != ?3",
        "SELECT DISTINCT scope_key, scope_json
         FROM memory_rollouts
         WHERE session_id = ?1 AND branch_id = ?2
           AND scope_key != ?3",
    ] {
        let mut stmt = tx.prepare(sql).map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sid_i64, bid_i64, session_skey], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let (parent_key, parent_json) = row.map_err(sqlite_err)?;
            affected_parents
                .entry(parent_key)
                .and_modify(|existing| {
                    if existing.is_none() && parent_json.is_some() {
                        existing.clone_from(&parent_json);
                    }
                })
                .or_insert(parent_json);
        }
    }
    Ok(())
}

fn resolve_parent_scope_tx(
    tx: &Transaction<'_>,
    parent_key: &str,
    parent_json: Option<&str>,
) -> Result<Option<ExecutionContextScope>, SdkError> {
    if let Some(raw_json) = parent_json {
        if let Ok(parsed) = serde_json::from_str::<ExecutionContextScope>(raw_json) {
            if scope_key(&parsed) == parent_key {
                return Ok(Some(parsed));
            }
        }
    }
    let from_tables: Option<String> = tx
        .query_row(
            "SELECT scope_json FROM memory_notes WHERE scope_key = ?1
             UNION
             SELECT scope_json FROM deleted_scopes WHERE scope_key = ?1
             LIMIT 1",
            params![parent_key],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if let Some(raw_json) = from_tables {
        if let Ok(parsed) = serde_json::from_str::<ExecutionContextScope>(&raw_json) {
            if scope_key(&parsed) == parent_key {
                return Ok(Some(parsed));
            }
        }
    }
    Ok(output_files::scope_from_key_fallback(parent_key))
}

pub(super) fn load_recorded_output_dirs_tx(
    tx: &Transaction<'_>,
    skey: &str,
) -> Result<BTreeSet<PathBuf>, SdkError> {
    let mut stmt = tx
        .prepare("SELECT output_dir FROM consolidated_output_dirs WHERE scope_key = ?1")
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![skey], |row| row.get::<_, String>(0))
        .map_err(sqlite_err)?;
    let mut dirs = BTreeSet::new();
    for row in rows {
        dirs.insert(PathBuf::from(row.map_err(sqlite_err)?));
    }
    Ok(dirs)
}
