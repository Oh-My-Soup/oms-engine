//! Maintenance diagnostics (`stats`, `diagnose`, `queue_len`, `rebuild_index`),
//! rollout consolidation state persistence, and project-scope relocation for
//! [`LocalMemorySystem`] (`[P1-05]`, `[P1-02]`).

use std::collections::BTreeSet;

use oms_contracts::{ContentDigest, ExecutionContextScope};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    LocalMemorySystem, database::sqlite_err, i64_to_u64, now_unix_ms, prune_orphaned_blobs_tx,
    scope_key, u64_to_i64,
};

/// Maximum tokens indexed per individual memory note (`CS-37`).
const MAX_TOKENS_PER_NOTE: usize = 256;

/// Summary counters returned by [`LocalMemorySystem::stats`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryMaintenanceStats {
    pub note_count: u64,
    pub blob_count: u64,
    pub blob_bytes: u64,
    pub retained_exchange_count: u64,
    pub retained_payload_bytes: u64,
    pub deleted_scope_count: u64,
    pub rollout_count: u64,
    pub pending_consolidation_count: u64,
    pub index_token_count: u64,
    pub sqlite_page_count: u64,
    pub sqlite_freelist_count: u64,
}

/// Integrity and health report returned by [`LocalMemorySystem::diagnose`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryDiagnosticsReport {
    pub healthy: bool,
    pub integrity_ok: bool,
    pub corrupt_blobs: Vec<String>,
    pub orphaned_blobs: usize,
    pub index_out_of_sync: bool,
    pub issues: Vec<String>,
}

/// Summary returned by [`LocalMemorySystem::rebuild_index`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryIndexRebuildReport {
    pub notes_indexed: usize,
    pub tokens_indexed: usize,
    pub orphaned_blobs_pruned: usize,
}

/// Raw retained exchange row pending Phase 1 rollout extraction.
#[derive(Debug, Clone)]
pub(crate) struct PendingRolloutExchange {
    pub(crate) idempotency_key: String,
    pub(crate) session_id: u64,
    pub(crate) exchange_entry_id: u64,
    pub(crate) payload: Vec<u8>,
}

/// Persisted Phase 1 rollout summary row feeding Phase 2 consolidation.
#[derive(Debug, Clone)]
pub(crate) struct StoredRolloutSummary {
    pub(crate) rollout_key: String,
    pub(crate) summary_text: String,
    pub(crate) consolidated: bool,
}

impl LocalMemorySystem {
    /// Collect storage, rollout-queue, and index statistics for this memory database.
    pub fn stats(&self) -> Result<MemoryMaintenanceStats, SdkError> {
        let conn = self.lock_conn()?;
        let note_count = query_count_u64(&conn, "SELECT COUNT(*) FROM memory_notes")?;
        let blob_count = query_count_u64(&conn, "SELECT COUNT(*) FROM note_blobs")?;
        let blob_bytes = query_count_u64(
            &conn,
            "SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM note_blobs",
        )?;
        let retained_exchange_count =
            query_count_u64(&conn, "SELECT COUNT(*) FROM retained_exchanges")?;
        let retained_payload_bytes = query_count_u64(
            &conn,
            "SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM retained_exchanges WHERE payload IS NOT NULL",
        )?;
        let deleted_scope_count = query_count_u64(&conn, "SELECT COUNT(*) FROM deleted_scopes")?;
        let rollout_count = query_count_u64(&conn, "SELECT COUNT(*) FROM memory_rollouts")?;
        let pending_phase1 = query_count_u64(
            &conn,
            "SELECT COUNT(*) FROM retained_exchanges r
             WHERE r.payload IS NOT NULL
               AND r.scope_key IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM memory_rollouts m WHERE m.rollout_key = r.idempotency_key
               )",
        )?;
        let pending_phase2 = query_count_u64(
            &conn,
            "SELECT COUNT(*) FROM memory_rollouts WHERE consolidated = 0",
        )?;
        let index_token_count = query_count_u64(&conn, "SELECT COUNT(*) FROM memory_note_index")?;
        let sqlite_page_count = query_count_u64(&conn, "PRAGMA page_count;")?;
        let sqlite_freelist_count = query_count_u64(&conn, "PRAGMA freelist_count;")?;

        Ok(MemoryMaintenanceStats {
            note_count,
            blob_count,
            blob_bytes,
            retained_exchange_count,
            retained_payload_bytes,
            deleted_scope_count,
            rollout_count,
            pending_consolidation_count: pending_phase1.saturating_add(pending_phase2),
            index_token_count,
            sqlite_page_count,
            sqlite_freelist_count,
        })
    }

    /// Return the total number of pending Phase 1 and Phase 2 consolidation items queued in the
    /// local memory database.
    pub fn queue_len(&self) -> Result<usize, SdkError> {
        let stats = self.stats()?;
        Ok(usize::try_from(stats.pending_consolidation_count).unwrap_or(usize::MAX))
    }

    /// Run read-only integrity, blob SHA-256 verification, orphan detection, and inverted-index
    /// consistency diagnostics across the memory database.
    pub fn diagnose(&self) -> Result<MemoryDiagnosticsReport, SdkError> {
        let conn = self.lock_conn()?;
        let mut issues = Vec::new();

        let integrity_row: String = conn
            .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
            .map_err(sqlite_err)?;
        let integrity_ok = integrity_row.eq_ignore_ascii_case("ok");
        if !integrity_ok {
            issues.push(format!("SQLite integrity_check failed: {integrity_row}"));
        }

        let mut corrupt_blobs = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT blob_ref, sha256_hex, bytes FROM note_blobs ORDER BY blob_ref ASC")
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (blob_ref, stored_hex, bytes) = row.map_err(sqlite_err)?;
                let actual_hex = hex::encode(Sha256::digest(&bytes));
                let expected_ref = format!("blob:sha256:{actual_hex}");
                if actual_hex != stored_hex || blob_ref != expected_ref {
                    corrupt_blobs.push(blob_ref.clone());
                    issues.push(format!("blob `{blob_ref}` failed SHA-256 verification"));
                }
            }
        }

        let orphaned_blobs_u64 = query_count_u64(
            &conn,
            "SELECT COUNT(*) FROM note_blobs
             WHERE blob_ref NOT IN (SELECT DISTINCT blob_ref FROM memory_notes)",
        )?;
        let orphaned_blobs = usize::try_from(orphaned_blobs_u64).unwrap_or(usize::MAX);
        if orphaned_blobs > 0 {
            issues.push(format!("{orphaned_blobs} orphaned note blob(s) detected"));
        }

        let expected_index_tokens = compute_expected_index_token_count(&conn)?;
        let actual_index_tokens = usize::try_from(query_count_u64(
            &conn,
            "SELECT COUNT(*) FROM memory_note_index",
        )?)
        .unwrap_or(usize::MAX);
        let index_out_of_sync = expected_index_tokens != actual_index_tokens;
        if index_out_of_sync {
            issues.push(format!(
                "memory_note_index out of sync (expected {expected_index_tokens} rows, found {actual_index_tokens})"
            ));
        }

        let healthy =
            integrity_ok && corrupt_blobs.is_empty() && orphaned_blobs == 0 && !index_out_of_sync;

        Ok(MemoryDiagnosticsReport {
            healthy,
            integrity_ok,
            corrupt_blobs,
            orphaned_blobs,
            index_out_of_sync,
            issues,
        })
    }

    /// Transactionally rebuild `memory_note_index` from `memory_notes` and prune any orphaned
    /// rows from `note_blobs`.
    pub fn rebuild_index(&self) -> Result<MemoryIndexRebuildReport, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        tx.execute("DELETE FROM memory_note_index", [])
            .map_err(sqlite_err)?;

        let notes: Vec<(String, String, String)> = {
            let mut stmt = tx
                .prepare("SELECT scope_key, note_key, content FROM memory_notes ORDER BY scope_key ASC, note_key ASC")
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };

        let mut tokens_indexed = 0usize;
        for (skey, note_key, content) in &notes {
            tokens_indexed =
                tokens_indexed.saturating_add(index_note_tx(&tx, skey, note_key, content)?);
        }

        let orphaned_before = query_count_u64_tx(
            &tx,
            "SELECT COUNT(*) FROM note_blobs
             WHERE blob_ref NOT IN (SELECT DISTINCT blob_ref FROM memory_notes)",
        )?;
        prune_orphaned_blobs_tx(&tx)?;

        tx.commit().map_err(sqlite_err)?;

        Ok(MemoryIndexRebuildReport {
            notes_indexed: notes.len(),
            tokens_indexed,
            orphaned_blobs_pruned: usize::try_from(orphaned_before).unwrap_or(usize::MAX),
        })
    }

    /// Transactionally relocate project-scoped memory notes, retained exchanges, rollouts,
    /// inverted-index rows, and deletion markers from `old_root` to `new_root`.
    ///
    /// Matches both exact `old_root` project scopes and nested subdirectories under `old_root`.
    /// Returns the number of relocated scope entries.
    pub fn move_project_scope(&self, old_root: &str, new_root: &str) -> Result<usize, SdkError> {
        let old_trimmed = normalize_project_root(old_root)?;
        let new_trimmed = normalize_project_root(new_root)?;
        if old_trimmed == new_trimmed {
            return Err(SdkError::InvalidArgument(
                "old_root and new_root must be distinct".to_owned(),
            ));
        }

        let old_exact_fingerprint = ContentDigest::sha256_of(old_trimmed.as_bytes());
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let mut scope_remap: Vec<(String, String, String)> = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT DISTINCT scope_key, scope_json FROM memory_notes")
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (skey, scope_json) = row.map_err(sqlite_err)?;
                let scope: ExecutionContextScope = serde_json::from_str(&scope_json)
                    .map_err(|error| SdkError::Internal(format!("corrupt scope_json: {error}")))?;
                if let Some(updated_scope) = relocate_context_scope(
                    &scope,
                    &old_trimmed,
                    &new_trimmed,
                    &old_exact_fingerprint,
                ) {
                    let new_key = scope_key(&updated_scope);
                    let new_json = serde_json::to_string(&updated_scope).map_err(|error| {
                        SdkError::Internal(format!("failed to serialize relocated scope: {error}"))
                    })?;
                    scope_remap.push((skey, new_key, new_json));
                }
            }
        }

        // Also handle project scopes present only in retained_exchanges / deleted_scopes / rollouts.
        let exact_old_key = format!("project:{}", old_exact_fingerprint.as_hex());
        let exact_new_scope = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(new_trimmed.as_bytes()),
            label: Some(new_trimmed.clone()),
        };
        let exact_new_key = scope_key(&exact_new_scope);
        let exact_new_json = serde_json::to_string(&exact_new_scope).map_err(|error| {
            SdkError::Internal(format!("failed to serialize relocated scope: {error}"))
        })?;
        if !scope_remap
            .iter()
            .any(|(old_k, _, _)| old_k == &exact_old_key)
        {
            let exists_elsewhere: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM retained_exchanges WHERE scope_key = ?1
                     UNION SELECT 1 FROM deleted_scopes WHERE scope_key = ?1
                     UNION SELECT 1 FROM scope_erasures WHERE scope_key = ?1
                     UNION SELECT 1 FROM memory_rollouts WHERE scope_key = ?1
                     LIMIT 1",
                    params![exact_old_key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            if exists_elsewhere.is_some() {
                scope_remap.push((exact_old_key, exact_new_key, exact_new_json));
            }
        }

        let mut relocated_count = 0usize;
        for (old_key, new_key, new_json) in &scope_remap {
            let notes_moved = tx
                .execute(
                    "UPDATE OR REPLACE memory_notes
                     SET scope_key = ?1, scope_json = ?2
                     WHERE scope_key = ?3",
                    params![new_key, new_json, old_key],
                )
                .map_err(sqlite_err)?;
            let _idx_moved = tx
                .execute(
                    "UPDATE OR REPLACE memory_note_index
                     SET scope_key = ?1
                     WHERE scope_key = ?2",
                    params![new_key, old_key],
                )
                .map_err(sqlite_err)?;
            let retained_moved = tx
                .execute(
                    "UPDATE retained_exchanges SET scope_key = ?1 WHERE scope_key = ?2",
                    params![new_key, old_key],
                )
                .map_err(sqlite_err)?;
            let rollouts_moved = tx
                .execute(
                    "UPDATE memory_rollouts SET scope_key = ?1 WHERE scope_key = ?2",
                    params![new_key, old_key],
                )
                .map_err(sqlite_err)?;
            let deleted_moved = tx
                .execute(
                    "UPDATE OR REPLACE deleted_scopes
                     SET scope_key = ?1, scope_json = ?2
                     WHERE scope_key = ?3",
                    params![new_key, new_json, old_key],
                )
                .map_err(sqlite_err)?;
            let erasures_moved = tx
                .execute(
                    "UPDATE OR REPLACE scope_erasures SET scope_key = ?1 WHERE scope_key = ?2",
                    params![new_key, old_key],
                )
                .map_err(sqlite_err)?;

            if notes_moved
                .saturating_add(retained_moved)
                .saturating_add(rollouts_moved)
                .saturating_add(deleted_moved)
                .saturating_add(erasures_moved)
                > 0
            {
                relocated_count = relocated_count.saturating_add(1);
            }
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(relocated_count)
    }

    pub(crate) fn load_pending_rollout_exchanges(
        &self,
        scope: &ExecutionContextScope,
        limit: usize,
    ) -> Result<Vec<PendingRolloutExchange>, SdkError> {
        let skey = scope_key(scope);
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT r.idempotency_key, r.session_id, r.exchange_entry_id, r.payload
                 FROM retained_exchanges r
                 WHERE r.scope_key = ?1
                   AND r.payload IS NOT NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM memory_rollouts m WHERE m.rollout_key = r.idempotency_key
                   )
                 ORDER BY r.retained_at ASC, r.rowid ASC
                 LIMIT ?2",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![skey, limit_i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (idempotency_key, sid_i64, entry_i64, payload) = row.map_err(sqlite_err)?;
            out.push(PendingRolloutExchange {
                idempotency_key,
                session_id: i64_to_u64(sid_i64, "session_id")?,
                exchange_entry_id: i64_to_u64(entry_i64, "exchange_entry_id")?,
                payload,
            });
        }
        Ok(out)
    }

    pub(crate) fn record_phase1_rollout(
        &self,
        scope: &ExecutionContextScope,
        rollout_key: &str,
        summary_text: &str,
    ) -> Result<(), SdkError> {
        let skey = scope_key(scope);
        let now_i64 = u64_to_i64(now_unix_ms(), "created_at")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        tx.execute(
            "INSERT INTO memory_rollouts (rollout_key, scope_key, summary_text, created_at, consolidated)
             VALUES (?1, ?2, ?3, ?4, 0)
             ON CONFLICT(rollout_key) DO UPDATE SET
                 summary_text = excluded.summary_text,
                 consolidated = 0",
            params![rollout_key, skey, summary_text, now_i64],
        )
        .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    pub(crate) fn load_rollout_summaries(
        &self,
        scope: &ExecutionContextScope,
        limit: usize,
    ) -> Result<Vec<StoredRolloutSummary>, SdkError> {
        let skey = scope_key(scope);
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT rollout_key, summary_text, consolidated
                 FROM memory_rollouts
                 WHERE scope_key = ?1
                 ORDER BY created_at ASC, rollout_key ASC
                 LIMIT ?2",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![skey, limit_i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (rollout_key, summary_text, consolidated_i64) = row.map_err(sqlite_err)?;
            out.push(StoredRolloutSummary {
                rollout_key,
                summary_text,
                consolidated: consolidated_i64 != 0,
            });
        }
        Ok(out)
    }

    pub(crate) fn mark_rollouts_consolidated(
        &self,
        rollout_keys: &[String],
    ) -> Result<(), SdkError> {
        if rollout_keys.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        for key in rollout_keys {
            tx.execute(
                "UPDATE memory_rollouts SET consolidated = 1 WHERE rollout_key = ?1",
                params![key],
            )
            .map_err(sqlite_err)?;
        }
        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }
}

pub(super) fn index_note_tx(
    tx: &Transaction<'_>,
    skey: &str,
    note_key: &str,
    content: &str,
) -> Result<usize, SdkError> {
    tx.execute(
        "DELETE FROM memory_note_index WHERE scope_key = ?1 AND note_key = ?2",
        params![skey, note_key],
    )
    .map_err(sqlite_err)?;

    let tokens = extract_index_tokens(note_key, content);
    for token in &tokens {
        tx.execute(
            "INSERT OR IGNORE INTO memory_note_index (scope_key, note_key, token)
             VALUES (?1, ?2, ?3)",
            params![skey, note_key, token],
        )
        .map_err(sqlite_err)?;
    }
    Ok(tokens.len())
}

pub(super) fn remove_note_index_tx(
    tx: &Transaction<'_>,
    skey: &str,
    note_key: &str,
) -> Result<(), SdkError> {
    tx.execute(
        "DELETE FROM memory_note_index WHERE scope_key = ?1 AND note_key = ?2",
        params![skey, note_key],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

pub(super) fn remove_scope_index_tx(tx: &Transaction<'_>, skey: &str) -> Result<(), SdkError> {
    tx.execute(
        "DELETE FROM memory_note_index WHERE scope_key = ?1",
        params![skey],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM memory_rollouts WHERE scope_key = ?1",
        params![skey],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn extract_index_tokens(note_key: &str, content: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for source in [note_key, content] {
        for raw_word in source.split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '-') {
            let lowered = raw_word
                .trim_matches(|ch: char| ch == '-' || ch == '_')
                .to_ascii_lowercase();
            if lowered.len() >= 2 && lowered.len() <= 64 {
                tokens.insert(lowered);
                if tokens.len() >= MAX_TOKENS_PER_NOTE {
                    return tokens;
                }
            }
        }
    }
    tokens
}

fn compute_expected_index_token_count(conn: &rusqlite::Connection) -> Result<usize, SdkError> {
    let mut stmt = conn
        .prepare("SELECT note_key, content FROM memory_notes")
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sqlite_err)?;
    let mut total = 0usize;
    for row in rows {
        let (note_key, content) = row.map_err(sqlite_err)?;
        total = total.saturating_add(extract_index_tokens(&note_key, &content).len());
    }
    Ok(total)
}

fn query_count_u64(conn: &rusqlite::Connection, sql: &str) -> Result<u64, SdkError> {
    let value: i64 = conn
        .query_row(sql, [], |row| row.get(0))
        .map_err(sqlite_err)?;
    i64_to_u64(value, sql)
}

fn query_count_u64_tx(tx: &Transaction<'_>, sql: &str) -> Result<u64, SdkError> {
    let value: i64 = tx
        .query_row(sql, [], |row| row.get(0))
        .map_err(sqlite_err)?;
    i64_to_u64(value, sql)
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
    let normalized = trimmed.trim_end_matches(['/', '\\']);
    if normalized.is_empty() {
        Ok(trimmed.to_owned())
    } else {
        Ok(normalized.to_owned())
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
