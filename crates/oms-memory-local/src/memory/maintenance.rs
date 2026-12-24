//! Maintenance diagnostics (`stats`, `diagnose`, `queue_len`, `rebuild_index`) and
//! rollout consolidation state persistence for [`LocalMemorySystem`].

use std::collections::BTreeSet;

use oms_contracts::{BranchId, ContentDigest, ExecutionContextScope, RetentionRecord, SessionId};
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

/// Maximum diagnostic issues or corrupt blob entries collected in one [`MemoryDiagnosticsReport`] (`CS-37`).
const MAX_DIAGNOSE_ISSUES: usize = 1_024;

/// Maximum pending/summary rollout rows loaded in one query (`CS-37`).
const MAX_ROLLOUT_QUERY_LIMIT: usize = 1_024;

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
    pub(crate) session_id: SessionId,
    pub(crate) branch_id: BranchId,
    pub(crate) exchange_entry_id: u64,
    pub(crate) source_created_at_ms: u64,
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
    /// Collect storage, rollout-queue, and index statistics inside a single WAL read snapshot
    /// transaction for consistent point-in-time counts.
    pub fn stats(&self) -> Result<MemoryMaintenanceStats, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sqlite_err)?;

        let note_count = query_count_u64_tx(&tx, "SELECT COUNT(*) FROM memory_notes")?;
        let blob_count = query_count_u64_tx(&tx, "SELECT COUNT(*) FROM note_blobs")?;
        let blob_bytes = query_count_u64_tx(
            &tx,
            "SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM note_blobs",
        )?;
        let retained_exchange_count =
            query_count_u64_tx(&tx, "SELECT COUNT(*) FROM retained_exchanges")?;
        let retained_payload_bytes = query_count_u64_tx(
            &tx,
            "SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM retained_exchanges WHERE payload IS NOT NULL",
        )?;
        let deleted_scope_count = query_count_u64_tx(&tx, "SELECT COUNT(*) FROM deleted_scopes")?;
        let rollout_count = query_count_u64_tx(&tx, "SELECT COUNT(*) FROM memory_rollouts")?;
        let pending_phase1 = query_count_u64_tx(
            &tx,
            "SELECT COUNT(*) FROM retained_exchanges r
             WHERE r.payload IS NOT NULL
               AND r.scope_key IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM memory_rollouts m WHERE m.rollout_key = r.idempotency_key
               )",
        )?;
        let pending_phase2 = query_count_u64_tx(
            &tx,
            "SELECT COUNT(*) FROM memory_rollouts WHERE consolidated = 0",
        )?;
        let index_token_count = query_count_u64_tx(&tx, "SELECT COUNT(*) FROM memory_note_index")?;
        let sqlite_page_count = query_count_u64_tx(&tx, "PRAGMA page_count;")?;
        let sqlite_freelist_count = query_count_u64_tx(&tx, "PRAGMA freelist_count;")?;

        tx.commit().map_err(sqlite_err)?;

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

    /// Run read-only integrity, blob SHA-256 verification, note digest verification, orphan
    /// detection, and exact inverted-index key/token parity diagnostics inside a single WAL
    /// read snapshot transaction.
    pub fn diagnose(&self) -> Result<MemoryDiagnosticsReport, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sqlite_err)?;
        let mut issues = Vec::new();
        let mut corrupt_blobs = Vec::new();

        let integrity_row: String = tx
            .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
            .map_err(sqlite_err)?;
        let integrity_ok = integrity_row.eq_ignore_ascii_case("ok");
        if !integrity_ok {
            push_bounded_issue(
                &mut issues,
                format!("SQLite integrity_check failed: {integrity_row}"),
            );
        }

        {
            let mut stmt = tx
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
                    if corrupt_blobs.len() < MAX_DIAGNOSE_ISSUES {
                        corrupt_blobs.push(blob_ref.clone());
                    }
                    push_bounded_issue(
                        &mut issues,
                        format!("blob `{blob_ref}` failed SHA-256 verification"),
                    );
                }
            }
        }

        let orphaned_blobs_u64 = query_count_u64_tx(
            &tx,
            "SELECT COUNT(*) FROM note_blobs
             WHERE blob_ref NOT IN (SELECT DISTINCT blob_ref FROM memory_notes)",
        )?;
        let orphaned_blobs = usize::try_from(orphaned_blobs_u64).unwrap_or(usize::MAX);
        if orphaned_blobs > 0 {
            push_bounded_issue(
                &mut issues,
                format!("{orphaned_blobs} orphaned note blob(s) detected"),
            );
        }

        // Verify per-note content digest parity AND exact inverted-index token parity (not just
        // total row counts, which could hide equal-count stale vs missing tokens).
        let mut index_out_of_sync = false;
        let mut note_digest_corrupt = false;
        {
            let mut note_stmt = tx
                .prepare(
                    "SELECT scope_key, note_key, content, content_digest, blob_ref
                     FROM memory_notes
                     ORDER BY scope_key ASC, note_key ASC",
                )
                .map_err(sqlite_err)?;
            let mut idx_stmt = tx
                .prepare(
                    "SELECT token FROM memory_note_index
                     WHERE scope_key = ?1 AND note_key = ?2",
                )
                .map_err(sqlite_err)?;

            let note_rows = note_stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })
                .map_err(sqlite_err)?;

            for note_row in note_rows {
                let (skey, note_key, content, stored_digest, blob_ref) =
                    note_row.map_err(sqlite_err)?;
                let actual_digest = ContentDigest::sha256_of(content.as_bytes());
                let expected_ref = format!("blob:sha256:{}", actual_digest.as_hex());
                if stored_digest != actual_digest.as_hex() || blob_ref != expected_ref {
                    note_digest_corrupt = true;
                    if corrupt_blobs.len() < MAX_DIAGNOSE_ISSUES {
                        corrupt_blobs.push(blob_ref.clone());
                    }
                    push_bounded_issue(
                        &mut issues,
                        format!("note `{skey}/{note_key}` digest/blob_ref mismatch"),
                    );
                }

                let expected_tokens = extract_index_tokens(&note_key, &content);
                let actual_tokens: BTreeSet<String> = idx_stmt
                    .query_map(params![&skey, &note_key], |row| row.get::<_, String>(0))
                    .map_err(sqlite_err)?
                    .collect::<Result<_, _>>()
                    .map_err(sqlite_err)?;
                if expected_tokens != actual_tokens {
                    index_out_of_sync = true;
                    push_bounded_issue(
                        &mut issues,
                        format!("memory_note_index out of sync for note `{skey}/{note_key}`"),
                    );
                }
            }
        }

        // Check for orphaned index rows whose `(scope_key, note_key)` no longer exists in `memory_notes`.
        let orphan_index_rows = query_count_u64_tx(
            &tx,
            "SELECT COUNT(*) FROM memory_note_index i
             WHERE NOT EXISTS (
                 SELECT 1 FROM memory_notes n
                 WHERE n.scope_key = i.scope_key AND n.note_key = i.note_key
             )",
        )?;
        if orphan_index_rows > 0 {
            index_out_of_sync = true;
            push_bounded_issue(
                &mut issues,
                format!("memory_note_index has {orphan_index_rows} orphaned row(s)"),
            );
        }

        tx.commit().map_err(sqlite_err)?;

        let healthy = integrity_ok
            && !note_digest_corrupt
            && corrupt_blobs.is_empty()
            && orphaned_blobs == 0
            && !index_out_of_sync;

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

    pub(crate) fn load_pending_rollout_exchanges(
        &self,
        scope: &ExecutionContextScope,
        limit: usize,
    ) -> Result<Vec<PendingRolloutExchange>, SdkError> {
        let skey = scope_key(scope);
        let bounded_limit = limit.min(MAX_ROLLOUT_QUERY_LIMIT);
        let limit_i64 = i64::try_from(bounded_limit).unwrap_or(i64::MAX);
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT r.idempotency_key, r.session_id, r.branch_id, r.exchange_entry_id, r.record_json, r.retained_at, r.payload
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
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                ))
            })
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (
                idempotency_key,
                sid_i64,
                bid_i64,
                entry_i64,
                record_json,
                retained_at_i64,
                payload,
            ) = row.map_err(sqlite_err)?;
            let source_created_at_ms = serde_json::from_str::<RetentionRecord>(&record_json)
                .map_or_else(
                    |_| i64_to_u64(retained_at_i64, "retained_at").unwrap_or(0),
                    |rec| rec.created_at_unix_ms,
                );
            out.push(PendingRolloutExchange {
                idempotency_key,
                session_id: SessionId::new(i64_to_u64(sid_i64, "session_id")?),
                branch_id: BranchId::new(i64_to_u64(bid_i64, "branch_id")?),
                exchange_entry_id: i64_to_u64(entry_i64, "exchange_entry_id")?,
                source_created_at_ms,
                payload,
            });
        }
        Ok(out)
    }

    /// Record a Phase 1 rollout summary inside an immediate transaction, strictly refusing to
    /// resurrect scopes or sessions deleted concurrently (`deleted_scopes` / `scope_erasures` /
    /// vanished `retained_exchanges` source row). Returns `Ok(true)` if recorded, `Ok(false)` if
    /// skipped because the originating session or exchange was concurrently deleted.
    pub(crate) fn record_phase1_rollout(
        &self,
        scope: &ExecutionContextScope,
        rollout_key: &str,
        session_id: SessionId,
        branch_id: BranchId,
        source_created_at_ms: u64,
        summary_text: &str,
    ) -> Result<bool, SdkError> {
        let skey = scope_key(scope);
        let session_key = scope_key(&ExecutionContextScope::Session {
            session_id,
            branch_id,
        });
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let bid_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let source_created_i64 = u64_to_i64(source_created_at_ms, "source_created_at")?;
        let now_i64 = u64_to_i64(now_unix_ms(), "created_at")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // Fail closed if the target scope itself was deleted concurrently.
        let target_deleted: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM deleted_scopes WHERE scope_key = ?1",
                params![skey],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if target_deleted.is_some() {
            return Err(SdkError::MemoryDeleted(format!(
                "refusing to record rollout `{rollout_key}` into deleted scope `{skey}`"
            )));
        }

        // Check if either the target scope or originating session was erased at/after this exchange.
        let erased: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM scope_erasures WHERE scope_key IN (?1, ?2) AND erased_at >= ?3",
                params![skey, session_key, source_created_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if erased.is_some() {
            return Ok(false);
        }

        // Also skip if the originating session scope is currently marked deleted or the retained
        // exchange row was deleted concurrently while Phase 1 summarization was in flight.
        let session_deleted: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM deleted_scopes WHERE scope_key = ?1",
                params![session_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if session_deleted.is_some() {
            return Ok(false);
        }

        let source_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM retained_exchanges
                 WHERE idempotency_key = ?1 AND scope_key = ?2",
                params![rollout_key, skey],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if source_exists.is_none() {
            return Ok(false);
        }

        tx.execute(
            "INSERT INTO memory_rollouts
                (rollout_key, scope_key, session_id, branch_id, source_created_at, summary_text, created_at, consolidated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)
             ON CONFLICT(rollout_key) DO UPDATE SET
                 session_id = excluded.session_id,
                 branch_id = excluded.branch_id,
                 source_created_at = excluded.source_created_at,
                 summary_text = excluded.summary_text,
                 consolidated = 0",
            params![
                rollout_key,
                skey,
                sid_i64,
                bid_i64,
                source_created_i64,
                summary_text,
                now_i64
            ],
        )
        .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(true)
    }

    /// Load up to `limit` rollout summaries for Phase 2 consolidation, prioritizing unconsolidated
    /// (`consolidated = 0`) and newest rows FIRST so scopes with >256 rollouts never starve or
    /// livelock. Returned rows are ordered deterministically (chronological ascending).
    pub(crate) fn load_rollout_summaries(
        &self,
        scope: &ExecutionContextScope,
        limit: usize,
    ) -> Result<Vec<StoredRolloutSummary>, SdkError> {
        let skey = scope_key(scope);
        let bounded_limit = limit.min(MAX_ROLLOUT_QUERY_LIMIT);
        let limit_i64 = i64::try_from(bounded_limit).unwrap_or(i64::MAX);
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT rollout_key, summary_text, consolidated, created_at
                 FROM memory_rollouts
                 WHERE scope_key = ?1
                 ORDER BY consolidated ASC, created_at DESC, rollout_key DESC
                 LIMIT ?2",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![skey, limit_i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(sqlite_err)?;
        let mut raw_rows = Vec::new();
        for row in rows {
            raw_rows.push(row.map_err(sqlite_err)?);
        }
        // Sort selected window chronologically ascending for stable Markdown rendering.
        raw_rows.sort_by(|left, right| left.3.cmp(&right.3).then_with(|| left.0.cmp(&right.0)));
        Ok(raw_rows
            .into_iter()
            .map(
                |(rollout_key, summary_text, consolidated_i64, _)| StoredRolloutSummary {
                    rollout_key,
                    summary_text,
                    consolidated: consolidated_i64 != 0,
                },
            )
            .collect())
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

fn push_bounded_issue(issues: &mut Vec<String>, message: String) {
    if issues.len() < MAX_DIAGNOSE_ISSUES {
        issues.push(message);
    }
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

fn query_count_u64_tx(tx: &Transaction<'_>, sql: &str) -> Result<u64, SdkError> {
    let value: i64 = tx
        .query_row(sql, [], |row| row.get(0))
        .map_err(sqlite_err)?;
    i64_to_u64(value, sql)
}
