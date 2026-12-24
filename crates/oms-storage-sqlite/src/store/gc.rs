//! Transactional on-disk storage garbage collection (`gc`, `[P1-02]`).
//!
//! Safely sweeps unreferenced `blob_scopes` / `blobs`, optionally strips provider replay
//! payloads, optionally prunes unpinned cold sessions older than `archive_older_than_days`,
//! and optionally runs `PRAGMA wal_checkpoint(TRUNCATE)`. Supports exact dry-run simulation
//! (rolling back inside `BEGIN IMMEDIATE` without modifying the database) and atomic apply.

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::{SessionHeader, SessionId};
use oms_sdk::SdkError;
use rusqlite::{Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSessionStore,
    blobs::{referenced_blobs_tx, release_blob_scope_tx},
};
use crate::schema::{
    MoveState, UNSCOPED_BLOB_SCOPE, i64_to_u64, now_unix_ms, session_blob_scope, sqlite_err,
    u64_to_i64,
};

const MILLIS_PER_DAY: u64 = 24 * 60 * 60 * 1_000;

/// Options controlling [`SqliteSessionStore::garbage_collect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GarbageCollectOptions {
    /// When `true` (default), compute exact reclaimed counts/bytes inside a rolled-back
    /// transaction without mutating the database.
    pub dry_run: bool,
    /// When `true`, strip provider replay attachments (`replay_attachments`) and their
    /// unreferenced payload blobs from `Active` sessions.
    pub strip_replay_payloads: bool,
    /// When `Some(days)`, prune unpinned `Active` sessions whose `updated_at_unix_ms` is older
    /// than `days` days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_older_than_days: Option<u64>,
    /// When `true` and `!dry_run`, run `PRAGMA wal_checkpoint(TRUNCATE)` after committing.
    pub checkpoint_wal: bool,
}

impl Default for GarbageCollectOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            strip_replay_payloads: false,
            archive_older_than_days: None,
            checkpoint_wal: false,
        }
    }
}

/// Summary report returned by [`SqliteSessionStore::garbage_collect`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GarbageCollectReport {
    pub dry_run: bool,
    pub unreferenced_blob_scopes_removed: usize,
    pub unreferenced_blobs_removed: usize,
    pub freed_blob_bytes: u64,
    pub stripped_replay_attachments: usize,
    pub stripped_replay_bytes: u64,
    pub archived_sessions_pruned: usize,
    pub wal_checkpointed: bool,
    pub wal_busy_frames: u64,
    pub wal_log_frames: u64,
    pub wal_checkpointed_frames: u64,
}

impl SqliteSessionStore {
    /// Run transactional storage garbage collection using the current wall-clock time.
    pub fn garbage_collect(
        &self,
        options: &GarbageCollectOptions,
    ) -> Result<GarbageCollectReport, SdkError> {
        self.garbage_collect_at(options, now_unix_ms())
    }

    /// Run transactional storage garbage collection evaluated at explicit `now_unix_ms`.
    ///
    /// - Never mutates or prunes sessions whose `move_state != Active` (protects 2PC moves).
    /// - Never prunes pinned sessions when `archive_older_than_days` is set.
    /// - When `options.dry_run` is `true`, computes exact counts/bytes inside a `BEGIN IMMEDIATE`
    ///   transaction and rolls it back so zero bytes are changed.
    pub fn garbage_collect_at(
        &self,
        options: &GarbageCollectOptions,
        now_unix_ms: u64,
    ) -> Result<GarbageCollectReport, SdkError> {
        let mut report = GarbageCollectReport {
            dry_run: options.dry_run,
            ..GarbageCollectReport::default()
        };

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Load all sessions with their move_state, pinned flag, and updated_at timestamp.
        let sessions = load_session_gc_info_tx(&tx)?;
        let mut protected_sessions: BTreeSet<SessionId> = BTreeSet::new();
        for info in &sessions {
            if !info.move_state.permits_mutation() {
                protected_sessions.insert(info.session_id);
            }
        }

        // 2. Optional cold-archive pruning of unpinned `Active` sessions older than `days`.
        let mut pruned_session_ids: BTreeSet<SessionId> = BTreeSet::new();
        if let Some(days) = options.archive_older_than_days {
            let age_ms = days.checked_mul(MILLIS_PER_DAY).ok_or_else(|| {
                SdkError::InvalidArgument(format!(
                    "archive_older_than_days `{days}` overflows millisecond calculation"
                ))
            })?;
            let cutoff_ms = now_unix_ms.saturating_sub(age_ms);
            for info in &sessions {
                if info.move_state.permits_mutation()
                    && !info.pinned
                    && info.updated_at_unix_ms <= cutoff_ms
                {
                    let sid_i64 = u64_to_i64(info.session_id.as_u64(), "session_id")?;
                    tx.execute(
                        "DELETE FROM sessions WHERE session_id = ?1",
                        params![sid_i64],
                    )
                    .map_err(sqlite_err)?;
                    pruned_session_ids.insert(info.session_id);
                    report.archived_sessions_pruned =
                        report.archived_sessions_pruned.saturating_add(1);
                }
            }
        }

        // 3. Optional stripping of provider replay attachments on remaining `Active` sessions.
        if options.strip_replay_payloads {
            for info in &sessions {
                if !info.move_state.permits_mutation()
                    || pruned_session_ids.contains(&info.session_id)
                {
                    continue;
                }
                let sid_i64 = u64_to_i64(info.session_id.as_u64(), "session_id")?;
                let scope = session_blob_scope(info.session_id);

                let replay_refs: Vec<String> = {
                    let mut stmt = tx
                        .prepare("SELECT payload_ref FROM replay_attachments WHERE session_id = ?1")
                        .map_err(sqlite_err)?;
                    let rows = stmt
                        .query_map(params![sid_i64], |row| row.get::<_, String>(0))
                        .map_err(sqlite_err)?;
                    rows.collect::<Result<_, _>>().map_err(sqlite_err)?
                };
                if replay_refs.is_empty() {
                    continue;
                }

                let deleted_rows = tx
                    .execute(
                        "DELETE FROM replay_attachments WHERE session_id = ?1",
                        params![sid_i64],
                    )
                    .map_err(sqlite_err)?;
                report.stripped_replay_attachments = report
                    .stripped_replay_attachments
                    .saturating_add(deleted_rows);

                // Release any replay payload blob no longer referenced by other session tables.
                let still_referenced = referenced_blobs_tx(&tx, sid_i64, &scope)?;
                let unique_replay_refs: BTreeSet<String> = replay_refs.into_iter().collect();
                for blob_ref in unique_replay_refs {
                    if !still_referenced.contains(&blob_ref) {
                        let scope_existed: bool = tx
                            .query_row(
                                "SELECT EXISTS(SELECT 1 FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2)",
                                params![blob_ref, scope],
                                |row| row.get::<_, i64>(0),
                            )
                            .map_err(sqlite_err)?
                            != 0;
                        if scope_existed {
                            report.unreferenced_blob_scopes_removed =
                                report.unreferenced_blob_scopes_removed.saturating_add(1);
                            if let Some(freed) = release_blob_scope_tx(&tx, &blob_ref, &scope)? {
                                report.unreferenced_blobs_removed =
                                    report.unreferenced_blobs_removed.saturating_add(1);
                                report.freed_blob_bytes =
                                    report.freed_blob_bytes.saturating_add(freed);
                                report.stripped_replay_bytes =
                                    report.stripped_replay_bytes.saturating_add(freed);
                            }
                        }
                    }
                }
            }
        }

        // 4. Sweep unreferenced `blob_scopes` across live and deleted sessions (skipping frozen/2PC
        //    sessions and preserving unscoped blobs).
        let live_sessions: BTreeMap<SessionId, MoveState> = load_session_gc_info_tx(&tx)?
            .into_iter()
            .map(|info| (info.session_id, info.move_state))
            .collect();

        let all_scope_rows: Vec<(String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT blob_ref, session_scope FROM blob_scopes ORDER BY session_scope ASC, blob_ref ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };

        let mut referenced_by_session: BTreeMap<SessionId, BTreeSet<String>> = BTreeMap::new();
        for (blob_ref, scope_name) in all_scope_rows {
            if scope_name == UNSCOPED_BLOB_SCOPE {
                continue;
            }
            if let Some(session_id) = parse_session_scope(&scope_name) {
                if protected_sessions.contains(&session_id) {
                    continue;
                }
                match live_sessions.get(&session_id) {
                    None => {
                        // Session was deleted or cold-archived: its session scope is orphaned.
                        report.unreferenced_blob_scopes_removed =
                            report.unreferenced_blob_scopes_removed.saturating_add(1);
                        if let Some(freed) = release_blob_scope_tx(&tx, &blob_ref, &scope_name)? {
                            report.unreferenced_blobs_removed =
                                report.unreferenced_blobs_removed.saturating_add(1);
                            report.freed_blob_bytes = report.freed_blob_bytes.saturating_add(freed);
                        }
                    }
                    Some(move_state) if move_state.permits_mutation() => {
                        let refs = match referenced_by_session.entry(session_id) {
                            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                            std::collections::btree_map::Entry::Vacant(entry) => {
                                let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
                                let computed = referenced_blobs_tx(&tx, sid_i64, &scope_name)?;
                                entry.insert(computed)
                            }
                        };
                        if !refs.contains(&blob_ref) {
                            report.unreferenced_blob_scopes_removed =
                                report.unreferenced_blob_scopes_removed.saturating_add(1);
                            if let Some(freed) = release_blob_scope_tx(&tx, &blob_ref, &scope_name)?
                            {
                                report.unreferenced_blobs_removed =
                                    report.unreferenced_blobs_removed.saturating_add(1);
                                report.freed_blob_bytes =
                                    report.freed_blob_bytes.saturating_add(freed);
                            }
                        }
                    }
                    Some(_) => {}
                }
            }
        }

        // Also sweep any orphaned `blobs` rows that have zero remaining `blob_scopes` rows.
        let orphan_blob_rows: Vec<(String, i64)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT blob_ref, LENGTH(bytes) FROM blobs
                     WHERE NOT EXISTS (SELECT 1 FROM blob_scopes WHERE blob_scopes.blob_ref = blobs.blob_ref)",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };
        for (orphan_ref, byte_len) in orphan_blob_rows {
            tx.execute("DELETE FROM blobs WHERE blob_ref = ?1", params![orphan_ref])
                .map_err(sqlite_err)?;
            report.unreferenced_blobs_removed = report.unreferenced_blobs_removed.saturating_add(1);
            report.freed_blob_bytes = report
                .freed_blob_bytes
                .saturating_add(i64_to_u64(byte_len, "LENGTH(bytes)")?);
        }

        if options.dry_run {
            tx.rollback().map_err(sqlite_err)?;
            return Ok(report);
        }

        tx.commit().map_err(sqlite_err)?;

        if options.checkpoint_wal {
            let (busy, log, checkpointed): (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(sqlite_err)?;
            report.wal_checkpointed = true;
            report.wal_busy_frames = u64::try_from(busy).unwrap_or(0);
            report.wal_log_frames = u64::try_from(log).unwrap_or(0);
            report.wal_checkpointed_frames = u64::try_from(checkpointed).unwrap_or(0);
        }

        Ok(report)
    }
}

struct SessionGcInfo {
    session_id: SessionId,
    move_state: MoveState,
    pinned: bool,
    updated_at_unix_ms: u64,
}

fn load_session_gc_info_tx(tx: &Transaction<'_>) -> Result<Vec<SessionGcInfo>, SdkError> {
    let mut stmt = tx
        .prepare("SELECT session_id, header_json, move_state, pinned FROM sessions ORDER BY session_id ASC")
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (sid_i64, header_json, move_state_str, pinned_i64) = row.map_err(sqlite_err)?;
        let header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        out.push(SessionGcInfo {
            session_id: SessionId::new(i64_to_u64(sid_i64, "session_id")?),
            move_state: MoveState::from_db_str(&move_state_str)?,
            pinned: pinned_i64 != 0,
            updated_at_unix_ms: header.updated_at_unix_ms,
        });
    }
    Ok(out)
}

fn parse_session_scope(scope: &str) -> Option<SessionId> {
    scope
        .strip_prefix("session:")
        .and_then(|id| id.parse::<u64>().ok())
        .filter(|&id| id >= 1)
        .map(SessionId::new)
}
