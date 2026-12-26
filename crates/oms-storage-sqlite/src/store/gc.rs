//! Transactional on-disk storage garbage collection (`gc`).
//!
//! Safely sweeps unreferenced `blob_scopes` / `blobs` (honoring `stored_at` grace periods),
//! optionally strips provider replay payloads (bumping `lease_epoch`/`revision` and invalidating
//! `continuation_json`), optionally deletes unpinned cold sessions older than
//! `delete_older_than_days` (recording `deleted_sessions` tombstones, advancing monotonic session
//! ID counters, and preserving `session_move_tx_history` for 2PC replay protection), and
//! optionally runs `PRAGMA wal_checkpoint(TRUNCATE)`.

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::{LeaseEpoch, ReplayAttachment, SessionHeader, SessionId};
use oms_sdk::SdkError;
use rusqlite::{Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    SqliteSessionStore,
    blobs::{
        COLLECTION_GRACE_MS, referenced_blobs_excluding_journal_replays_tx, referenced_blobs_tx,
        release_blob_scope_tx, session_id_from_blob_scope,
    },
    store_counters::advance_session_id_counter_tx,
};
use crate::schema::{
    MoveState, UNSCOPED_BLOB_SCOPE, deterministic_session_uuid, i64_to_u64, now_unix_ms,
    session_blob_scope, sqlite_err, u64_to_i64,
};

const MILLIS_PER_DAY: u64 = 24 * 60 * 60 * 1_000;

/// Default grace period protecting freshly staged blobs for active turns (24 hours).
pub const DEFAULT_BLOB_GRACE_PERIOD_MS: u64 = COLLECTION_GRACE_MS;

const fn default_blob_grace_period_ms() -> u64 {
    DEFAULT_BLOB_GRACE_PERIOD_MS
}

/// Options controlling [`SqliteSessionStore::garbage_collect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GarbageCollectOptions {
    /// When `true` (default), compute exact reclaimed counts/bytes inside a rolled-back
    /// transaction without mutating the database.
    pub dry_run: bool,
    /// When `true`, strip provider replay attachments (`replay_attachments`) and their
    /// unreferenced payload blobs from unleased `Active` sessions (bumping `lease_epoch` and
    /// clearing `continuation_json`). Sessions that were used within `blob_grace_period_ms` are
    /// left alone, because one that was opened without `oms-daemon` has no lease.
    pub strip_replay_payloads: bool,
    /// When `Some(days)` (`days >= 1`), permanently delete unpinned, unleased `Active` sessions
    /// whose `updated_at_unix_ms` is older than `days` days (no archive copy is retained).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_older_than_days: Option<u64>,
    /// When `true` and `!dry_run`, run `PRAGMA wal_checkpoint(TRUNCATE)` after committing.
    pub checkpoint_wal: bool,
    /// Grace period in milliseconds protecting recently staged unreferenced blobs on live
    /// sessions (defaults to [`DEFAULT_BLOB_GRACE_PERIOD_MS`] = 24 hours).
    #[serde(default = "default_blob_grace_period_ms")]
    pub blob_grace_period_ms: u64,
    /// Sessions currently holding live leases in `oms-daemon` that GC must never prune or mutate.
    #[serde(default)]
    pub active_leased_sessions: BTreeSet<SessionId>,
}

impl Default for GarbageCollectOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            strip_replay_payloads: false,
            delete_older_than_days: None,
            checkpoint_wal: false,
            blob_grace_period_ms: DEFAULT_BLOB_GRACE_PERIOD_MS,
            active_leased_sessions: BTreeSet::new(),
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
    pub deleted_sessions: usize,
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
    /// - Never mutates or prunes sessions whose `move_state != Active` or that appear in
    ///   `options.active_leased_sessions`.
    /// - Never deletes pinned sessions when `delete_older_than_days` is set, and rejects
    ///   `delete_older_than_days == Some(0)` fail-closed.
    /// - Honors `blob_scopes.stored_at` grace periods on live sessions so freshly staged blobs
    ///   for active turns are never destroyed.
    /// - Bumps `lease_epoch` and `revision` and clears `continuation_json` whenever replay
    ///   attachments are stripped from a session (`R13`).
    ///   Its `updated_at_unix_ms` stays, because maintenance is no use of the session.
    /// - When `options.dry_run` is `true`, computes exact counts/bytes inside a `BEGIN IMMEDIATE`
    ///   transaction and rolls it back so zero bytes are changed.
    pub fn garbage_collect_at(
        &self,
        options: &GarbageCollectOptions,
        now_unix_ms: u64,
    ) -> Result<GarbageCollectReport, SdkError> {
        if options.delete_older_than_days == Some(0) {
            return Err(SdkError::InvalidArgument(
                "delete_older_than_days must be at least 1".to_owned(),
            ));
        }

        let mut report = GarbageCollectReport {
            dry_run: options.dry_run,
            ..GarbageCollectReport::default()
        };

        let now_i64 = u64_to_i64(now_unix_ms, "now_unix_ms")?;
        let blob_grace_cutoff_ms = now_unix_ms.saturating_sub(options.blob_grace_period_ms);

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Load all sessions with their move_state, lease_epoch, revision, pinned flag, and updated_at.
        let sessions = load_session_gc_info_tx(&tx)?;
        let mut protected_sessions: BTreeSet<SessionId> = options.active_leased_sessions.clone();
        for info in &sessions {
            if !info.move_state.permits_mutation() {
                protected_sessions.insert(info.session_id);
            }
        }

        // 2. Optional permanent deletion of unpinned, unleased `Active` sessions older than `days`.
        let mut pruned_session_ids: BTreeSet<SessionId> = BTreeSet::new();
        if let Some(days) = options.delete_older_than_days {
            let age_ms = days.checked_mul(MILLIS_PER_DAY).ok_or_else(|| {
                SdkError::InvalidArgument(format!(
                    "delete_older_than_days `{days}` overflows millisecond calculation"
                ))
            })?;
            let cutoff_ms = now_unix_ms.saturating_sub(age_ms);
            for info in &sessions {
                if !protected_sessions.contains(&info.session_id)
                    && info.move_state.permits_mutation()
                    && !info.pinned
                    && info.updated_at_unix_ms <= cutoff_ms
                {
                    let sid_i64 = u64_to_i64(info.session_id.as_u64(), "session_id")?;
                    // Deleting from `sessions` cascades across transcript, journal, receipts,
                    // retention, replay attachments, branch_metadata, entry_labels,
                    // session_checkpoints, session_notes, and context_reset_boundaries.
                    // Keep `session_move_tx_history` intact, record a `deleted_sessions`
                    // tombstone (`was_moved_out = 0`), and advance the monotonic session ID
                    // counter so delayed 2PC prepares, imports, or creates can never resurrect
                    // the deleted session ID or UUID.
                    tx.execute(
                        "DELETE FROM sessions WHERE session_id = ?1",
                        params![sid_i64],
                    )
                    .map_err(sqlite_err)?;
                    tx.execute(
                        "DELETE FROM session_move_node_state WHERE session_id = ?1",
                        params![sid_i64],
                    )
                    .map_err(sqlite_err)?;
                    let tombstone_uuid = info
                        .session_uuid
                        .clone()
                        .unwrap_or_else(|| deterministic_session_uuid(info.session_id));
                    tx.execute(
                        "INSERT OR REPLACE INTO deleted_sessions (session_id, session_uuid, deleted_at, was_moved_out)
                         VALUES (?1, ?2, ?3, 0)",
                        params![sid_i64, tombstone_uuid, now_i64],
                    )
                    .map_err(sqlite_err)?;
                    advance_session_id_counter_tx(&tx, info.session_id)?;
                    pruned_session_ids.insert(info.session_id);
                    report.deleted_sessions = report.deleted_sessions.saturating_add(1);
                }
            }
        }

        // 3. Optional stripping of provider replay attachments on remaining unleased `Active` sessions.
        if options.strip_replay_payloads {
            for info in &sessions {
                let was_used_recently = options.blob_grace_period_ms > 0
                    && info.updated_at_unix_ms > blob_grace_cutoff_ms;
                if protected_sessions.contains(&info.session_id)
                    || !info.move_state.permits_mutation()
                    || pruned_session_ids.contains(&info.session_id)
                    || was_used_recently
                {
                    continue;
                }
                let sid_i64 = u64_to_i64(info.session_id.as_u64(), "session_id")?;
                let scope = session_blob_scope(info.session_id);

                let mut unique_replay_refs: BTreeSet<String> = {
                    let mut stmt = tx
                        .prepare("SELECT payload_ref FROM replay_attachments WHERE session_id = ?1")
                        .map_err(sqlite_err)?;
                    let rows = stmt
                        .query_map(params![sid_i64], |row| row.get::<_, String>(0))
                        .map_err(sqlite_err)?;
                    rows.collect::<Result<_, _>>().map_err(sqlite_err)?
                };
                // Also include replay payload refs embedded in `execution_journal`
                // (`payload_json.turn_result.replay_attachments`) from real runtime turns.
                {
                    let mut stmt = tx
                        .prepare(
                            "SELECT attachments FROM (
                                 SELECT json_extract(entry_json, '$.payload_json.turn_result.replay_attachments')
                                     AS attachments
                                 FROM execution_journal
                                 WHERE session_id = ?1
                             )
                             WHERE attachments IS NOT NULL",
                        )
                        .map_err(sqlite_err)?;
                    let rows = stmt
                        .query_map(params![sid_i64], |row| row.get::<_, String>(0))
                        .map_err(sqlite_err)?;
                    for row in rows {
                        let json_arr = row.map_err(sqlite_err)?;
                        if let Ok(attachments) =
                            serde_json::from_str::<Vec<ReplayAttachment>>(&json_arr)
                        {
                            for attachment in attachments {
                                unique_replay_refs
                                    .insert(attachment.payload_ref.as_str().to_owned());
                            }
                        }
                    }
                }
                if unique_replay_refs.is_empty() {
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

                // Exclude `payload_json.turn_result.replay_attachments` inside `execution_journal`
                // while still preserving any blob referenced by canonical transcript, tool outputs,
                // request plans, receipts, or retention records.
                let still_referenced =
                    referenced_blobs_excluding_journal_replays_tx(&tx, sid_i64, &scope)?;
                let mut releasable_refs = Vec::new();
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
                            releasable_refs.push(blob_ref);
                        }
                    }
                }
                if deleted_rows == 0 && releasable_refs.is_empty() {
                    continue;
                }

                // Bump lease_epoch & revision and invalidate continuation_json so no stale writer
                // or previous_response_id can reference stripped replay attachments (R13).
                let next_epoch = info.lease_epoch.checked_next()?;
                let next_rev = info.revision.checked_add(1).ok_or_else(|| {
                    SdkError::Internal(format!(
                        "revision overflow stripping replay payloads on session {}",
                        info.session_id
                    ))
                })?;
                let mut updated_header = info.header.clone();
                updated_header.lease_epoch = next_epoch;
                updated_header.revision = next_rev;
                let header_json = serde_json::to_string(&updated_header).map_err(|error| {
                    SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
                })?;
                tx.execute(
                    "UPDATE sessions
                     SET header_json = ?1,
                         revision = ?2,
                         lease_epoch = ?3,
                         continuation_json = NULL
                     WHERE session_id = ?4",
                    params![
                        header_json,
                        u64_to_i64(next_rev, "revision")?,
                        u64_to_i64(next_epoch.as_u64(), "lease_epoch")?,
                        sid_i64,
                    ],
                )
                .map_err(sqlite_err)?;

                for blob_ref in releasable_refs {
                    report.unreferenced_blob_scopes_removed =
                        report.unreferenced_blob_scopes_removed.saturating_add(1);
                    if let Some(freed) = release_blob_scope_tx(&tx, &blob_ref, &scope)? {
                        report.unreferenced_blobs_removed =
                            report.unreferenced_blobs_removed.saturating_add(1);
                        report.freed_blob_bytes = report.freed_blob_bytes.saturating_add(freed);
                        report.stripped_replay_bytes =
                            report.stripped_replay_bytes.saturating_add(freed);
                    }
                }
            }
        }

        // 4. Sweep unreferenced `blob_scopes` across live and deleted sessions (including
        //    `scope:session:<id>:branch:<bid>` scopes), skipping protected sessions and honoring
        //    `stored_at` grace periods on live sessions.
        let live_sessions: BTreeMap<SessionId, MoveState> = load_session_gc_info_tx(&tx)?
            .into_iter()
            .map(|info| (info.session_id, info.move_state))
            .collect();

        let all_scope_rows: Vec<(String, String, i64)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT blob_ref, session_scope, stored_at
                     FROM blob_scopes
                     ORDER BY session_scope ASC, blob_ref ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };

        let mut referenced_by_scope: BTreeMap<(SessionId, String), BTreeSet<String>> =
            BTreeMap::new();
        for (blob_ref, scope_name, stored_at_i64) in all_scope_rows {
            if scope_name == UNSCOPED_BLOB_SCOPE {
                continue;
            }
            let Some(session_id) = session_id_from_blob_scope(&scope_name) else {
                continue;
            };
            if protected_sessions.contains(&session_id) {
                continue;
            }
            match live_sessions.get(&session_id) {
                None => {
                    // Session was deleted or cold-archived: its session & branch scopes are orphaned.
                    report.unreferenced_blob_scopes_removed =
                        report.unreferenced_blob_scopes_removed.saturating_add(1);
                    if let Some(freed) = release_blob_scope_tx(&tx, &blob_ref, &scope_name)? {
                        report.unreferenced_blobs_removed =
                            report.unreferenced_blobs_removed.saturating_add(1);
                        report.freed_blob_bytes = report.freed_blob_bytes.saturating_add(freed);
                    }
                }
                Some(move_state) if move_state.permits_mutation() => {
                    let stored_at = u64::try_from(stored_at_i64).unwrap_or(0);
                    if options.blob_grace_period_ms > 0 {
                        if stored_at == 0 {
                            // Unknown age: start its grace period now rather than sweeping early.
                            tx.execute(
                                "UPDATE blob_scopes SET stored_at = ?1
                                 WHERE blob_ref = ?2 AND session_scope = ?3 AND stored_at = 0",
                                params![now_i64, blob_ref, scope_name],
                            )
                            .map_err(sqlite_err)?;
                            continue;
                        }
                        if stored_at > blob_grace_cutoff_ms {
                            continue;
                        }
                    }

                    let cache_key = (session_id, scope_name.clone());
                    let refs = match referenced_by_scope.entry(cache_key) {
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
                        if let Some(freed) = release_blob_scope_tx(&tx, &blob_ref, &scope_name)? {
                            report.unreferenced_blobs_removed =
                                report.unreferenced_blobs_removed.saturating_add(1);
                            report.freed_blob_bytes = report.freed_blob_bytes.saturating_add(freed);
                        }
                    }
                }
                Some(_) => {}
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
            report.wal_checkpointed =
                busy == 0 && log >= 0 && checkpointed >= 0 && checkpointed >= log;
            report.wal_busy_frames = u64::try_from(busy).unwrap_or(0);
            report.wal_log_frames = u64::try_from(log).unwrap_or(0);
            report.wal_checkpointed_frames = u64::try_from(checkpointed).unwrap_or(0);
        }

        Ok(report)
    }
}

struct SessionGcInfo {
    session_id: SessionId,
    session_uuid: Option<String>,
    header: SessionHeader,
    revision: u64,
    lease_epoch: LeaseEpoch,
    move_state: MoveState,
    pinned: bool,
    updated_at_unix_ms: u64,
}

fn load_session_gc_info_tx(tx: &Transaction<'_>) -> Result<Vec<SessionGcInfo>, SdkError> {
    let mut stmt = tx
        .prepare(
            "SELECT session_id, header_json, revision, lease_epoch, move_state, pinned, session_uuid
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
                row.get::<_, i64>(5)?,
                row.get::<_, Option<String>>(6)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (sid_i64, header_json, rev_i64, epoch_i64, move_state_str, pinned_i64, session_uuid) =
            row.map_err(sqlite_err)?;
        let header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        let updated_at_unix_ms = header.updated_at_unix_ms;
        out.push(SessionGcInfo {
            session_id: SessionId::new(i64_to_u64(sid_i64, "session_id")?),
            session_uuid,
            header,
            revision: i64_to_u64(rev_i64, "revision")?,
            lease_epoch: LeaseEpoch::new(i64_to_u64(epoch_i64, "lease_epoch")?),
            move_state: MoveState::from_db_str(&move_state_str)?,
            pinned: pinned_i64 != 0,
            updated_at_unix_ms,
        });
    }
    Ok(out)
}
