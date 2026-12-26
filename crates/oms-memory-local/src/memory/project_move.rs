//! Transactional project-scope relocation (`move_project_scope`) for [`LocalMemorySystem`].

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use oms_contracts::{ContentDigest, ExecutionContextScope};
use oms_sdk::SdkError;
use oms_security_runtime::project_scope::{canonicalize_project_root, relocate_context_scope};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};

use super::{
    LocalMemorySystem, database::sqlite_err, deletion::load_recorded_output_dirs_tx,
    maintenance::index_note_tx, output_files, prune_orphaned_blobs_tx, scope_key,
};

/// Maximum distinct project scopes relocated in one `move_project_scope` call (`CS-37`).
const MAX_MOVE_PROJECT_SCOPES: usize = 4_096;

/// Maximum notes loaded per keyset-paginated batch when re-indexing relocated scopes (`CS-37`).
const MAX_REINDEX_BATCH_SIZE: i64 = 256;

impl LocalMemorySystem {
    /// Transactionally relocate project-scoped memory notes, retained exchanges, rollouts,
    /// inverted-index rows, consolidated output directory records, and deletion/erasure markers
    /// from `old_root` to `new_root`.
    ///
    /// - Matches exact `old_root` project scopes AND nested subdirectories across ALL 4 tables
    ///   (`memory_notes`, `deleted_scopes`, `retained_exchanges`, and `memory_rollouts`).
    /// - Safely stages overlapping/nested moves without clobbering intermediate targets.
    /// - Never downgrades `scope_erasures` or `deleted_scopes` tombstones (preserves `MAX`).
    /// - Rebuilds `memory_note_index` for affected target scopes and prunes orphaned blobs on
    ///   target collisions.
    /// - If both projects have a note under the same key, keeps the one that was updated last.
    pub fn move_project_scope(&self, old_root: &str, new_root: &str) -> Result<usize, SdkError> {
        self.move_project_scope_with_known_scopes(old_root, new_root, &[])
    }

    /// Relocate project scopes like [`Self::move_project_scope`], additionally checking caller-
    /// supplied `extra_scopes` (such as sub-project scopes reported by the session store) so even
    /// legacy rows without `scope_json` are discovered and relocated cleanly.
    pub fn move_project_scope_with_known_scopes(
        &self,
        old_root: &str,
        new_root: &str,
        extra_scopes: &[ExecutionContextScope],
    ) -> Result<usize, SdkError> {
        let old_trimmed = canonicalize_project_root(old_root)?;
        let new_trimmed = canonicalize_project_root(new_root)?;
        if old_trimmed == new_trimmed {
            return Err(SdkError::InvalidArgument(
                "old_root and new_root must be distinct".to_owned(),
            ));
        }

        let old_exact_fingerprint = ContentDigest::sha256_of(old_trimmed.as_bytes());
        let (relocated_count, stale_markdown_targets) = {
            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sqlite_err)?;

            // Discover all matching exact & nested subdirectory scopes across ALL 4 tables.
            let mut remap_map: BTreeMap<String, (String, String)> = BTreeMap::new();
            for sql in [
                "SELECT DISTINCT scope_key, scope_json FROM memory_notes",
                "SELECT DISTINCT scope_key, scope_json FROM deleted_scopes",
                "SELECT DISTINCT scope_key, scope_json FROM retained_exchanges
                 WHERE scope_key IS NOT NULL AND scope_json IS NOT NULL",
                "SELECT DISTINCT scope_key, scope_json FROM memory_rollouts
                 WHERE scope_json IS NOT NULL",
            ] {
                let mut stmt = tx.prepare(sql).map_err(sqlite_err)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })
                    .map_err(sqlite_err)?;
                for row in rows {
                    let (skey, scope_json) = row.map_err(sqlite_err)?;
                    if remap_map.contains_key(&skey) {
                        continue;
                    }
                    let scope: ExecutionContextScope =
                        serde_json::from_str(&scope_json).map_err(|error| {
                            SdkError::Internal(format!("corrupt scope_json: {error}"))
                        })?;
                    if scope_key(&scope) != skey {
                        continue;
                    }
                    try_register_relocated_scope(
                        &scope,
                        &skey,
                        &old_trimmed,
                        &new_trimmed,
                        &old_exact_fingerprint,
                        &mut remap_map,
                    )?;
                }
            }

            // Also inspect caller-known scopes (e.g. from the session store) for legacy rows
            // lacking `scope_json` or erasure-only scopes.
            for scope in extra_scopes {
                let skey = scope_key(scope);
                if remap_map.contains_key(&skey) {
                    continue;
                }
                if scope_exists_in_any_table_tx(&tx, &skey)? {
                    try_register_relocated_scope(
                        scope,
                        &skey,
                        &old_trimmed,
                        &new_trimmed,
                        &old_exact_fingerprint,
                        &mut remap_map,
                    )?;
                }
            }

            // Also handle exact `old_root` present only in retained_exchanges / scope_erasures /
            // rollouts / consolidated_output_dirs without `scope_json`.
            let exact_old_key = format!("project:{}", old_exact_fingerprint.as_hex());
            if let std::collections::btree_map::Entry::Vacant(vacant) =
                remap_map.entry(exact_old_key)
            {
                if scope_exists_in_any_table_tx(&tx, vacant.key())? {
                    let exact_new_scope = ExecutionContextScope::Project {
                        project_fingerprint: ContentDigest::sha256_of(new_trimmed.as_bytes()),
                        label: Some(new_trimmed.clone()),
                    };
                    let exact_new_key = scope_key(&exact_new_scope);
                    let exact_new_json =
                        serde_json::to_string(&exact_new_scope).map_err(|error| {
                            SdkError::Internal(format!(
                                "failed to serialize relocated scope: {error}"
                            ))
                        })?;
                    vacant.insert((exact_new_key, exact_new_json));
                }
            }

            let scope_remap: Vec<(String, String, String)> = remap_map
                .into_iter()
                .map(|(old_key, (new_key, new_json))| (old_key, new_key, new_json))
                .collect();
            if scope_remap.is_empty() {
                tx.commit().map_err(sqlite_err)?;
                return Ok(0);
            }

            // Collect recorded consolidated output directories for every moving `old_key` so stale
            // markdown files under old scope fingerprints are cleaned after commit.
            let mut stale_markdown_targets: Vec<(String, BTreeSet<PathBuf>)> = Vec::new();
            for (old_key, new_key, _) in &scope_remap {
                if old_key == new_key {
                    continue;
                }
                if let Some(old_subdir) = output_files::scope_output_subdir_from_key(old_key) {
                    let recorded_dirs = load_recorded_output_dirs_tx(&tx, old_key)?;
                    stale_markdown_targets.push((old_subdir, recorded_dirs));
                }
            }

            // Two-phase disjoint staging keys prevent overlapping/nested moves from clobbering
            // each other mid-loop.
            let staged: Vec<(String, String, String, String)> = scope_remap
                .into_iter()
                .enumerate()
                .map(|(idx, (old_key, new_key, new_json))| {
                    let stage_key = format!("__oms_mem_mv_stage__:{idx}:{new_key}");
                    (old_key, stage_key, new_key, new_json)
                })
                .collect();

            let mut moved_flags = vec![false; staged.len()];

            // Phase 1: Move all `old_key` rows to disjoint `stage_key`s.
            for (idx, (old_key, stage_key, _, new_json)) in staged.iter().enumerate() {
                let notes = tx
                    .execute(
                        "UPDATE memory_notes SET scope_key = ?1, scope_json = ?2 WHERE scope_key = ?3",
                        params![stage_key, new_json, old_key],
                    )
                    .map_err(sqlite_err)?;
                let _idx = tx
                    .execute(
                        "DELETE FROM memory_note_index WHERE scope_key = ?1",
                        params![old_key],
                    )
                    .map_err(sqlite_err)?;
                let retained = tx
                    .execute(
                        "UPDATE retained_exchanges
                         SET scope_key = ?1, scope_json = ?2
                         WHERE scope_key = ?3",
                        params![stage_key, new_json, old_key],
                    )
                    .map_err(sqlite_err)?;
                let rollouts = tx
                    .execute(
                        "UPDATE memory_rollouts
                         SET scope_key = ?1, scope_json = ?2
                         WHERE scope_key = ?3",
                        params![stage_key, new_json, old_key],
                    )
                    .map_err(sqlite_err)?;
                let deleted = tx
                    .execute(
                        "UPDATE deleted_scopes
                         SET scope_key = ?1, scope_json = ?2
                         WHERE scope_key = ?3",
                        params![stage_key, new_json, old_key],
                    )
                    .map_err(sqlite_err)?;
                let erasures = tx
                    .execute(
                        "UPDATE scope_erasures SET scope_key = ?1 WHERE scope_key = ?2",
                        params![stage_key, old_key],
                    )
                    .map_err(sqlite_err)?;
                let output_dirs = tx
                    .execute(
                        "UPDATE consolidated_output_dirs SET scope_key = ?1 WHERE scope_key = ?2",
                        params![stage_key, old_key],
                    )
                    .map_err(sqlite_err)?;
                if let Some(flag) = moved_flags.get_mut(idx) {
                    *flag = notes
                        .saturating_add(retained)
                        .saturating_add(rollouts)
                        .saturating_add(deleted)
                        .saturating_add(erasures)
                        .saturating_add(output_dirs)
                        > 0;
                }
            }

            // Phase 2: Merge all `stage_key` rows into final `new_key`s safely on collision.
            let mut affected_target_scopes: BTreeSet<String> = BTreeSet::new();
            for (_, stage_key, new_key, new_json) in &staged {
                keep_newer_notes_tx(&tx, stage_key, new_key)?;
                let notes_merged = tx
                    .execute(
                        "UPDATE memory_notes
                         SET scope_key = ?1, scope_json = ?2
                         WHERE scope_key = ?3",
                        params![new_key, new_json, stage_key],
                    )
                    .map_err(sqlite_err)?;
                if notes_merged > 0 {
                    affected_target_scopes.insert(new_key.clone());
                }

                tx.execute(
                    "UPDATE retained_exchanges
                     SET scope_key = ?1, scope_json = ?2
                     WHERE scope_key = ?3",
                    params![new_key, new_json, stage_key],
                )
                .map_err(sqlite_err)?;
                tx.execute(
                    "UPDATE memory_rollouts
                     SET scope_key = ?1, scope_json = ?2
                     WHERE scope_key = ?3",
                    params![new_key, new_json, stage_key],
                )
                .map_err(sqlite_err)?;

                // `deleted_scopes`: preserve MAX(deleted_at) on target collision (never downgrade!).
                tx.execute(
                    "INSERT INTO deleted_scopes (scope_key, scope_json, deleted_at)
                     SELECT ?1, ?2, deleted_at FROM deleted_scopes WHERE scope_key = ?3
                     ON CONFLICT(scope_key) DO UPDATE SET
                         scope_json = excluded.scope_json,
                         deleted_at = MAX(deleted_scopes.deleted_at, excluded.deleted_at)",
                    params![new_key, new_json, stage_key],
                )
                .map_err(sqlite_err)?;
                tx.execute(
                    "DELETE FROM deleted_scopes WHERE scope_key = ?1",
                    params![stage_key],
                )
                .map_err(sqlite_err)?;
                // Clear `deleted_scopes` whenever the target scope holds ANY active notes (either
                // pre-existing on `new_key` or merged from `old_key`) so a scope can never
                // simultaneously hold active notes and remain marked deleted.
                let target_has_active_notes: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM memory_notes WHERE scope_key = ?1)",
                        params![new_key],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(sqlite_err)?
                    != 0;
                if target_has_active_notes {
                    tx.execute(
                        "DELETE FROM deleted_scopes WHERE scope_key = ?1",
                        params![new_key],
                    )
                    .map_err(sqlite_err)?;
                }

                // `scope_erasures`: strictly preserve `MAX(erased_at)` tombstone and advance
                // `erasure_gen` on collision.
                tx.execute(
                    "INSERT INTO scope_erasures (scope_key, erased_at, erasure_gen)
                     SELECT ?1, erased_at, erasure_gen FROM scope_erasures WHERE scope_key = ?2
                     ON CONFLICT(scope_key) DO UPDATE SET
                         erased_at = MAX(scope_erasures.erased_at, excluded.erased_at),
                         erasure_gen = scope_erasures.erasure_gen + excluded.erasure_gen",
                    params![new_key, stage_key],
                )
                .map_err(sqlite_err)?;
                tx.execute(
                    "DELETE FROM scope_erasures WHERE scope_key = ?1",
                    params![stage_key],
                )
                .map_err(sqlite_err)?;

                // `consolidated_output_dirs`: merge recorded output dirs without PK collision.
                tx.execute(
                    "INSERT OR IGNORE INTO consolidated_output_dirs (scope_key, output_dir)
                     SELECT ?1, output_dir FROM consolidated_output_dirs WHERE scope_key = ?2",
                    params![new_key, stage_key],
                )
                .map_err(sqlite_err)?;
                tx.execute(
                    "DELETE FROM consolidated_output_dirs WHERE scope_key = ?1",
                    params![stage_key],
                )
                .map_err(sqlite_err)?;
            }

            // Re-index every affected target scope in bounded keyset-paginated batches (`CS-37`) so
            // overwritten notes never leave stale `memory_note_index` tokens behind.
            for target_scope in &affected_target_scopes {
                tx.execute(
                    "DELETE FROM memory_note_index WHERE scope_key = ?1",
                    params![target_scope],
                )
                .map_err(sqlite_err)?;
                let mut last_note_key: Option<String> = None;
                loop {
                    let batch: Vec<(String, String)> = {
                        let mut stmt = tx
                            .prepare(
                                "SELECT note_key, content FROM memory_notes
                                 WHERE scope_key = ?1
                                   AND (?2 IS NULL OR note_key > ?2)
                                 ORDER BY note_key ASC
                                 LIMIT ?3",
                            )
                            .map_err(sqlite_err)?;
                        let rows = stmt
                            .query_map(
                                params![
                                    target_scope,
                                    last_note_key.as_deref(),
                                    MAX_REINDEX_BATCH_SIZE
                                ],
                                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                            )
                            .map_err(sqlite_err)?;
                        rows.collect::<Result<_, _>>().map_err(sqlite_err)?
                    };
                    if batch.is_empty() {
                        break;
                    }
                    for (note_key, content) in &batch {
                        let _ = index_note_tx(&tx, target_scope, note_key, content)?;
                    }
                    let reached_end =
                        i64::try_from(batch.len()).unwrap_or(i64::MAX) < MAX_REINDEX_BATCH_SIZE;
                    last_note_key = batch.last().map(|(note_key, _)| note_key.clone());
                    if reached_end {
                        break;
                    }
                }
            }

            // Prune any blobs orphaned when colliding target notes were replaced.
            prune_orphaned_blobs_tx(&tx)?;

            tx.commit().map_err(sqlite_err)?;
            let relocated_count = moved_flags.into_iter().filter(|moved| *moved).count();
            (relocated_count, stale_markdown_targets)
        };

        let registered_dirs = self.lock_output_dirs()?.clone();
        for (old_subdir, mut dirs) in stale_markdown_targets {
            dirs.extend(registered_dirs.iter().cloned());
            for dir in dirs {
                output_files::remove_scope_markdown_files_in_dir(&dir, &old_subdir)?;
            }
        }

        Ok(relocated_count)
    }
}

/// Whether the SQLite database of another memory backend has rows for one of `scope_keys`.
///
/// [`LocalMemorySystem::move_project_scope`] only knows its own tables. Every backend stores
/// [`scope_key`] in a column of that name, so this finds memory that a move would leave behind.
pub fn database_has_scope_rows(path: &Path, scope_keys: &[String]) -> Result<bool, SdkError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(sqlite_err)?;
    let tables: Vec<String> = conn
        .prepare(
            "SELECT tables.name FROM sqlite_schema AS tables
             JOIN pragma_table_info(tables.name) AS columns ON columns.name = 'scope_key'
             WHERE tables.type = 'table'",
        )
        .map_err(sqlite_err)?
        .query_map([], |row| row.get(0))
        .map_err(sqlite_err)?
        .collect::<Result<_, _>>()
        .map_err(sqlite_err)?;

    for table in tables {
        let quoted = table.replace('"', "\"\"");
        let mut has_rows = conn
            .prepare(&format!(
                "SELECT EXISTS (SELECT 1 FROM \"{quoted}\" WHERE scope_key = ?1)"
            ))
            .map_err(sqlite_err)?;
        for key in scope_keys {
            if has_rows
                .query_row(params![key], |row| row.get(0))
                .map_err(sqlite_err)?
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Of two notes with the same key in `moved_scope` and `target_scope`, delete the older one. If
/// both have the same age, the target keeps its own.
fn keep_newer_notes_tx(
    tx: &Transaction<'_>,
    moved_scope: &str,
    target_scope: &str,
) -> Result<(), SdkError> {
    tx.execute(
        "DELETE FROM memory_notes
         WHERE scope_key = ?2 AND EXISTS (
             SELECT 1 FROM memory_notes AS moved
             WHERE moved.scope_key = ?1
               AND moved.note_key = memory_notes.note_key
               AND moved.updated_at > memory_notes.updated_at
         )",
        params![moved_scope, target_scope],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM memory_notes
         WHERE scope_key = ?1
           AND note_key IN (SELECT note_key FROM memory_notes WHERE scope_key = ?2)",
        params![moved_scope, target_scope],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn try_register_relocated_scope(
    scope: &ExecutionContextScope,
    skey: &str,
    old_trimmed: &str,
    new_trimmed: &str,
    old_exact_fingerprint: &ContentDigest,
    remap_map: &mut BTreeMap<String, (String, String)>,
) -> Result<(), SdkError> {
    if let Some(updated_scope) =
        relocate_context_scope(scope, old_trimmed, new_trimmed, old_exact_fingerprint)
    {
        if remap_map.len() >= MAX_MOVE_PROJECT_SCOPES {
            return Err(SdkError::InvalidArgument(format!(
                "move_project_scope exceeded maximum scope limit ({MAX_MOVE_PROJECT_SCOPES})"
            )));
        }
        let new_key = scope_key(&updated_scope);
        let new_json = serde_json::to_string(&updated_scope).map_err(|error| {
            SdkError::Internal(format!("failed to serialize relocated scope: {error}"))
        })?;
        remap_map.insert(skey.to_owned(), (new_key, new_json));
    }
    Ok(())
}

fn scope_exists_in_any_table_tx(tx: &Transaction<'_>, skey: &str) -> Result<bool, SdkError> {
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM memory_notes WHERE scope_key = ?1
             UNION SELECT 1 FROM retained_exchanges WHERE scope_key = ?1
             UNION SELECT 1 FROM deleted_scopes WHERE scope_key = ?1
             UNION SELECT 1 FROM scope_erasures WHERE scope_key = ?1
             UNION SELECT 1 FROM memory_rollouts WHERE scope_key = ?1
             UNION SELECT 1 FROM consolidated_output_dirs WHERE scope_key = ?1
             LIMIT 1",
            params![skey],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    Ok(exists.is_some())
}
