//! Transactional project-scope relocation (`move_project_scope`) for [`LocalMemorySystem`].

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use oms_contracts::{ContentDigest, ExecutionContextScope};
use oms_platform_user::{canonicalize, shell_path};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{
    LocalMemorySystem, database::sqlite_err, maintenance::index_note_tx, prune_orphaned_blobs_tx,
    scope_key,
};

/// Maximum distinct project scopes relocated in one `move_project_scope` call (`CS-37`).
const MAX_MOVE_PROJECT_SCOPES: usize = 4_096;

/// Maximum notes loaded per keyset-paginated batch when re-indexing relocated scopes (`CS-37`).
const MAX_REINDEX_BATCH_SIZE: i64 = 256;

impl LocalMemorySystem {
    /// Transactionally relocate project-scoped memory notes, retained exchanges, rollouts,
    /// inverted-index rows, and deletion/erasure markers from `old_root` to `new_root`.
    ///
    /// - Matches exact `old_root` project scopes AND nested subdirectories in BOTH `memory_notes`
    ///   and `deleted_scopes`.
    /// - Safely stages overlapping/nested moves without clobbering intermediate targets.
    /// - Never downgrades `scope_erasures` or `deleted_scopes` tombstones (preserves `MAX`).
    /// - Rebuilds `memory_note_index` for affected target scopes and prunes orphaned blobs on
    ///   target collisions.
    pub fn move_project_scope(&self, old_root: &str, new_root: &str) -> Result<usize, SdkError> {
        let old_trimmed = canonicalize_project_root(old_root)?;
        let new_trimmed = canonicalize_project_root(new_root)?;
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

        // Discover all matching exact & nested subdirectory scopes across BOTH `memory_notes`
        // and `deleted_scopes`.
        let mut remap_map: BTreeMap<String, (String, String)> = BTreeMap::new();
        for sql in [
            "SELECT DISTINCT scope_key, scope_json FROM memory_notes",
            "SELECT DISTINCT scope_key, scope_json FROM deleted_scopes",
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
                let scope: ExecutionContextScope = serde_json::from_str(&scope_json)
                    .map_err(|error| SdkError::Internal(format!("corrupt scope_json: {error}")))?;
                if scope_key(&scope) != skey {
                    continue;
                }
                if let Some(updated_scope) = relocate_context_scope(
                    &scope,
                    &old_trimmed,
                    &new_trimmed,
                    &old_exact_fingerprint,
                ) {
                    if remap_map.len() >= MAX_MOVE_PROJECT_SCOPES {
                        return Err(SdkError::InvalidArgument(format!(
                            "move_project_scope exceeded maximum scope limit ({MAX_MOVE_PROJECT_SCOPES})"
                        )));
                    }
                    let new_key = scope_key(&updated_scope);
                    let new_json = serde_json::to_string(&updated_scope).map_err(|error| {
                        SdkError::Internal(format!("failed to serialize relocated scope: {error}"))
                    })?;
                    remap_map.insert(skey, (new_key, new_json));
                }
            }
        }

        // Also handle exact `old_root` present only in retained_exchanges / scope_erasures / rollouts.
        let exact_old_key = format!("project:{}", old_exact_fingerprint.as_hex());
        if let std::collections::btree_map::Entry::Vacant(vacant) = remap_map.entry(exact_old_key) {
            let exists_elsewhere: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM retained_exchanges WHERE scope_key = ?1
                     UNION SELECT 1 FROM deleted_scopes WHERE scope_key = ?1
                     UNION SELECT 1 FROM scope_erasures WHERE scope_key = ?1
                     UNION SELECT 1 FROM memory_rollouts WHERE scope_key = ?1
                     LIMIT 1",
                    params![vacant.key()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            if exists_elsewhere.is_some() {
                let exact_new_scope = ExecutionContextScope::Project {
                    project_fingerprint: ContentDigest::sha256_of(new_trimmed.as_bytes()),
                    label: Some(new_trimmed.clone()),
                };
                let exact_new_key = scope_key(&exact_new_scope);
                let exact_new_json = serde_json::to_string(&exact_new_scope).map_err(|error| {
                    SdkError::Internal(format!("failed to serialize relocated scope: {error}"))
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

        // Two-phase disjoint staging keys prevent overlapping/nested moves from clobbering each
        // other mid-loop.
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
                    "UPDATE retained_exchanges SET scope_key = ?1 WHERE scope_key = ?2",
                    params![stage_key, old_key],
                )
                .map_err(sqlite_err)?;
            let rollouts = tx
                .execute(
                    "UPDATE memory_rollouts SET scope_key = ?1 WHERE scope_key = ?2",
                    params![stage_key, old_key],
                )
                .map_err(sqlite_err)?;
            let deleted = tx
                .execute(
                    "UPDATE deleted_scopes SET scope_key = ?1, scope_json = ?2 WHERE scope_key = ?3",
                    params![stage_key, new_json, old_key],
                )
                .map_err(sqlite_err)?;
            let erasures = tx
                .execute(
                    "UPDATE scope_erasures SET scope_key = ?1 WHERE scope_key = ?2",
                    params![stage_key, old_key],
                )
                .map_err(sqlite_err)?;
            if let Some(flag) = moved_flags.get_mut(idx) {
                *flag = notes
                    .saturating_add(retained)
                    .saturating_add(rollouts)
                    .saturating_add(deleted)
                    .saturating_add(erasures)
                    > 0;
            }
        }

        // Phase 2: Merge all `stage_key` rows into final `new_key`s safely on collision.
        let mut affected_target_scopes: BTreeSet<String> = BTreeSet::new();
        for (_, stage_key, new_key, new_json) in &staged {
            let notes_merged = tx
                .execute(
                    "UPDATE OR REPLACE memory_notes
                     SET scope_key = ?1, scope_json = ?2
                     WHERE scope_key = ?3",
                    params![new_key, new_json, stage_key],
                )
                .map_err(sqlite_err)?;
            if notes_merged > 0 {
                affected_target_scopes.insert(new_key.clone());
            }

            tx.execute(
                "UPDATE retained_exchanges SET scope_key = ?1 WHERE scope_key = ?2",
                params![new_key, stage_key],
            )
            .map_err(sqlite_err)?;
            tx.execute(
                "UPDATE memory_rollouts SET scope_key = ?1 WHERE scope_key = ?2",
                params![new_key, stage_key],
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
            // `erasure_gen` on collision!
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

        // Prune any blobs orphaned when colliding target notes were replaced!
        prune_orphaned_blobs_tx(&tx)?;

        tx.commit().map_err(sqlite_err)?;
        let relocated_count = moved_flags.into_iter().filter(|moved| *moved).count();
        Ok(relocated_count)
    }
}

/// Canonicalize a project root path consistently with `oms_store::project_context_scope` and
/// `oms-storage-sqlite::canonicalize_project_root` (`CS-48`).
fn canonicalize_project_root(raw: &str) -> Result<String, SdkError> {
    let raw_norm = normalize_raw_project_root(raw)?;
    // On Windows, a single leading `/` (without a drive letter or UNC `//` prefix) denotes a
    // portable virtual POSIX-style scope root (e.g. `/ws/old`); keep it portable instead of
    // joining it against the current Windows drive.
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
    let normalized = trimmed.trim_end_matches(['/', '\\']);
    if normalized.is_empty() {
        Ok(if trimmed.starts_with('\\') {
            "\\".to_owned()
        } else {
            "/".to_owned()
        })
    } else if normalized.len() == 2
        && normalized.as_bytes().get(1) == Some(&b':')
        && normalized
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && (trimmed.ends_with('/') || trimmed.ends_with('\\'))
    {
        let sep = if trimmed.ends_with('\\') { '\\' } else { '/' };
        Ok(format!("{normalized}{sep}"))
    } else {
        Ok(normalized.to_owned())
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
            // Bind label matching cryptographically to `project_fingerprint` so a spoofed `label`
            // can never hijack another tenant's `project:<fingerprint>` memory rows on move.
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
        let decoy_fp = ContentDigest::sha256_of(b"/ws/decoy");
        let spoofed = ExecutionContextScope::Project {
            project_fingerprint: victim_fp,
            label: Some("/ws/decoy".to_owned()),
        };
        assert_eq!(
            relocate_context_scope(&spoofed, "/ws/decoy", "/ws/dst", &decoy_fp),
            None
        );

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
