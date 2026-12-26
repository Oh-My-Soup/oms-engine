//! Project-scope workspace relocation command (`oms mv`).

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use oms_memory_local::{LocalMemorySystem, database_has_scope_rows};
use oms_storage_sqlite::{SqliteSessionStore, canonicalize_project_root};
use serde::Serialize;

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
};

/// Database of the `mnemopi` memory backend in the data directory. That backend belongs to another
/// repository, so its tables cannot be changed here.
const MNEMOPI_DATABASE: &str = "mnemopi.sqlite";

/// Combined JSON/text summary returned by [`move_project`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminProjectMoveReport {
    pub old_root: String,
    pub new_root: String,
    pub virtual_only: bool,
    pub filesystem_moved: bool,
    pub sessions_relocated: usize,
    pub blob_scopes_relocated: usize,
    pub receipts_relocated: usize,
    pub retention_records_relocated: usize,
    pub memory_scopes_relocated: usize,
}

/// Move a project workspace (unless `virtual_only` is `true`) and transactionally relocate its
/// OMS session and local memory scopes.
///
/// Validates filesystem preconditions, session DB move states, and memory DB integrity BEFORE
/// renaming on disk, uses `oms_platform_user::rename` (with Windows retry, `CS-49`), refuses
/// symlinked `memory.sqlite`, and rolls back prior steps if any downstream step fails.
///
/// Refuses to start if the `mnemopi` backend has memory of the project, which would stay behind
/// under the old path.
pub fn move_project(
    data_dir: &Path,
    old_root: &Path,
    new_root: &Path,
    virtual_only: bool,
    json_output: bool,
) -> AdminResult<AdminProjectMoveReport> {
    let old_raw = old_root.to_str().ok_or_else(|| {
        format!(
            "source project path `{}` is not valid UTF-8",
            old_root.display()
        )
    })?;
    let new_raw = new_root.to_str().ok_or_else(|| {
        format!(
            "destination project path `{}` is not valid UTF-8",
            new_root.display()
        )
    })?;

    // Canonicalize BEFORE any filesystem rename so `old_root` is resolved cleanly on macOS/Windows.
    let old_canon = canonicalize_project_root(old_raw)
        .map_err(|error| format!("invalid source project path `{old_raw}`: {error}"))?;
    let new_canon = canonicalize_project_root(new_raw)
        .map_err(|error| format!("invalid destination project path `{new_raw}`: {error}"))?;

    let old_inspect = normalize_for_lstat(old_root);
    let new_inspect = normalize_for_lstat(new_root);

    if !virtual_only {
        let src_meta = fs::symlink_metadata(&old_inspect).map_err(|error| {
            format!(
                "source directory `{}` not found: {error}",
                old_root.display()
            )
        })?;
        if src_meta.file_type().is_symlink() || fs::read_link(&old_inspect).is_ok() {
            return Err(format!(
                "refusing to move symlinked source directory `{}`",
                old_root.display()
            ));
        }
        if !src_meta.is_dir() {
            return Err(format!(
                "source path `{}` is not a directory",
                old_root.display()
            ));
        }
        match fs::symlink_metadata(&new_inspect) {
            Ok(_) => {
                return Err(format!(
                    "destination path `{}` already exists",
                    new_root.display()
                ));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "failed to inspect destination path `{}`: {error}",
                    new_root.display()
                ));
            }
        }
        if let Some(dest_parent) = new_inspect.parent() {
            if !dest_parent.as_os_str().is_empty() {
                let parent_inspect = normalize_for_lstat(dest_parent);
                let parent_meta = fs::symlink_metadata(&parent_inspect).map_err(|error| {
                    format!(
                        "destination parent directory `{}` not found: {error}",
                        dest_parent.display()
                    )
                })?;
                if parent_meta.file_type().is_symlink()
                    || fs::read_link(&parent_inspect).is_ok()
                    || !parent_meta.is_dir()
                {
                    return Err(format!(
                        "destination parent `{}` is not a regular directory",
                        dest_parent.display()
                    ));
                }
            }
        }
    }

    // Open and validate DBs BEFORE mutating the filesystem so frozen 2PC sessions or corrupt
    // databases fail closed without moving directories on disk.
    let sessions_db = data_dir.join("sessions.sqlite");
    let store = SqliteSessionStore::open(&sessions_db)
        .map_err(|error| format!("failed to open `{}`: {error}", sessions_db.display()))?;
    let old_scope_keys = store
        .validate_move_project_scope(&old_canon, &new_canon)
        .map_err(|error| format!("pre-flight project move validation failed: {error}"))?;
    refuse_mnemopi_memory(data_dir, &old_canon, &old_scope_keys)?;

    let memory_db = data_dir.join("memory.sqlite");
    let memory = open_optional_memory_db_nofollow(&memory_db)?;

    let mut filesystem_moved = false;
    if !virtual_only {
        oms_platform_user::rename(&old_inspect, &new_inspect).map_err(|error| {
            format!(
                "failed to move directory `{}` to `{}`: {error}",
                old_root.display(),
                new_root.display()
            )
        })?;
        filesystem_moved = true;
    }

    let session_report = match store.move_project_scope(&old_canon, &new_canon, virtual_only) {
        Ok(report) => report,
        Err(error) => {
            let rollback_note = rollback_filesystem(filesystem_moved, &new_inspect, &old_inspect);
            return Err(format!(
                "failed to relocate session project scope: {error}{rollback_note}"
            ));
        }
    };

    let memory_scopes_relocated = if let Some(mem) = memory {
        match mem.move_project_scope(&old_canon, &new_canon) {
            Ok(count) => count,
            Err(error) => {
                let mut notes = String::new();
                if let Err(rb_err) = store.move_project_scope(&new_canon, &old_canon, true) {
                    notes.push_str("; session scope rollback failed: ");
                    notes.push_str(&rb_err.to_string());
                }
                notes.push_str(&rollback_filesystem(
                    filesystem_moved,
                    &new_inspect,
                    &old_inspect,
                ));
                return Err(format!(
                    "failed to relocate memory project scope: {error}{notes}"
                ));
            }
        }
    } else {
        0
    };

    let report = AdminProjectMoveReport {
        old_root: session_report.old_root,
        new_root: session_report.new_root,
        virtual_only,
        filesystem_moved,
        sessions_relocated: session_report.sessions_relocated,
        blob_scopes_relocated: session_report.blob_scopes_relocated,
        receipts_relocated: session_report.receipts_relocated,
        retention_records_relocated: session_report.retention_records_relocated,
        memory_scopes_relocated,
    };

    if json_output {
        print_json(&report)?;
    } else {
        print_line(format_args!(
            "Relocated OMS project scope: {} -> {}",
            report.old_root, report.new_root
        ))?;
        print_line(format_args!(
            "  sessions_relocated      : {}",
            report.sessions_relocated
        ))?;
        print_line(format_args!(
            "  blob_scopes_relocated   : {}",
            report.blob_scopes_relocated
        ))?;
        print_line(format_args!(
            "  memory_scopes_relocated : {}",
            report.memory_scopes_relocated
        ))?;
    }
    Ok(report)
}

fn refuse_mnemopi_memory(
    data_dir: &Path,
    old_root: &str,
    old_scope_keys: &[String],
) -> AdminResult<()> {
    let database = data_dir.join(MNEMOPI_DATABASE);
    if !database.exists() {
        return Ok(());
    }
    let has_memory = database_has_scope_rows(&database, old_scope_keys)
        .map_err(|error| format!("failed to read `{}`: {error}", database.display()))?;
    if has_memory {
        return Err(format!(
            "cannot move `{old_root}`: its memory is in `{}`, and moving memory of the `mnemopi` backend is not supported yet, so the project would lose it; nothing was changed",
            database.display()
        ));
    }
    Ok(())
}

fn open_optional_memory_db_nofollow(memory_db: &Path) -> AdminResult<Option<LocalMemorySystem>> {
    match fs::symlink_metadata(memory_db) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "failed to inspect `{}`: {error}",
            memory_db.display()
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked memory database `{}`",
                    memory_db.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "memory database `{}` is not a regular file",
                    memory_db.display()
                ));
            }
            let memory = LocalMemorySystem::open(memory_db)
                .map_err(|error| format!("failed to open `{}`: {error}", memory_db.display()))?;
            Ok(Some(memory))
        }
    }
}

/// Strip trailing path separators and `.` segments so POSIX `lstat(2)` (`fs::symlink_metadata`)
/// inspects the symlink entry itself instead of dereferencing through `/path/link/` or `/path/link/.`.
fn normalize_for_lstat(path: &Path) -> PathBuf {
    let normalized: PathBuf = path.components().collect();
    if normalized.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        normalized
    }
}

fn rollback_filesystem(moved: bool, new_root: &Path, old_root: &Path) -> String {
    if !moved {
        return String::new();
    }
    match oms_platform_user::rename(new_root, old_root) {
        Ok(()) => " (filesystem move rolled back)".to_owned(),
        Err(rb_err) => format!("; filesystem rollback failed: {rb_err}"),
    }
}
