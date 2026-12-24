//! Project-scope workspace relocation command (`oms mv`, `[P1-02]`).

use std::{fs, path::Path};

use oms_memory_local::LocalMemorySystem;
use oms_storage_sqlite::SqliteSessionStore;
use serde::Serialize;

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
};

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
pub fn move_project(
    data_dir: &Path,
    old_root: &Path,
    new_root: &Path,
    virtual_only: bool,
    json_output: bool,
) -> AdminResult<AdminProjectMoveReport> {
    let old_str = old_root.to_str().ok_or_else(|| {
        format!(
            "source project path `{}` is not valid UTF-8",
            old_root.display()
        )
    })?;
    let new_str = new_root.to_str().ok_or_else(|| {
        format!(
            "destination project path `{}` is not valid UTF-8",
            new_root.display()
        )
    })?;

    let mut filesystem_moved = false;
    if !virtual_only {
        let src_meta = fs::symlink_metadata(old_root).map_err(|error| {
            format!(
                "source directory `{}` not found: {error}",
                old_root.display()
            )
        })?;
        if src_meta.file_type().is_symlink() {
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
        if fs::symlink_metadata(new_root).is_ok() {
            return Err(format!(
                "destination path `{}` already exists",
                new_root.display()
            ));
        }
        fs::rename(old_root, new_root).map_err(|error| {
            format!(
                "failed to move directory `{}` to `{}`: {error}",
                old_root.display(),
                new_root.display()
            )
        })?;
        filesystem_moved = true;
    }

    let sessions_db = data_dir.join("sessions.sqlite");
    let store = SqliteSessionStore::open(&sessions_db)
        .map_err(|error| format!("failed to open `{}`: {error}", sessions_db.display()))?;
    let session_report = store
        .move_project_scope(old_str, new_str, virtual_only)
        .map_err(|error| format!("failed to relocate session project scope: {error}"))?;

    let memory_db = data_dir.join("memory.sqlite");
    let memory_scopes_relocated = if memory_db.is_file() {
        let memory = LocalMemorySystem::open(&memory_db)
            .map_err(|error| format!("failed to open `{}`: {error}", memory_db.display()))?;
        memory
            .move_project_scope(old_str, new_str)
            .map_err(|error| format!("failed to relocate memory project scope: {error}"))?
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
