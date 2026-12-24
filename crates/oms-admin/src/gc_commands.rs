//! Storage garbage collection command (`oms gc`, `[P1-02]`).

use std::path::Path;

use oms_storage_sqlite::{GarbageCollectOptions, GarbageCollectReport, SqliteSessionStore};

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
};

/// Execute storage garbage collection on `<data_dir>/sessions.sqlite` (dry-run by default).
pub fn run_gc(
    data_dir: &Path,
    options: &GarbageCollectOptions,
    json_output: bool,
) -> AdminResult<GarbageCollectReport> {
    let db_path = data_dir.join("sessions.sqlite");
    let store = SqliteSessionStore::open(&db_path)
        .map_err(|error| format!("failed to open `{}`: {error}", db_path.display()))?;
    let report = store
        .garbage_collect(options)
        .map_err(|error| format!("storage garbage collection failed: {error}"))?;

    if json_output {
        print_json(&report)?;
    } else {
        let mode_label = if report.dry_run { "dry-run" } else { "applied" };
        print_line(format_args!("Storage GC ({mode_label}):"))?;
        print_line(format_args!(
            "  unreferenced_blob_scopes : {}",
            report.unreferenced_blob_scopes_removed
        ))?;
        print_line(format_args!(
            "  unreferenced_blobs       : {}",
            report.unreferenced_blobs_removed
        ))?;
        print_line(format_args!(
            "  freed_blob_bytes         : {}",
            report.freed_blob_bytes
        ))?;
        print_line(format_args!(
            "  stripped_replay_rows     : {}",
            report.stripped_replay_attachments
        ))?;
        print_line(format_args!(
            "  archived_sessions_pruned : {}",
            report.archived_sessions_pruned
        ))?;
        print_line(format_args!(
            "  wal_checkpointed         : {}",
            report.wal_checkpointed
        ))?;
    }
    Ok(report)
}
