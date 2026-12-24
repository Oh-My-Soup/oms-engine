//! Storage garbage collection command (`oms gc`).

use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use oms_daemon::{DaemonClient, MoveState as DaemonMoveState};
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

    emit_gc_report(&report, json_output)?;
    Ok(report)
}

/// Execute storage garbage collection while querying a live `oms-daemon` socket (when provided)
/// fail-closed so active daemon-leased or frozen sessions are never pruned or mutated.
pub async fn run_gc_with_daemon(
    data_dir: &Path,
    options: &GarbageCollectOptions,
    daemon_socket: Option<&Path>,
    json_output: bool,
) -> AdminResult<GarbageCollectReport> {
    let mut effective = options.clone();
    if let Some(sock) = daemon_socket {
        let mut client = DaemonClient::connect(sock).await.map_err(|error| {
            format!(
                "failed to connect to daemon socket `{}` for lease-aware GC: {error}",
                sock.display()
            )
        })?;
        let leases = client
            .list_leases()
            .await
            .map_err(|error| format!("failed to query daemon leases for GC: {error}"))?;
        let now = now_unix_ms();
        for lease in leases {
            if lease.is_held_and_valid(now) || lease.move_state == DaemonMoveState::Frozen {
                effective.active_leased_sessions.insert(lease.session_id);
            }
        }
    }
    run_gc(data_dir, &effective, json_output)
}

fn emit_gc_report(report: &GarbageCollectReport, json_output: bool) -> AdminResult<()> {
    if json_output {
        print_json(report)?;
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
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
