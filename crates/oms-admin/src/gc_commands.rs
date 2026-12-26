//! Storage garbage collection command (`oms gc`).

use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use oms_daemon::{DaemonClient, MoveState as DaemonMoveState, normalize_lease_data_dir};
use oms_storage_sqlite::{GarbageCollectOptions, GarbageCollectReport, SqliteSessionStore};

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
};

/// Execute storage garbage collection on `<data_dir>/sessions.sqlite` (dry-run by default).
///
/// Refuses destructive session-mutating options (`strip_replay_payloads`, `delete_older_than_days`)
/// when called without a live `oms-daemon` connection (`CS-34`); use [`run_gc_with_daemon`] with
/// `daemon_socket = Some(...)` to perform lease-aware destructive GC.
pub fn run_gc(
    data_dir: &Path,
    options: &GarbageCollectOptions,
    json_output: bool,
) -> AdminResult<GarbageCollectReport> {
    require_daemon_for_destructive_options(options)?;
    run_gc_checked(data_dir, options, json_output)
}

fn run_gc_checked(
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

fn require_daemon_for_destructive_options(options: &GarbageCollectOptions) -> AdminResult<()> {
    if options.strip_replay_payloads || options.delete_older_than_days.is_some() {
        return Err(
            "refusing destructive GC options (`strip_replay_payloads` / `delete_older_than_days`) \
             without a live `oms-daemon` socket to verify active session leases"
                .to_owned(),
        );
    }
    Ok(())
}

/// Execute storage garbage collection while querying a live `oms-daemon` socket (when provided)
/// fail-closed so active daemon-leased or frozen sessions are never pruned or mutated.
///
/// Refuses `strip_replay_payloads` and `delete_older_than_days` when `daemon_socket` is `None`.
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
        let (leases, server_now) = client
            .list_leases_with_server_time()
            .await
            .map_err(|error| format!("failed to query daemon leases for GC: {error}"))?;
        let normalized_data_dir = data_dir
            .to_str()
            .map(normalize_lease_data_dir)
            .transpose()
            .map_err(|error| {
                format!(
                    "failed normalizing --data-dir `{}` for lease-aware GC: {error}",
                    data_dir.display()
                )
            })?;
        let now = effective_lease_eval_time(server_now, now_unix_ms());
        for lease in leases {
            let matches_dir = normalized_data_dir
                .as_deref()
                .is_none_or(|dir| lease.applies_to_data_dir(dir));
            if matches_dir
                && (lease.is_held_and_valid(now) || lease.move_state == DaemonMoveState::Frozen)
            {
                effective.active_leased_sessions.insert(lease.session_id);
            }
        }
        run_gc_checked(data_dir, &effective, json_output)
    } else {
        run_gc(data_dir, &effective, json_output)
    }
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
            "  deleted_sessions         : {}",
            report.deleted_sessions
        ))?;
        print_line(format_args!(
            "  wal_checkpointed         : {}",
            report.wal_checkpointed
        ))?;
    }
    Ok(())
}

pub(crate) const fn effective_lease_eval_time(
    server_now_unix_ms: Option<u64>,
    local_now_unix_ms: u64,
) -> u64 {
    match server_now_unix_ms {
        Some(server_now) => server_now,
        None => local_now_unix_ms,
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use oms_contracts::{EngineId, LeaseEpoch, SessionId};
    use oms_daemon::{LeaseHolder, SessionLeaseRecord};

    use super::*;

    #[test]
    fn daemon_server_clock_takes_precedence_over_skewed_local_wall_clock() {
        let skewed_server_now = 1_000_000u64;
        let local_wall_now = skewed_server_now.saturating_add(600_000);
        let record = SessionLeaseRecord {
            lease_key: "session:1".to_owned(),
            session_id: SessionId::new(1),
            data_dir: None,
            holder: Some(LeaseHolder {
                engine_id: EngineId::new(1),
                pid: 99,
                started_at_unix_ms: skewed_server_now,
            }),
            lease_epoch: LeaseEpoch::new(1),
            expires_at_unix_ms: skewed_server_now.saturating_add(60_000),
            move_state: DaemonMoveState::Active,
            freeze_tx_id: None,
        };
        assert!(!record.is_held_and_valid(local_wall_now));
        let eval_now = effective_lease_eval_time(Some(skewed_server_now), local_wall_now);
        assert!(record.is_held_and_valid(eval_now));
        assert_eq!(
            effective_lease_eval_time(None, local_wall_now),
            local_wall_now
        );
    }
}
