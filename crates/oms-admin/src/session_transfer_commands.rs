//! Portable session transfer (`session pack`, `session unpack`) and lease inspection
//! (`session lease`) commands.

use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use oms_contracts::{ExecutionContextScope, LeaseEpoch, SessionId};
use oms_daemon::{DaemonClient, SessionLeaseKey};
use oms_platform_user::private;
use oms_storage_sqlite::{
    SessionPackReport, SessionUnpackReport, SqliteSessionStore, StoredSessionLeaseStatus,
};
use serde::Serialize;

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
    session_commands::{allocate_engine_id, require_session_id},
};

/// Combined SQLite + optional live daemon lease inspection row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionLeaseInspectionEntry {
    pub session_id: u64,
    pub stored: Option<StoredSessionLeaseStatus>,
    pub daemon_held: bool,
    pub daemon_holder_pid: Option<u32>,
    pub daemon_lease_epoch: Option<u64>,
    pub daemon_move_state: Option<String>,
}

/// Pack a session into a verified single-file portable archive (`0600`).
pub fn pack_session(
    data_dir: &Path,
    session_id: u64,
    out_path: &Path,
    json_output: bool,
) -> AdminResult<SessionPackReport> {
    let sid = require_session_id(session_id)?;
    let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let report = store
        .pack_session_to_file(sid, out_path)
        .map_err(|error| format!("session pack failed: {error}"))?;

    if json_output {
        print_json(&report)?;
    } else {
        print_line(format_args!("Packed OMS session archive:"))?;
        print_line(format_args!("  session_id       : {}", report.session_id))?;
        print_line(format_args!("  out_path         : {}", out_path.display()))?;
        print_line(format_args!(
            "  compressed_bytes : {}",
            report.compressed_bytes
        ))?;
        print_line(format_args!("  blob_count       : {}", report.blob_count))?;
        print_line(format_args!(
            "  manifest_sha256  : {}",
            report.manifest_sha256
        ))?;
    }
    Ok(report)
}

/// Verify and unpack a portable session archive into `<data_dir>/sessions.sqlite`.
pub fn unpack_session(
    data_dir: &Path,
    archive_path: &Path,
    target_scope_override: Option<ExecutionContextScope>,
    json_output: bool,
) -> AdminResult<SessionUnpackReport> {
    private::create_dir_all(data_dir).map_err(|error| {
        format!(
            "failed to create --data-dir `{}`: {error}",
            data_dir.display()
        )
    })?;
    let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let writer_id = allocate_engine_id(&store)?;
    let report = store
        .unpack_session_from_file(
            archive_path,
            writer_id,
            LeaseEpoch::initial(),
            target_scope_override,
        )
        .map_err(|error| format!("session unpack failed: {error}"))?;

    if json_output {
        print_json(&report)?;
    } else {
        print_line(format_args!("Unpacked OMS session archive:"))?;
        print_line(format_args!(
            "  session_id          : {}",
            report.session_id
        ))?;
        print_line(format_args!(
            "  archived_session_id : {}",
            report.archived_session_id
        ))?;
        print_line(format_args!(
            "  session_uuid        : {}",
            report.session_uuid
        ))?;
        print_line(format_args!(
            "  verified_blob_count : {}",
            report.verified_blob_count
        ))?;
        print_line(format_args!(
            "  jsonl_v4_sha256     : {}",
            report.jsonl_v4_sha256
        ))?;
    }
    Ok(report)
}

/// Inspect stored and (optionally) live daemon lease status for `session_ids` without taking
/// or mutating any lease.
///
/// Fails closed if `daemon_socket` is specified and connecting or querying the daemon fails
/// (`CS-33`), and evaluates lease TTL expiration so expired daemon leases report
/// `daemon_held = false`.
pub async fn inspect_session_leases(
    data_dir: &Path,
    session_ids: &[u64],
    daemon_socket: Option<&Path>,
    json_output: bool,
) -> AdminResult<Vec<SessionLeaseInspectionEntry>> {
    let mut typed_ids = Vec::with_capacity(session_ids.len());
    for &raw_id in session_ids {
        typed_ids.push(require_session_id(raw_id)?);
    }

    let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let stored_rows = store
        .inspect_session_leases(&typed_ids)
        .map_err(|error| format!("failed to inspect stored session leases: {error}"))?;

    let target_ids: Vec<SessionId> = if typed_ids.is_empty() {
        stored_rows.iter().map(|row| row.session_id).collect()
    } else {
        typed_ids
    };

    let mut daemon_client = match daemon_socket {
        Some(path) => Some(DaemonClient::connect(path).await.map_err(|error| {
            format!(
                "failed to connect to daemon socket `{}`: {error}",
                path.display()
            )
        })?),
        None => None,
    };

    let mut entries = Vec::with_capacity(target_ids.len());
    for session_id in target_ids {
        let stored = stored_rows
            .iter()
            .find(|row| row.session_id == session_id)
            .cloned();
        let (daemon_rec, server_now) = match daemon_client.as_mut() {
            Some(client) => {
                let scoped_key =
                    SessionLeaseKey::for_dir(data_dir, session_id).map_err(|error| {
                        format!(
                            "invalid --data-dir `{}` for daemon lease inspection: {error}",
                            data_dir.display()
                        )
                    })?;
                let (scoped_rec, scoped_now) = client
                    .inspect_lease_for_key_with_server_time(&scoped_key)
                    .await
                    .map_err(|error| {
                        format!("failed to inspect daemon lease for session {session_id}: {error}")
                    })?;
                if scoped_rec.is_some() {
                    (scoped_rec, scoped_now)
                } else {
                    client
                        .inspect_lease_with_server_time(session_id)
                        .await
                        .map_err(|error| {
                            format!(
                                "failed to inspect daemon lease for session {session_id}: {error}"
                            )
                        })?
                }
            }
            None => (None, None),
        };
        let eval_now = server_now.unwrap_or_else(now_unix_ms);
        let (daemon_held, daemon_holder_pid, daemon_lease_epoch, daemon_move_state) =
            match daemon_rec {
                Some(rec) => {
                    let held = rec.is_held_and_valid(eval_now);
                    (
                        held,
                        if held {
                            rec.holder.as_ref().map(|holder| holder.pid)
                        } else {
                            None
                        },
                        Some(rec.lease_epoch.as_u64()),
                        Some(format!("{:?}", rec.move_state)),
                    )
                }
                None => (false, None, None, None),
            };
        entries.push(SessionLeaseInspectionEntry {
            session_id: session_id.as_u64(),
            stored,
            daemon_held,
            daemon_holder_pid,
            daemon_lease_epoch,
            daemon_move_state,
        });
    }

    if json_output {
        print_json(&entries)?;
    } else {
        for entry in &entries {
            let state = entry
                .stored
                .as_ref()
                .map_or("missing", |row| row.move_state.as_str());
            print_line(format_args!(
                "session={} stored_state={} daemon_held={} daemon_pid={:?}",
                entry.session_id, state, entry.daemon_held, entry.daemon_holder_pid
            ))?;
        }
    }
    Ok(entries)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
