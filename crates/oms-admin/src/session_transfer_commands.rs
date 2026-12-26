//! Portable session transfer (`session pack`, `session unpack`, `session moved`) and
//! non-mutating lease inspection / probing (`session lease`) commands.
//!
//! Enforces strict filesystem confinement via [`ConfinedRoot`] on archive inputs/outputs
//! (rejecting `..`, symlinks, hardlinks, devices, and decompression bombs `CS-37`/`CS-48`/`CS-49`)
//! and supports both deterministic plain `.tar` and gzip-compressed `.tar.gz` archives.

use std::{
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use oms_contracts::{ExecutionContextScope, LeaseEpoch, SessionId};
use oms_daemon::{DaemonClient, SessionLeaseKey};
use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError, validate_relative_path};
use oms_platform_user::{canonicalize, private};
use oms_storage_sqlite::{
    SessionArchiveFormat, SessionPackReport, SessionUnpackReport, SqliteSessionStore,
    StaleMoveMarker, StoredSessionLeaseStatus,
};
use serde::{Deserialize, Serialize};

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

/// Non-mutating `session lease` probe summary classifying probed session IDs without taking or
/// renewing any lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLeaseProbeSummary {
    /// Session IDs with a live, unexpired lease held by a running engine.
    pub held: Vec<u64>,
    /// Session IDs confirmed free (not held and not frozen).
    pub free: Vec<u64>,
    /// Session IDs whose live ownership could not be determined (frozen, or no daemon queried
    /// for an existing session).
    pub unknown: Vec<u64>,
    /// Subset of probed session IDs carrying a durable [`StaleMoveMarker`] in SQLite.
    pub stale_moved: Vec<u64>,
    /// Authoritative evaluation timestamp in Unix milliseconds.
    pub evaluated_at_unix_ms: u64,
}

/// Pack a session into a verified single-file portable `.tar` or `.tar.gz` archive (`0600`).
///
/// Format is inferred from `out_path` via [`SessionArchiveFormat::from_path`] (`.tar` emits plain
/// tar; `.tar.gz`/`.tgz`/other emit gzip-compressed tar).
pub fn pack_session(
    data_dir: &Path,
    session_id: u64,
    out_path: &Path,
    json_output: bool,
) -> AdminResult<SessionPackReport> {
    let format = SessionArchiveFormat::from_path(out_path);
    pack_session_with_format(data_dir, session_id, out_path, format, json_output)
}

/// Pack a session into a verified single-file portable archive in explicit `format` (`.tar` or
/// `.tar.gz`), strictly confined via [`ConfinedRoot`] so traversal, symlinked parents/targets,
/// and non-regular output paths are rejected before writing (`CS-48`/`CS-49`).
pub fn pack_session_with_format(
    data_dir: &Path,
    session_id: u64,
    out_path: &Path,
    format: SessionArchiveFormat,
    json_output: bool,
) -> AdminResult<SessionPackReport> {
    let sid = require_session_id(session_id)?;
    verify_confined_archive_output_path(out_path)?;
    let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let report = store
        .pack_session_to_file_with_format(sid, out_path, format)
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

/// Verify and unpack a portable `.tar` or `.tar.gz` session archive into
/// `<data_dir>/sessions.sqlite`, strictly confined via [`ConfinedRoot`].
pub fn unpack_session(
    data_dir: &Path,
    archive_path: &Path,
    target_scope_override: Option<ExecutionContextScope>,
    json_output: bool,
) -> AdminResult<SessionUnpackReport> {
    verify_confined_archive_input_path(archive_path)?;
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

/// Persist a durable [`StaleMoveMarker`] for `session_id` (`session moved --to <destination_label>`)
/// so subsequent resumes detect the stale marker and automatically fork instead of mutating the
/// moved lineage.
pub fn mark_session_moved(
    data_dir: &Path,
    session_id: u64,
    destination_label: &str,
    json_output: bool,
) -> AdminResult<StaleMoveMarker> {
    let sid = require_session_id(session_id)?;
    let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let marker = store
        .mark_session_moved(sid, destination_label)
        .map_err(|error| format!("session moved failed: {error}"))?;

    if json_output {
        print_json(&marker)?;
    } else {
        print_line(format_args!("Marked OMS session as moved:"))?;
        print_line(format_args!("  session_id        : {}", marker.session_id))?;
        print_line(format_args!(
            "  destination_label : {}",
            marker.destination_label
        ))?;
        print_line(format_args!(
            "  marked_revision   : {}",
            marker.marked_revision
        ))?;
    }
    Ok(marker)
}

/// Persist a durable [`StaleMoveMarker`] after probing an optional live `oms-daemon` socket to
/// refuse marking a session moved while another live engine holds its lease (`CS-33`).
pub async fn mark_session_moved_checked(
    data_dir: &Path,
    session_id: u64,
    destination_label: &str,
    daemon_socket: Option<&Path>,
    json_output: bool,
) -> AdminResult<StaleMoveMarker> {
    let sid = require_session_id(session_id)?;
    if let Some(socket) = daemon_socket {
        let mut client = DaemonClient::connect(socket).await.map_err(|error| {
            format!(
                "failed to connect to daemon socket `{}`: {error}",
                socket.display()
            )
        })?;
        let probe = client
            .probe_session_leases(Some(data_dir), &[sid])
            .await
            .map_err(|error| format!("failed to probe daemon lease for session {sid}: {error}"))?;
        if probe.held.contains(&sid) {
            return Err(format!(
                "refusing to mark session {sid} moved: another live engine currently holds its lease"
            ));
        }
        if probe.unknown.contains(&sid) {
            return Err(format!(
                "refusing to mark session {sid} moved: daemon lease state is frozen or unknown"
            ));
        }
    }
    mark_session_moved(data_dir, session_id, destination_label, json_output)
}

/// Non-mutating `session lease` probe helper classifying `session_ids` into `held`, `free`,
/// `unknown`, and `stale_moved` without taking or mutating any lease.
///
/// Fails closed if `daemon_socket` is specified and connecting or querying the daemon fails
/// (`CS-33`). When `daemon_socket` is `None`, existing sessions cannot be proven free of a live
/// external owner and are conservatively reported in `unknown` while missing IDs report `free`.
pub async fn probe_session_leases(
    data_dir: &Path,
    session_ids: &[u64],
    daemon_socket: Option<&Path>,
    json_output: bool,
) -> AdminResult<SessionLeaseProbeSummary> {
    let mut typed_ids = Vec::with_capacity(session_ids.len());
    for &raw_id in session_ids {
        typed_ids.push(require_session_id(raw_id)?);
    }

    let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))?;
    let target_ids: Vec<SessionId> = if typed_ids.is_empty() {
        store
            .inspect_session_leases(&[])
            .map_err(|error| format!("failed to list stored sessions: {error}"))?
            .into_iter()
            .map(|row| row.session_id)
            .collect()
    } else {
        typed_ids
    };

    let mut stale_moved = Vec::new();
    for &sid in &target_ids {
        if store
            .load_stale_move_marker(sid)
            .map_err(|error| {
                format!("failed to load stale move marker for session {sid}: {error}")
            })?
            .is_some()
        {
            stale_moved.push(sid.as_u64());
        }
    }

    let summary = if let Some(socket) = daemon_socket {
        let mut client = DaemonClient::connect(socket).await.map_err(|error| {
            format!(
                "failed to connect to daemon socket `{}`: {error}",
                socket.display()
            )
        })?;
        let probe = client
            .probe_session_leases(Some(data_dir), &target_ids)
            .await
            .map_err(|error| format!("failed to probe daemon session leases: {error}"))?;
        SessionLeaseProbeSummary {
            held: probe.held.into_iter().map(SessionId::as_u64).collect(),
            free: probe.free.into_iter().map(SessionId::as_u64).collect(),
            unknown: probe.unknown.into_iter().map(SessionId::as_u64).collect(),
            stale_moved,
            evaluated_at_unix_ms: probe.evaluated_at_unix_ms,
        }
    } else {
        let mut free = Vec::new();
        let mut unknown = Vec::new();
        for &sid in &target_ids {
            match store
                .inspect_session_lease(sid)
                .map_err(|error| format!("failed to inspect stored session {sid}: {error}"))?
            {
                Some(_) => unknown.push(sid.as_u64()),
                None => free.push(sid.as_u64()),
            }
        }
        SessionLeaseProbeSummary {
            held: Vec::new(),
            free,
            unknown,
            stale_moved,
            evaluated_at_unix_ms: now_unix_ms(),
        }
    };

    if json_output {
        print_json(&summary)?;
    } else {
        for &id in &summary.held {
            print_line(format_args!("held\t{id}"))?;
        }
        for &id in &summary.free {
            print_line(format_args!("free\t{id}"))?;
        }
        for &id in &summary.unknown {
            print_line(format_args!("unknown\t{id}"))?;
        }
        for &id in &summary.stale_moved {
            print_line(format_args!("stale_moved\t{id}"))?;
        }
    }
    Ok(summary)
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

fn verify_confined_archive_input_path(path: &Path) -> AdminResult<()> {
    let (parent, leaf) = split_archive_path(path)?;
    reject_archive_ancestor_symlinks(parent, path)?;
    let canonical_parent = canonicalize(parent).map_err(|error| {
        format!(
            "refusing archive input `{}` (parent resolution failed): {error}",
            path.display()
        )
    })?;
    let root = ConfinedRoot::open(&canonical_parent).map_err(|error| {
        format!(
            "refusing archive input `{}` (parent confinement check failed): {error}",
            path.display()
        )
    })?;
    let stat = root
        .stat_entry(leaf)
        .map_err(|error| format!("refusing archive input `{}`: {error}", path.display()))?;
    if stat.kind != EntryKind::File {
        return Err(format!(
            "refusing non-regular archive input `{}` ({:?})",
            path.display(),
            stat.kind
        ));
    }
    Ok(())
}

fn verify_confined_archive_output_path(path: &Path) -> AdminResult<()> {
    let (parent, leaf) = split_archive_path(path)?;
    reject_archive_ancestor_symlinks(parent, path)?;
    match std::fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() && !is_macos_os_root_symlink(parent) => {
            return Err(format!(
                "refusing archive output `{}` inside symlinked directory `{}`",
                path.display(),
                parent.display()
            ));
        }
        Ok(meta) if !meta.file_type().is_dir() && !is_macos_os_root_symlink(parent) => {
            return Err(format!(
                "refusing archive output `{}`: parent `{}` is not a directory",
                path.display(),
                parent.display()
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "refusing archive output `{}`: failed to stat parent `{}`: {error}",
                path.display(),
                parent.display()
            ));
        }
    }
    let canonical_parent = canonicalize(parent).map_err(|error| {
        format!(
            "refusing archive output `{}` (parent resolution failed): {error}",
            path.display()
        )
    })?;
    let root = ConfinedRoot::open(&canonical_parent).map_err(|error| {
        format!(
            "refusing archive output `{}` (parent confinement check failed): {error}",
            path.display()
        )
    })?;
    match root.stat_entry(leaf) {
        Ok(stat) if stat.kind == EntryKind::File => Ok(()),
        Ok(stat) => Err(format!(
            "refusing non-regular archive output `{}` ({:?})",
            path.display(),
            stat.kind
        )),
        Err(FsSafeError::NotFound { .. }) => Ok(()),
        Err(error) => Err(format!(
            "refusing archive output `{}`: {error}",
            path.display()
        )),
    }
}

fn is_macos_os_root_symlink(path: &Path) -> bool {
    cfg!(target_os = "macos") && matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
}

fn reject_archive_ancestor_symlinks(dir: &Path, display_path: &Path) -> AdminResult<()> {
    let mut prefix = PathBuf::new();
    for component in dir.components() {
        prefix.push(component);
        if matches!(component, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        if is_macos_os_root_symlink(&prefix) {
            continue;
        }
        match std::fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing archive path `{}` traversing symlinked ancestor `{}`",
                        display_path.display(),
                        prefix.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "refusing archive path `{}` with non-directory ancestor `{}`",
                        display_path.display(),
                        prefix.display()
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(format!(
                    "refusing archive path `{}`: failed to stat ancestor `{}`: {error}",
                    display_path.display(),
                    prefix.display()
                ));
            }
        }
    }
    Ok(())
}

fn split_archive_path(path: &Path) -> AdminResult<(&Path, &str)> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(format!(
            "archive path `{}` must not contain `..` traversal segments",
            path.display()
        ));
    }
    let leaf = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid archive path `{}`", path.display()))?;
    validate_relative_path(leaf)
        .map_err(|error| format!("invalid archive filename `{}`: {error}", path.display()))?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    Ok((parent, leaf))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
