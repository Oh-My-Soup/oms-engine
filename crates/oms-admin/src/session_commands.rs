//! Session files: import JSONL v3, and export and import JSONL v4.

use std::{
    fmt::Display,
    path::{Path, PathBuf},
};

use oms_contracts::{EngineId, LeaseEpoch, SessionId};
use oms_platform_user::private;
use oms_storage_sqlite::{SqliteSessionStore, V3ImportReport};
use oms_store::execution_context_key;
use serde::Serialize;

use crate::{
    AdminResult,
    input_file::read_text,
    json_output::{print_json, print_line, write_stdout},
    private_file::write_private_file,
    terminal_text::escape_json_controls,
};

/// Lines in the text output of [`import_v3`]. The JSON output is always complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportV3Summary {
    /// The imported messages and tool calls.
    Short,
    /// Also how many entries the file has, in total and on the active branch.
    WithEntryCounts,
}

#[derive(Debug, Serialize)]
struct SessionExportV4Output {
    session_id: u64,
    out_path: Option<PathBuf>,
    bytes_written: usize,
    line_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    jsonl_v4: Option<String>,
}

#[derive(Debug, Serialize)]
struct SessionImportV4Output {
    session_id: u64,
    active_branch_id: u64,
    revision: u64,
    lease_holder: u64,
    lease_epoch: u64,
    context_key: String,
    schema_version: String,
}

/// New engine ID for a writer to the sessions of `store`.
pub(crate) fn allocate_engine_id(store: &SqliteSessionStore) -> AdminResult<EngineId> {
    store
        .allocate_engine_id()
        .map_err(|error| format!("failed to allocate an engine ID: {error}"))
}

pub(crate) fn require_session_id(session_id: u64) -> AdminResult<SessionId> {
    if session_id == 0 {
        return Err("--session-id must be >= 1".to_owned());
    }
    Ok(SessionId::new(session_id))
}

fn create_data_dir(data_dir: &Path) -> AdminResult<()> {
    private::create_dir_all(data_dir).map_err(|error| {
        format!(
            "failed to create --data-dir `{}`: {error}",
            data_dir.display()
        )
    })
}

fn open_session_store(data_dir: &Path) -> AdminResult<SqliteSessionStore> {
    SqliteSessionStore::open(data_dir.join("sessions.sqlite"))
        .map_err(|error| format!("failed to open sessions.sqlite: {error}"))
}

/// Import a legacy JSONL v3 session file as session `session_id`.
pub fn import_v3(
    data_dir: &Path,
    jsonl: &Path,
    session_id: u64,
    summary: ImportV3Summary,
    json_output: bool,
) -> AdminResult<()> {
    let session_id = require_session_id(session_id)?;
    create_data_dir(data_dir)?;
    let jsonl_text = read_text("--jsonl", jsonl)?;
    let store = open_session_store(data_dir)?;

    let report = store
        .import_jsonl_v3(
            &jsonl_text,
            session_id,
            allocate_engine_id(&store)?,
            LeaseEpoch::initial(),
        )
        .map_err(|error| format!("JSONL v3 import failed: {error}"))?;

    if json_output {
        print_json(&report)?;
    } else {
        print_v3_report(&report, summary)?;
    }
    Ok(())
}

fn print_v3_report(report: &V3ImportReport, summary: ImportV3Summary) -> AdminResult<()> {
    let label_width = match summary {
        ImportV3Summary::Short => 17,
        ImportV3Summary::WithEntryCounts => 18,
    };
    let print_field = |label: &str, value: &dyn Display| {
        print_line(format_args!("  {label:<label_width$} : {value}"))
    };

    print_line(format_args!("Imported legacy JSONL v3 session:"))?;
    print_field("session_id", &report.header.session_id.as_u64())?;
    print_field("legacy_session_id", &report.legacy_session_id)?;
    print_field("legacy_cwd", &report.legacy_cwd)?;
    if let Some(title) = &report.title {
        print_field("title", title)?;
    }
    if summary == ImportV3Summary::WithEntryCounts {
        print_field("total_v3_entries", &report.total_v3_entries)?;
        print_field("active_branch_len", &report.active_branch_v3_entries)?;
    }
    print_field("imported_messages", &report.imported_message_count)?;
    print_field("paired_tool_calls", &report.paired_tool_call_count)?;
    Ok(())
}

/// Export a session as JSONL v4 to `out_path` with mode 0600, or to stdout.
pub fn export_v4(
    data_dir: &Path,
    session_id: u64,
    out_path: Option<&Path>,
    json_output: bool,
) -> AdminResult<()> {
    let export_id = require_session_id(session_id)?;
    let store = open_session_store(data_dir)?;
    let exported = store
        .export_jsonl_v4(export_id)
        .map_err(|error| format!("JSONL v4 export failed: {error}"))?;
    let line_count = exported.lines().count();

    if let Some(path) = out_path {
        write_private_file(path, exported.as_bytes())?;
        let out = SessionExportV4Output {
            session_id,
            out_path: Some(path.to_path_buf()),
            bytes_written: exported.len(),
            line_count,
            jsonl_v4: None,
        };
        if json_output {
            print_json(&out)?;
        } else {
            print_line(format_args!("Exported OMS v2 JSONL v4 session:"))?;
            print_line(format_args!("  session_id    : {}", out.session_id))?;
            print_line(format_args!("  out_path      : {}", path.display()))?;
            print_line(format_args!("  bytes_written : {}", out.bytes_written))?;
            print_line(format_args!("  line_count    : {}", out.line_count))?;
        }
    } else if json_output {
        let out = SessionExportV4Output {
            session_id,
            out_path: None,
            bytes_written: exported.len(),
            line_count,
            jsonl_v4: Some(exported),
        };
        print_json(&out)?;
    } else {
        write_stdout(&escape_json_controls(&exported))?;
    }
    Ok(())
}

/// Import a JSONL v4 session file.
pub fn import_v4(data_dir: &Path, jsonl: &Path, json_output: bool) -> AdminResult<()> {
    create_data_dir(data_dir)?;
    let jsonl_v4 = read_text("--jsonl", jsonl)?;
    let store = open_session_store(data_dir)?;

    let header = store
        .import_jsonl_v4(
            &jsonl_v4,
            allocate_engine_id(&store)?,
            LeaseEpoch::initial(),
        )
        .map_err(|error| format!("JSONL v4 import failed: {error}"))?;

    let out = SessionImportV4Output {
        session_id: header.session_id.as_u64(),
        active_branch_id: header.active_branch_id.as_u64(),
        revision: header.revision,
        lease_holder: header.lease_holder.as_u64(),
        lease_epoch: header.lease_epoch.as_u64(),
        context_key: execution_context_key(&header.context_scope),
        schema_version: header.schema_version.to_string(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Imported OMS v2 JSONL v4 session:"))?;
        print_line(format_args!("  session_id       : {}", out.session_id))?;
        print_line(format_args!(
            "  active_branch_id : {}",
            out.active_branch_id
        ))?;
        print_line(format_args!("  revision         : {}", out.revision))?;
        print_line(format_args!("  context_key      : {}", out.context_key))?;
        print_line(format_args!("  schema_version   : {}", out.schema_version))?;
    }
    Ok(())
}
