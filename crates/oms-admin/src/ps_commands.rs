//! Supervised `proc` unit inspection and control commands (`oms ps`, `[P1-01]`).

use std::path::Path;

use oms_daemon::{DaemonClient, ProcUnitSnapshot};

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
};

/// List supervised `proc` units hosted by the daemon on `socket`.
pub async fn list_units(socket: &Path, json_output: bool) -> AdminResult<Vec<ProcUnitSnapshot>> {
    let mut client = DaemonClient::connect(socket).await.map_err(|error| {
        format!(
            "failed to connect to daemon socket `{}`: {error}",
            socket.display()
        )
    })?;
    let units = client
        .list_units()
        .await
        .map_err(|error| format!("failed to list daemon units: {error}"))?;
    if json_output {
        print_json(&units)?;
    } else {
        for unit in &units {
            print_line(format_args!(
                "{}\t{:?}\tready={}\tpid={:?}\trestarts={}",
                unit.unit_id, unit.status, unit.ready, unit.pid, unit.restart_count
            ))?;
        }
    }
    Ok(units)
}

/// Read recent log lines from a supervised `proc` unit.
pub async fn unit_logs(
    socket: &Path,
    unit_id: &str,
    max_lines: usize,
    grep: Option<String>,
    json_output: bool,
) -> AdminResult<Vec<String>> {
    let mut client = DaemonClient::connect(socket).await.map_err(|error| {
        format!(
            "failed to connect to daemon socket `{}`: {error}",
            socket.display()
        )
    })?;
    let lines = client
        .unit_logs(unit_id, max_lines, grep)
        .await
        .map_err(|error| format!("failed to read logs for unit `{unit_id}`: {error}"))?;
    if json_output {
        print_json(&lines)?;
    } else {
        for line in &lines {
            print_line(format_args!("{line}"))?;
        }
    }
    Ok(lines)
}

/// Stop a supervised `proc` unit hosted by the daemon.
pub async fn stop_unit(
    socket: &Path,
    unit_id: &str,
    json_output: bool,
) -> AdminResult<ProcUnitSnapshot> {
    let mut client = DaemonClient::connect(socket).await.map_err(|error| {
        format!(
            "failed to connect to daemon socket `{}`: {error}",
            socket.display()
        )
    })?;
    let snapshot = client
        .stop_unit(unit_id)
        .await
        .map_err(|error| format!("failed to stop unit `{unit_id}`: {error}"))?;
    if json_output {
        print_json(&snapshot)?;
    } else {
        print_line(format_args!(
            "Stopped unit `{}` (status={:?}, exit_code={:?})",
            snapshot.unit_id, snapshot.status, snapshot.exit_code
        ))?;
    }
    Ok(snapshot)
}
