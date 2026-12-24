//! `daemon serve` and `daemon ping`: the coordination daemon of the current user.

use std::{path::Path, sync::Arc, time::Duration};

use oms_daemon::{
    DaemonClient, DaemonServer, DaemonServices, DaemonStateStore, UnavailableRefresher,
};
use oms_platform_user::Termination;
use serde::Serialize;

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
};

#[derive(Debug, Serialize)]
struct DaemonStatusOutput<'a> {
    status: &'static str,
    socket: &'a Path,
    daemon_pid: u32,
}

/// Serve the daemon on `socket` until the user or the system ends the program.
pub async fn serve(socket: &Path, json_output: bool) -> AdminResult<()> {
    serve_with_options(socket, None, None, json_output).await
}

/// Serve the daemon on `socket` with optional durable SQLite `state_db` and idle auto-exit timeout.
pub async fn serve_with_options(
    socket: &Path,
    state_db: Option<&Path>,
    idle_timeout_ms: Option<u64>,
    json_output: bool,
) -> AdminResult<()> {
    let idle_timeout = match idle_timeout_ms {
        Some(0) => {
            return Err("--idle-timeout-ms must be >= 1".to_owned());
        }
        Some(ms) => Some(Duration::from_millis(ms)),
        None => None,
    };
    let services = match state_db {
        Some(db_path) => {
            let store = Arc::new(DaemonStateStore::open(db_path).map_err(|error| {
                format!(
                    "failed to open daemon state store `{}`: {error}",
                    db_path.display()
                )
            })?);
            DaemonServices::for_user_persistent(store, Arc::new(UnavailableRefresher)).map_err(
                |error| format!("failed to initialize persistent daemon services: {error}"),
            )?
        }
        None => DaemonServices::for_user(),
    };

    let server = DaemonServer::bind(socket, services).map_err(|error| {
        format!(
            "failed to bind daemon socket `{}`: {error}",
            socket.display()
        )
    })?;
    let mut termination = Termination::listen()
        .map_err(|error| format!("failed to install the termination handler: {error}"))?;
    let handle = server.spawn_with_idle_timeout(idle_timeout);

    let ready = DaemonStatusOutput {
        status: "listening",
        socket: handle.socket_path(),
        daemon_pid: std::process::id(),
    };
    if json_output {
        print_json(&ready)?;
    } else {
        print_line(format_args!(
            "OMS coordination daemon listening on {} (pid={}, {})",
            ready.socket.display(),
            ready.daemon_pid,
            if cfg!(unix) {
                "mode=0600"
            } else {
                "only for you"
            }
        ))?;
    }
    tokio::select! {
        () = termination.received() => {
            handle.shutdown().await;
        }
        () = handle.wait_closed() => {
            handle.shutdown().await;
        }
    }
    Ok(())
}

/// Ask the daemon on `socket` for its process ID.
pub async fn ping(socket: &Path, json_output: bool) -> AdminResult<()> {
    let mut client = DaemonClient::connect(socket).await.map_err(|error| {
        format!(
            "failed to connect to daemon socket `{}`: {error}",
            socket.display()
        )
    })?;
    let daemon_pid = client
        .ping()
        .await
        .map_err(|error| format!("daemon ping failed: {error}"))?;

    let out = DaemonStatusOutput {
        status: "pong",
        socket,
        daemon_pid,
    };
    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!(
            "pong (daemon_pid={}, socket={})",
            out.daemon_pid,
            out.socket.display()
        ))?;
    }
    Ok(())
}
