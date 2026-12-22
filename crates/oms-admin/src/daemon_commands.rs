//! `daemon serve` and `daemon ping`: the coordination daemon of the current user.

#![expect(clippy::print_stdout, reason = "command line output")]

use std::{io::Write, path::Path};

use oms_daemon::{DaemonClient, DaemonServer, DaemonServices};
use serde::Serialize;
use tokio::signal::unix::{SignalKind, signal};

use crate::{AdminResult, json_output::print_json};

#[derive(Debug, Serialize)]
struct DaemonStatusOutput<'a> {
    status: &'static str,
    socket: &'a Path,
    daemon_pid: u32,
}

/// Serve the daemon on `socket` until SIGTERM or SIGINT.
pub async fn serve(socket: &Path, json_output: bool) -> AdminResult<()> {
    let server = DaemonServer::bind(socket, DaemonServices::new()).map_err(|error| {
        format!(
            "failed to bind daemon socket `{}`: {error}",
            socket.display()
        )
    })?;
    let handle = server.spawn();

    let ready = DaemonStatusOutput {
        status: "listening",
        socket: handle.socket_path(),
        daemon_pid: std::process::id(),
    };
    if json_output {
        print_json(&ready)?;
    } else {
        println!(
            "OMS coordination daemon listening on {} (pid={}, mode=0600)",
            ready.socket.display(),
            ready.daemon_pid
        );
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort flush of the readiness line; the daemon serves either way"
    )]
    let _ = std::io::stdout().flush();

    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|error| format!("failed to install SIGTERM handler: {error}"))?;
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|error| format!("failed to install SIGINT handler: {error}"))?;

    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }

    handle.shutdown().await;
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
        println!(
            "pong (daemon_pid={}, socket={})",
            out.daemon_pid,
            out.socket.display()
        );
    }
    Ok(())
}
