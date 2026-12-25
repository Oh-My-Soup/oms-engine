//! Shared `oms-daemon` socket resolution and liveness probing for `oms run` and `oms tui` (`CS-85`).

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use oms_daemon::DaemonClient;

/// Upper bound on connecting to and pinging the default per-user `oms-daemon` socket during
/// auto-discovery so a stale or wedged listener never stalls CLI startup.
const DAEMON_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Resolve the `oms-daemon` socket path to pass to `SessionCoordinatorBuilder::with_daemon_socket`.
///
/// - When the operator supplies an explicit `--daemon-socket`, it is returned verbatim without
///   probing so session creation/recovery fails closed if that daemon is unreachable.
/// - Otherwise, the default per-user daemon socket path is probed via `DaemonClient::connect` and
///   `ping()` under [`DAEMON_PROBE_TIMEOUT`], returning `Some(path)` only if a live daemon
///   responds. Probing via IPC works identically on Unix sockets and Windows named pipes and
///   ignores stale Unix socket files left behind by an abrupt crash.
pub(crate) async fn resolve_daemon_socket(explicit: Option<&Path>) -> Option<PathBuf> {
    let default_path = oms_daemon::default_daemon_socket_path().ok();
    resolve_daemon_socket_with_default(explicit, default_path.as_deref()).await
}

async fn resolve_daemon_socket_with_default(
    explicit: Option<&Path>,
    default_candidate: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    let candidate = default_candidate?;
    let probe = async {
        let mut client = DaemonClient::connect(candidate).await.ok()?;
        client.ping().await.ok()?;
        Some(candidate.to_path_buf())
    };
    tokio::time::timeout(DAEMON_PROBE_TIMEOUT, probe)
        .await
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;
    use oms_daemon::{DaemonClient, DaemonServer, DaemonServices};

    use super::resolve_daemon_socket_with_default;
    use crate::cli_args::{Cli, Commands};

    #[tokio::test]
    async fn resolve_daemon_socket_discovers_live_daemon_and_preserves_explicit_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("live-daemon.sock");
        let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
            .unwrap()
            .spawn();
        let live_path = handle.socket_path().to_path_buf();

        // Live daemon at default candidate is discovered via IPC connect + ping.
        assert_eq!(
            resolve_daemon_socket_with_default(None, Some(&live_path)).await,
            Some(live_path.clone())
        );

        // Explicit --daemon-socket is preserved verbatim even when unreachable so session
        // open/recovery fails closed rather than silently dropping daemon leasing.
        let missing_explicit = tmp.path().join("unreachable-explicit.sock");
        assert_eq!(
            resolve_daemon_socket_with_default(Some(&missing_explicit), Some(&live_path)).await,
            Some(missing_explicit.clone())
        );
        assert!(
            DaemonClient::connect(&missing_explicit).await.is_err(),
            "explicit unreachable socket must fail closed when dialed"
        );
        assert_eq!(
            resolve_daemon_socket_with_default(None, Some(&missing_explicit)).await,
            None
        );

        // Once the daemon shuts down, auto-discovery returns None.
        handle.shutdown().await;
        assert_eq!(
            resolve_daemon_socket_with_default(None, Some(&live_path)).await,
            None
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_daemon_socket_ignores_stale_unix_socket_file_and_unresponsive_listener() {
        let tmp = tempfile::tempdir().unwrap();

        // Simulate an abrupt daemon crash (SIGKILL) leaving a stale socket file on disk.
        let stale_sock = tmp.path().join("stale-daemon.sock");
        let std_listener = std::os::unix::net::UnixListener::bind(&stale_sock).unwrap();
        drop(std_listener);
        assert!(
            stale_sock.exists(),
            "dropping std UnixListener leaves stale socket inode on disk"
        );
        assert_eq!(
            resolve_daemon_socket_with_default(None, Some(&stale_sock)).await,
            None,
            "stale Unix socket file must not trigger auto-discovery"
        );

        // A stray regular file at the default socket path must also fall back to None.
        let regular_file = tmp.path().join("not-a-socket.sock");
        std::fs::write(&regular_file, b"stale").unwrap();
        assert_eq!(
            resolve_daemon_socket_with_default(None, Some(&regular_file)).await,
            None
        );

        // A wedged listener that accepts connections without answering Ping times out cleanly.
        let hung_sock = tmp.path().join("hung-daemon.sock");
        let hung_listener = tokio::net::UnixListener::bind(&hung_sock).unwrap();
        let acceptor = tokio::spawn(async move {
            if let Ok((_stream, _addr)) = hung_listener.accept().await {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        });
        assert_eq!(
            resolve_daemon_socket_with_default(None, Some(&hung_sock)).await,
            None,
            "unresponsive socket must time out and fall back to None"
        );
        acceptor.abort();
    }

    #[test]
    fn cli_parses_daemon_socket_flag_for_both_run_and_tui() {
        let tui_cli = Cli::try_parse_from(["oms", "tui", "--daemon-socket", "/tmp/tui.sock"])
            .expect("oms tui --daemon-socket must parse");
        match tui_cli.command {
            Some(Commands::Tui(args)) => {
                assert_eq!(args.daemon_socket, Some(PathBuf::from("/tmp/tui.sock")));
            }
            other => panic!("expected Tui command, got {other:?}"),
        }

        let run_cli = Cli::try_parse_from([
            "oms",
            "run",
            "--data-dir",
            "/tmp/data",
            "--workspace",
            "/tmp/ws",
            "--prompt",
            "hello",
            "--daemon-socket",
            "/tmp/run.sock",
        ])
        .expect("oms run --daemon-socket must parse");
        match run_cli.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.daemon_socket, Some(PathBuf::from("/tmp/run.sock")));
            }
            other => panic!("expected Run command, got {other:?}"),
        }
    }
}
