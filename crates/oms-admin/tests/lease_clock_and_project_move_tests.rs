//! Regression tests for `oms-admin` daemon-clock lease evaluation across restarts and POSIX
//! trailing-slash symlink rejection in `move_project`.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use oms_admin::project_move_commands::move_project;
use oms_admin::{
    gc_commands::{run_gc, run_gc_with_daemon},
    session_transfer_commands::inspect_session_leases,
};
use oms_contracts::{
    BranchId, EngineId, ExecutionContextScope, LeaseEpoch, SESSION_SCHEMA_VERSION, SessionHeader,
    SessionId,
};
use oms_daemon::{
    DaemonClient, DaemonServer, DaemonServices, DaemonStateStore, LeaseHolder, UnavailableRefresher,
};
use oms_storage_sqlite::{GarbageCollectOptions, SqliteSessionStore};
use serde_json::json;

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn short_temp_base() -> PathBuf {
    #[cfg(unix)]
    {
        let unix_tmp = Path::new("/tmp");
        if unix_tmp.is_dir() {
            return unix_tmp.to_path_buf();
        }
    }
    std::env::temp_dir()
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = short_temp_base().join(format!(
            "oms-{prefix}-{}-{stamp:08x}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_test_header(session_id: u64) -> SessionHeader {
    let sid = SessionId::new(session_id);
    let scope = ExecutionContextScope::Session {
        session_id: sid,
        branch_id: BranchId::initial(),
    };
    serde_json::from_value(json!({
        "session_id": session_id,
        "active_branch_id": BranchId::initial().as_u64(),
        "revision": 0,
        "lease_holder": EngineId::new(1).as_u64(),
        "lease_epoch": LeaseEpoch::initial().as_u64(),
        "context_scope": scope,
        "schema_version": SESSION_SCHEMA_VERSION,
        "created_at_unix_ms": 1_000u64,
        "updated_at_unix_ms": 1_000u64,
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn gc_and_lease_inspection_honor_live_daemon_leases_across_restart() {
    let tmp = TempDir::new("gl");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let sessions_db = data_dir.join("sessions.sqlite");
    let store = SqliteSessionStore::open(&sessions_db).unwrap();
    let sid = SessionId::new(501);
    store
        .create_session(
            create_test_header(501),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let daemon_db = tmp.path().join("daemon.sqlite");
    // Keep the Unix socket path well under macOS's 103-byte sun_path limit (even via /private/tmp).
    let sock_path = tmp.path().join("d.sock");

    // Start persistent daemon, claim 60s lease, then shut down and restart on the same SQLite DB.
    {
        let state = Arc::new(DaemonStateStore::open(&daemon_db).unwrap());
        let services =
            DaemonServices::for_user_persistent(state, Arc::new(UnavailableRefresher)).unwrap();
        let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();
        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
        client
            .claim_lease(
                sid,
                LeaseHolder {
                    engine_id: EngineId::new(1),
                    pid: std::process::id(),
                    started_at_unix_ms: 1,
                },
                60_000,
            )
            .await
            .unwrap();
        drop(client);
        handle.shutdown().await;
    }

    let restarted_state = Arc::new(DaemonStateStore::open(&daemon_db).unwrap());
    let restarted_services =
        DaemonServices::for_user_persistent(restarted_state, Arc::new(UnavailableRefresher))
            .unwrap();
    let restarted_handle = DaemonServer::bind(&sock_path, restarted_services)
        .unwrap()
        .spawn();

    let gc_opts = GarbageCollectOptions {
        dry_run: false,
        delete_older_than_days: Some(1),
        ..GarbageCollectOptions::default()
    };
    // Without a live daemon socket, destructive GC options MUST be refused fail-closed.
    assert!(
        run_gc(&data_dir, &gc_opts, false).is_err(),
        "run_gc must refuse delete_older_than_days without a daemon"
    );
    assert!(
        run_gc_with_daemon(&data_dir, &gc_opts, None, false)
            .await
            .is_err(),
        "run_gc_with_daemon must refuse delete_older_than_days when daemon_socket is None"
    );
    let strip_opts = GarbageCollectOptions {
        dry_run: false,
        strip_replay_payloads: true,
        ..GarbageCollectOptions::default()
    };
    assert!(
        run_gc(&data_dir, &strip_opts, false).is_err(),
        "run_gc must refuse strip_replay_payloads without a daemon"
    );
    assert!(
        run_gc_with_daemon(&data_dir, &strip_opts, None, false)
            .await
            .is_err(),
        "run_gc_with_daemon must refuse strip_replay_payloads when daemon_socket is None"
    );

    let gc_report = run_gc_with_daemon(
        &data_dir,
        &gc_opts,
        Some(restarted_handle.socket_path()),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        gc_report.deleted_sessions, 0,
        "hydrated live daemon-leased session must remain protected from GC after restart"
    );

    let entries = inspect_session_leases(
        &data_dir,
        &[501],
        Some(restarted_handle.socket_path()),
        false,
    )
    .await
    .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].daemon_held);
    assert_eq!(entries[0].daemon_holder_pid, Some(std::process::id()));

    restarted_handle.shutdown().await;
}

#[cfg(unix)]
#[test]
fn move_project_rejects_symlinked_source_even_with_trailing_slash_or_dot() {
    let tmp = TempDir::new("symlink-slash");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let real_src = tmp.path().join("real-project");
    fs::create_dir_all(&real_src).unwrap();
    fs::write(real_src.join("sentinel.txt"), "keep").unwrap();

    let sym_src = tmp.path().join("sym-project");
    std::os::unix::fs::symlink(&real_src, &sym_src).unwrap();

    let dst = tmp.path().join("moved-project");

    let with_slash = PathBuf::from(format!("{}/", sym_src.display()));
    let err_slash = move_project(&data_dir, &with_slash, &dst, false, false).unwrap_err();
    assert!(
        err_slash.to_ascii_lowercase().contains("symlink"),
        "expected symlink rejection for trailing-slash path, got: {err_slash}"
    );

    let with_dot = PathBuf::from(format!("{}/.", sym_src.display()));
    let err_dot = move_project(&data_dir, &with_dot, &dst, false, false).unwrap_err();
    assert!(
        err_dot.to_ascii_lowercase().contains("symlink"),
        "expected symlink rejection for trailing-dot path, got: {err_dot}"
    );

    assert!(
        real_src.exists(),
        "real target directory must remain intact"
    );
    assert!(!dst.exists(), "destination must not be created");
}

#[tokio::test(flavor = "multi_thread")]
async fn gc_and_lease_inspection_isolate_scoped_daemon_leases_between_data_dirs() {
    let tmp = TempDir::new("sc");
    let dir_a = tmp.path().join("a");
    let dir_b = tmp.path().join("b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let sid = SessionId::new(1);
    for dir in [&dir_a, &dir_b] {
        let store = SqliteSessionStore::open(dir.join("sessions.sqlite")).unwrap();
        store
            .create_session(
                create_test_header(1),
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
    }

    let sock_path = tmp.path().join("d.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    client
        .acquire_session_lease_for_dir(
            &dir_a,
            sid,
            LeaseHolder {
                engine_id: EngineId::new(1),
                pid: std::process::id(),
                started_at_unix_ms: 1,
            },
            60_000,
        )
        .await
        .unwrap();
    drop(client);

    let inspected_a = inspect_session_leases(&dir_a, &[1], Some(handle.socket_path()), false)
        .await
        .unwrap();
    assert_eq!(inspected_a.len(), 1);
    assert!(inspected_a[0].daemon_held);

    let inspected_b = inspect_session_leases(&dir_b, &[1], Some(handle.socket_path()), false)
        .await
        .unwrap();
    assert_eq!(inspected_b.len(), 1);
    assert!(
        !inspected_b[0].daemon_held,
        "dir_a scoped lease must not bleed into dir_b lease inspection"
    );

    let gc_opts = GarbageCollectOptions {
        dry_run: false,
        delete_older_than_days: Some(1),
        ..GarbageCollectOptions::default()
    };
    let gc_a = run_gc_with_daemon(&dir_a, &gc_opts, Some(handle.socket_path()), false)
        .await
        .unwrap();
    assert_eq!(
        gc_a.deleted_sessions, 0,
        "dir_a session 1 must stay protected by its scoped lease"
    );

    let gc_b = run_gc_with_daemon(&dir_b, &gc_opts, Some(handle.socket_path()), false)
        .await
        .unwrap();
    assert_eq!(
        gc_b.deleted_sessions, 1,
        "dir_b session 1 must not be falsely pinned by dir_a's scoped lease"
    );

    handle.shutdown().await;
}
