//! Integration tests for `oms-admin` stale-move marking (`session moved`), non-mutating
//! `session lease` probing, and confined `.tar` / `.tar.gz` pack/unpack finalization.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "integration tests"
)]

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_admin::session_transfer_commands::{
    mark_session_moved, mark_session_moved_checked, pack_session, probe_session_leases,
    unpack_session,
};
use oms_contracts::{
    BranchId, EngineId, ExecutionContextScope, LeaseEpoch, SESSION_SCHEMA_VERSION, SessionHeader,
    SessionId,
};
use oms_daemon::{DaemonClient, DaemonServer, DaemonServices, LeaseHolder, SessionLeaseKey};
use oms_storage_sqlite::SqliteSessionStore;
use serde_json::json;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _clean = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

fn create_test_header(session_id: u64) -> SessionHeader {
    serde_json::from_value(json!({
        "session_id": session_id,
        "active_branch_id": BranchId::initial().as_u64(),
        "revision": 0,
        "lease_holder": EngineId::new(1).as_u64(),
        "lease_epoch": LeaseEpoch::initial().as_u64(),
        "context_scope": ExecutionContextScope::UserGlobal,
        "schema_version": SESSION_SCHEMA_VERSION,
        "created_at_unix_ms": 1_735_000_000_000u64,
        "updated_at_unix_ms": 1_735_000_000_000u64,
    }))
    .unwrap()
}

#[test]
fn admin_pack_and_unpack_handle_plain_tar_and_tar_gz_and_reject_traversal() {
    let dir = TestTempDir::new("oms-admin-tar-transfer");
    let src_dir = dir.path().join("src");
    let dst_tar_dir = dir.path().join("dst-tar");
    let dst_tgz_dir = dir.path().join("dst-tgz");
    fs::create_dir_all(&src_dir).unwrap();

    let store = SqliteSessionStore::open(src_dir.join("sessions.sqlite")).unwrap();
    store
        .create_session(
            create_test_header(1),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let plain_tar = dir.path().join("session.tar");
    let gzip_tar = dir.path().join("session.tar.gz");

    pack_session(&src_dir, 1, &plain_tar, true).unwrap();
    pack_session(&src_dir, 1, &gzip_tar, true).unwrap();

    assert_ne!(
        fs::read(&plain_tar).unwrap().get(..2),
        Some(&[0x1f, 0x8b][..])
    );
    assert_eq!(
        fs::read(&gzip_tar).unwrap().get(..2),
        Some(&[0x1f, 0x8b][..])
    );

    let unpacked_tar = unpack_session(&dst_tar_dir, &plain_tar, None, true).unwrap();
    let unpacked_tgz = unpack_session(&dst_tgz_dir, &gzip_tar, None, true).unwrap();
    assert_eq!(unpacked_tar.session_id, SessionId::new(1));
    assert_eq!(unpacked_tgz.session_id, SessionId::new(1));

    // Path traversal `..` fails closed on both pack and unpack.
    let bad_path = dir.path().join("nested/../escape.tar");
    assert!(pack_session(&src_dir, 1, &bad_path, true).is_err());
    assert!(unpack_session(&dst_tar_dir, &bad_path, None, true).is_err());
}

#[cfg(unix)]
#[test]
fn admin_pack_and_unpack_reject_intermediate_ancestor_and_dangling_parent_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TestTempDir::new("oms-admin-ancestor-symlinks");
    let src_dir = dir.path().join("src");
    let dst_dir = dir.path().join("dst");
    let outside = dir.path().join("outside");
    let outside_sub = outside.join("sub");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&outside_sub).unwrap();

    let store = SqliteSessionStore::open(src_dir.join("sessions.sqlite")).unwrap();
    store
        .create_session(
            create_test_header(1),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let real_archive = outside_sub.join("in.tar");
    pack_session(&src_dir, 1, &real_archive, true).unwrap();

    let symlink_dir = dir.path().join("link-dir");
    symlink(&outside, &symlink_dir).unwrap();

    assert!(pack_session(&src_dir, 1, &symlink_dir.join("sub").join("out.tar"), true).is_err());
    assert!(
        pack_session(
            &src_dir,
            1,
            &symlink_dir.join("new-sub").join("out.tar.gz"),
            true
        )
        .is_err()
    );
    assert!(!outside.join("new-sub").exists());
    assert!(
        unpack_session(
            &dst_dir,
            &symlink_dir.join("sub").join("in.tar"),
            None,
            true
        )
        .is_err()
    );

    let dangling = dir.path().join("dangling");
    symlink(dir.path().join("missing-target"), &dangling).unwrap();
    assert!(pack_session(&src_dir, 1, &dangling.join("out.tar"), true).is_err());
    assert!(pack_session(&src_dir, 1, &dangling.join("nested").join("out.tar"), true).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_mark_session_moved_and_lease_probe_enforce_live_daemon_safety() {
    let dir = TestTempDir::new("oms-admin-moved-probe");
    let data_dir = dir.path().join("data");
    let sock_path = dir.path().join("daemon.sock");
    fs::create_dir_all(&data_dir).unwrap();

    {
        let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite")).unwrap();
        store
            .create_session(
                create_test_header(1),
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
        store
            .create_session(
                create_test_header(2),
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
    }

    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    let lease = client
        .acquire_session_lease_for_dir(
            &data_dir,
            SessionId::new(1),
            LeaseHolder {
                engine_id: EngineId::new(4),
                pid: 9001,
                started_at_unix_ms: 1_735_000_000_000,
            },
            60_000,
        )
        .await
        .unwrap();

    // Checked move refuses while session 1 is actively leased.
    assert!(
        mark_session_moved_checked(&data_dir, 1, "cloud-box", Some(handle.socket_path()), true,)
            .await
            .is_err()
    );

    // Session 2 is free and can be marked moved cleanly.
    let marker2 = mark_session_moved(&data_dir, 2, "cloud-box", true).unwrap();
    assert_eq!(marker2.session_id, SessionId::new(2));
    assert_eq!(marker2.destination_label, "cloud-box");

    // Non-mutating probe reports session 1 held, session 2 free + stale_moved, session 99 free.
    let summary = probe_session_leases(&data_dir, &[1, 2, 99], Some(handle.socket_path()), true)
        .await
        .unwrap();
    assert_eq!(summary.held, vec![1]);
    assert_eq!(summary.free, vec![2, 99]);
    assert_eq!(summary.unknown, Vec::<u64>::new());
    assert_eq!(summary.stale_moved, vec![2]);

    // Release session 1's lease -> checked move now succeeds.
    let key1 = SessionLeaseKey::for_dir(&data_dir, SessionId::new(1)).unwrap();
    client
        .release_lease_for_key(&key1, EngineId::new(4), lease.lease_epoch)
        .await
        .unwrap();
    let marker1 = mark_session_moved_checked(
        &data_dir,
        1,
        "backup-host",
        Some(handle.socket_path()),
        true,
    )
    .await
    .unwrap();
    assert_eq!(marker1.destination_label, "backup-host");

    let summary_after = probe_session_leases(&data_dir, &[1, 2], Some(handle.socket_path()), true)
        .await
        .unwrap();
    assert_eq!(summary_after.held, Vec::<u64>::new());
    assert_eq!(summary_after.free, vec![1, 2]);
    assert_eq!(summary_after.stale_moved, vec![1, 2]);

    handle.shutdown().await;
}
