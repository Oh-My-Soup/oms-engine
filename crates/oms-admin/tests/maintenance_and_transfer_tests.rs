//! Integration tests for `oms-admin` storage maintenance (`gc`), project scope relocation (`mv`),
//! portable session transfer (`pack`/`unpack`), and live+stored lease inspection (`lease`).

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::fs;

use oms_admin::{
    gc_commands::run_gc,
    project_move_commands::move_project,
    session_transfer_commands::{inspect_session_leases, pack_session, unpack_session},
};
use oms_contracts::{
    BranchId, ContentDigest, EngineId, ExecutionContextScope, LeaseEpoch, SESSION_SCHEMA_VERSION,
    SessionHeader, SessionId,
};
use oms_daemon::{DaemonClient, DaemonServer, DaemonServices, LeaseHolder};
use oms_memory_local::LocalMemorySystem;
use oms_storage_sqlite::{GarbageCollectOptions, SqliteSessionStore, session_blob_scope};
use serde_json::json;

fn create_test_header(session_id: u64, scope: &ExecutionContextScope) -> SessionHeader {
    serde_json::from_value(json!({
        "session_id": session_id,
        "active_branch_id": BranchId::initial().as_u64(),
        "revision": 0,
        "lease_holder": EngineId::new(1).as_u64(),
        "lease_epoch": LeaseEpoch::initial().as_u64(),
        "context_scope": scope,
        "schema_version": SESSION_SCHEMA_VERSION,
        "created_at_unix_ms": 1_735_000_000_000u64,
        "updated_at_unix_ms": 1_735_000_000_000u64,
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_gc_project_move_pack_unpack_and_lease_inspection_succeed_end_to_end() {
    let root = std::env::temp_dir().join(format!("oms-admin-ops-{}", std::process::id()));
    let _clean = fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let dest_data_dir = root.join("dest-data");
    let old_proj = root.join("project-old");
    let new_proj = root.join("project-new");
    let archive_path = root.join("exported.tar.gz");
    let sock_path = root.join("daemon.sock");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&old_proj).unwrap();

    let old_proj_str = old_proj.to_str().unwrap().to_owned();
    let new_proj_str = new_proj.to_str().unwrap().to_owned();
    let old_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(old_proj_str.as_bytes()),
        label: Some(old_proj_str),
    };

    // Seed session + orphan blob + memory note inside `data_dir`.
    {
        let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite")).unwrap();
        let sid = SessionId::new(1);
        store
            .create_session(
                create_test_header(1, &old_scope),
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
        let orphan = b"admin-gc-orphan-blob";
        let digest = ContentDigest::sha256_of(orphan);
        store
            .store_blob_scoped(&session_blob_scope(sid), &digest, orphan)
            .unwrap();

        let memory = LocalMemorySystem::open(data_dir.join("memory.sqlite")).unwrap();
        memory
            .add_note(&old_scope, "architecture", "keep kernels pure")
            .unwrap();
    }

    // 1. Run `gc` dry-run then apply.
    let dry = run_gc(
        &data_dir,
        &GarbageCollectOptions {
            dry_run: true,
            strip_replay_payloads: false,
            archive_older_than_days: None,
            checkpoint_wal: true,
        },
        true,
    )
    .unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.unreferenced_blobs_removed, 1);

    let applied = run_gc(
        &data_dir,
        &GarbageCollectOptions {
            dry_run: false,
            strip_replay_payloads: false,
            archive_older_than_days: None,
            checkpoint_wal: true,
        },
        true,
    )
    .unwrap();
    assert!(!applied.dry_run);
    assert_eq!(applied.unreferenced_blobs_removed, 1);
    assert!(applied.wal_checkpointed);

    // 2. Move the project folder AND relocate both session and memory scopes atomically.
    let moved = move_project(&data_dir, &old_proj, &new_proj, false, true).unwrap();
    assert!(moved.filesystem_moved);
    assert!(!old_proj.exists());
    assert!(new_proj.is_dir());
    assert_eq!(moved.sessions_relocated, 1);
    assert_eq!(moved.memory_scopes_relocated, 1);

    // 3. Pack session 1 and unpack into `dest_data_dir`.
    let packed = pack_session(&data_dir, 1, &archive_path, true).unwrap();
    assert_eq!(packed.session_id, SessionId::new(1));

    let unpacked = unpack_session(&dest_data_dir, &archive_path, None, true).unwrap();
    assert_eq!(unpacked.session_id, SessionId::new(1));
    assert_eq!(
        unpacked.context_scope,
        ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(new_proj_str.as_bytes()),
            label: Some(new_proj_str),
        }
    );

    // 4. Inspect leases against both SQLite and a live `oms-daemon` socket.
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();
    {
        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
        let _claimed = client
            .claim_lease(
                SessionId::new(1),
                LeaseHolder {
                    engine_id: EngineId::new(5),
                    pid: 4242,
                    started_at_unix_ms: 1_735_000_000_000,
                },
                60_000,
            )
            .await
            .unwrap();
    }
    let inspected = inspect_session_leases(&dest_data_dir, &[1], Some(handle.socket_path()), true)
        .await
        .unwrap();
    assert_eq!(inspected.len(), 1);
    assert!(inspected.first().unwrap().daemon_held);
    assert_eq!(inspected.first().unwrap().daemon_holder_pid, Some(4242));
    handle.shutdown().await;

    fs::remove_dir_all(&root).unwrap();
}
