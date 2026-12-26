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

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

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

use oms_admin::{
    gc_commands::run_gc,
    project_move_commands::move_project,
    session_transfer_commands::{inspect_session_leases, pack_session, unpack_session},
};
use oms_contracts::{
    BranchId, ContentDigest, EngineId, ExecutionContextScope, LeaseEpoch, SESSION_SCHEMA_VERSION,
    SessionHeader, SessionId, StorageFence,
};
use oms_daemon::{DaemonClient, DaemonServer, DaemonServices, LeaseHolder};
use oms_memory_local::LocalMemorySystem;
use oms_storage_sqlite::{
    GarbageCollectOptions, SqliteSessionStore, canonicalize_project_root, session_blob_scope,
};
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
    let root_dir = TestTempDir::new("oms-admin-ops");
    let root = root_dir.path();
    let data_dir = root.join("data");
    let dest_data_dir = root.join("dest-data");
    let old_proj = root.join("project-old");
    let new_proj = root.join("project-new");
    let archive_path = root.join("exported.tar.gz");
    let sock_path = root.join("daemon.sock");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&old_proj).unwrap();

    let old_proj_canon = canonicalize_project_root(old_proj.to_str().unwrap()).unwrap();
    let new_proj_canon = canonicalize_project_root(new_proj.to_str().unwrap()).unwrap();
    let old_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(old_proj_canon.as_bytes()),
        label: Some(old_proj_canon),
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

    // 1. Run `gc` dry-run then apply (with explicit 0ms grace period to test immediate sweep).
    let dry = run_gc(
        &data_dir,
        &GarbageCollectOptions {
            dry_run: true,
            strip_replay_payloads: false,
            delete_older_than_days: None,
            checkpoint_wal: true,
            blob_grace_period_ms: 0,
            ..GarbageCollectOptions::default()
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
            delete_older_than_days: None,
            checkpoint_wal: true,
            blob_grace_period_ms: 0,
            ..GarbageCollectOptions::default()
        },
        true,
    )
    .unwrap();
    assert!(!applied.dry_run);
    assert_eq!(applied.unreferenced_blobs_removed, 1);
    assert!(applied.wal_checkpointed);

    // 2. If session 1 is frozen, move_project must fail BEFORE renaming the directory on disk!
    {
        let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite")).unwrap();
        let fence = StorageFence {
            session_id: SessionId::new(1),
            branch_id: BranchId::initial(),
            writer_id: EngineId::new(1),
            expected_rev: 0,
            expected_lease_epoch: LeaseEpoch::initial(),
        };
        let rev = store
            .set_move_state(SessionId::new(1), &fence, true)
            .unwrap();
        let blocked = move_project(&data_dir, &old_proj, &new_proj, false, true);
        assert!(blocked.is_err());
        assert!(
            old_proj.exists() && !new_proj.exists(),
            "failed DB validation must not move filesystem directory"
        );
        store
            .set_move_state(
                SessionId::new(1),
                &StorageFence {
                    expected_rev: rev,
                    ..fence
                },
                false,
            )
            .unwrap();
    }

    // Move the project folder AND relocate both session and memory scopes atomically.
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
            project_fingerprint: ContentDigest::sha256_of(new_proj_canon.as_bytes()),
            label: Some(new_proj_canon),
        }
    );

    // 4. Inspect leases against a nonexistent daemon socket must fail closed (never swallow error).
    let bad_sock = root.join("missing.sock");
    assert!(
        inspect_session_leases(&dest_data_dir, &[1], Some(&bad_sock), true)
            .await
            .is_err(),
        "inspect_session_leases must fail closed on daemon connect errors"
    );

    // Inspect leases against a live `oms-daemon` socket.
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
}

#[test]
fn a_project_with_mnemopi_memory_is_not_moved() {
    let root = TestTempDir::new("oms-admin-mnemopi-mv");
    let data_dir = root.path().join("data");
    let old_proj = root.path().join("project-old");
    let new_proj = root.path().join("project-new");
    for dir in [&data_dir, &old_proj] {
        fs::create_dir_all(dir).unwrap();
    }
    let scope_of = |raw_root: &std::path::Path| {
        let label = canonicalize_project_root(raw_root.to_str().unwrap()).unwrap();
        ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(label.as_bytes()),
            label: Some(label),
        }
    };
    // Both backends mark their rows with the same scope key, so a local database can stand in.
    let mnemopi = LocalMemorySystem::open(data_dir.join("mnemopi.sqlite")).unwrap();
    let unrelated = scope_of(&root.path().join("project-other"));
    mnemopi
        .add_note(&unrelated, "other", "belongs to another project")
        .unwrap();

    // Memory below the project counts too, if a session was opened there.
    let nested = scope_of(&old_proj.join("nested"));
    mnemopi
        .add_note(&nested, "layout", "crates below nested")
        .unwrap();
    let store = SqliteSessionStore::open(data_dir.join("sessions.sqlite")).unwrap();
    store
        .create_session(
            create_test_header(1, &nested),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    for virtual_only in [false, true] {
        let refusal =
            move_project(&data_dir, &old_proj, &new_proj, virtual_only, true).unwrap_err();
        assert!(refusal.contains("mnemopi.sqlite"), "{refusal}");
        assert!(old_proj.is_dir() && !new_proj.exists());
        let lease = store.inspect_session_lease(SessionId::new(1)).unwrap();
        assert_eq!(lease.unwrap().lease_epoch, LeaseEpoch::initial());
    }

    mnemopi.delete_note(&nested, "layout").unwrap();
    move_project(&data_dir, &old_proj, &new_proj, false, true).unwrap();
    assert!(new_proj.is_dir() && !old_proj.exists());
}

#[test]
fn build_operational_profile_emits_signed_manifest_and_preserves_signing_and_path_metadata_in_json()
{
    use oms_admin::build_commands::{
        BuildOperationalProfileOutput, BuildProfileRequest, build_operational_profile,
    };
    use oms_profile_builder::{PROFILE_SCHEMA_VERSION, ProfileSpec};

    let tmp = TestTempDir::new("oms-admin-ops-build");
    let root = tmp.path();
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap();

    let profile = ProfileSpec {
        profile_schema_version: PROFILE_SCHEMA_VERSION.to_owned(),
        profile_name: "admin_ops_test".to_owned(),
        binary_name: "oms_admin_ops_bin".to_owned(),
        engine_workspace_path: workspace_root.join("oms-engine"),
        contracts_workspace_path: workspace_root.join("oms-contracts"),
        link_oms_runtime: true,
        providers: Vec::new(),
        memory: None,
        observers: Vec::new(),
        tools: Vec::new(),
        middlewares: Vec::new(),
        frontends: Vec::new(),
    };
    let profile_path = root.join("oms-profile.toml");
    fs::write(&profile_path, profile.to_toml_string().unwrap()).unwrap();

    let signing_key_path = root.join("signing.key");
    let raw_key_hex = hex::encode([9u8; 32]);
    oms_platform_user::private::replace_file(&signing_key_path, raw_key_hex.as_bytes()).unwrap();

    let output_dir = root.join("out");
    let report = build_operational_profile(
        BuildProfileRequest {
            profile: &profile_path,
            output_dir: &output_dir,
            tcb_opt_in: None,
            compile: false,
            release: false,
            cargo_target_dir: None,
            signing_key_file: Some(&signing_key_path),
        },
        true,
    )
    .unwrap();

    let json_output = BuildOperationalProfileOutput::from(&report);
    let encoded = serde_json::to_value(&json_output).unwrap();
    assert_eq!(
        encoded.get("signed").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert!(
        encoded
            .get("signer_public_key_hex")
            .and_then(serde_json::Value::as_str)
            .is_some()
    );
    assert!(
        encoded
            .get("signature_hex")
            .and_then(serde_json::Value::as_str)
            .is_some()
    );
    assert_eq!(
        encoded
            .get("output_dir")
            .and_then(serde_json::Value::as_str),
        Some(output_dir.to_str().unwrap())
    );
    assert_eq!(
        encoded
            .get("manifest_path")
            .and_then(serde_json::Value::as_str),
        Some(report.manifest_path.to_str().unwrap())
    );
    assert_eq!(
        encoded
            .get("workspace_tcb_digest")
            .and_then(serde_json::Value::as_str),
        Some(report.manifest.workspace_tcb_digest.as_str())
    );
    assert_eq!(
        encoded
            .pointer("/manifest/cargo_profile_spec/release_panic")
            .and_then(serde_json::Value::as_str),
        Some("unwind")
    );
    assert!(report.manifest_path.is_file());
    assert!(report.assembled.attestation_path.is_file());

    // Invalid/missing profile file fails closed.
    let missing_path = root.join("does-not-exist.toml");
    assert!(
        build_operational_profile(
            BuildProfileRequest {
                profile: &missing_path,
                output_dir: &root.join("out_err"),
                tcb_opt_in: None,
                compile: false,
                release: false,
                cargo_target_dir: None,
                signing_key_file: None,
            },
            true,
        )
        .is_err()
    );
}
