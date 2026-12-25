//! Phase 2 Live Loopback HTTP TUF Remote Multi-Store & Multi-Store Shadowing Integration Tests
//! backed by Verus-verified `oms-store-kernel` (`TufVerifierState`, `ArchiveBudget`,
//! `validate_relative_components`, `resolve_project_shadowing`)
//! (RFC-0001 v5 §3.2, §5.1–§5.3, R20–R22, B5).

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "test code"
)]

#[path = "support/wine.rs"]
mod wine;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use oms_contracts::{
    CapabilitySpec, ContractSlot, ExecutionContextScope, FsConstraints, InterfaceDeclaration,
    MANIFEST_SCHEMA_VERSION, ModuleId, ModuleManifest, ModuleTransport, PolicyEpoch, PublisherId,
    RUST_SDK_VERSION, RelativeResourcePath, ResourceHandleId, StoreTrustRootId, TrustClass,
};
use oms_platform_fs_safe::ConfinedRoot;
use oms_store::{
    CandidateOrigin, ConfiguredStore, HostGrantStore, MultiStoreResolver, ProjectShadowingConfig,
    ScopeDecision, ScopeDenyReason, StoreError, StoreKernelError, StoreKeypair, StoreManager,
    StoreTier, TufBootstrapRoot, TufRemoteClient, TufRemoteStoreConfig, TufRepositoryPublisher,
    TufSigningKey, TufStateStore, UserScopeConfig, current_target_triple, package_module_tar_gz,
    project_context_scope, sign_local_store, store_cap_flags_from_specs,
    write_packaged_artifact_to_store,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
};
use wine::is_wine;

const BASE_TIME: u64 = 1_800_000_000;

struct TufTestEnv {
    repo_dir: PathBuf,
    data_root: PathBuf,
    tuf_db_path: PathBuf,
    grant_db_path: PathBuf,
    tuf_state: TufStateStore,
    manager: StoreManager,
    /// Dropped last: Windows does not delete a database that is still open.
    root: TempDir,
}

impl TufTestEnv {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp dir");
        let repo_dir = root.path().join("tuf-repo");
        let data_root = root.path().join("host-data");
        let grant_db_path = data_root.join("grants.sqlite");
        let tuf_db_path = data_root.join("tuf_state.sqlite");
        fs::create_dir_all(&repo_dir).expect("create repo_dir");

        let grant_store = HostGrantStore::open(&grant_db_path).expect("open HostGrantStore");
        let tuf_state = TufStateStore::open(&tuf_db_path).expect("open TufStateStore");
        let manager = StoreManager::new(data_root.clone(), grant_store);

        Self {
            repo_dir,
            data_root,
            tuf_db_path,
            grant_db_path,
            tuf_state,
            manager,
            root,
        }
    }

    fn root_path(&self) -> &Path {
        self.root.path()
    }
}

impl Drop for TufTestEnv {
    fn drop(&mut self) {
        let _ = self.manager.remove_all_managed_data();
    }
}

struct LoopbackTufHttpServer {
    base_url: String,
    requests_served: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl LoopbackTufHttpServer {
    async fn start(repo_dir: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback TcpListener");
        let addr = listener.local_addr().expect("local_addr");
        let base_url = format!("http://{addr}/");
        let requests_served = Arc::new(AtomicUsize::new(0));
        let req_counter = Arc::clone(&requests_served);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    accept_res = listener.accept() => {
                        let Ok((mut socket, _peer)) = accept_res else {
                            break;
                        };
                        let dir = repo_dir.clone();
                        let counter = Arc::clone(&req_counter);
                        tokio::spawn(async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            handle_static_http_connection(&mut socket, &dir).await;
                        });
                    }
                }
            }
        });

        Self {
            base_url,
            requests_served,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        }
    }

    fn request_count(&self) -> usize {
        self.requests_served.load(Ordering::SeqCst)
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for LoopbackTufHttpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            handle.abort();
        }
    }
}

async fn handle_static_http_connection(socket: &mut tokio::net::TcpStream, repo_dir: &Path) {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    loop {
        let Ok(n) = socket.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 {
            break;
        }
    }

    let req_text = String::from_utf8_lossy(&buf);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");

    if method != "GET" {
        let resp =
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = socket.write_all(resp).await;
        let _ = socket.shutdown().await;
        return;
    }

    let rel_path = raw_target
        .split('?')
        .next()
        .unwrap_or("/")
        .trim_start_matches('/');

    let served_bytes = ConfinedRoot::open(repo_dir).ok().and_then(|confined| {
        if rel_path.is_empty() {
            return None;
        }
        confined
            .read_file_bounded(rel_path, 64 * 1024 * 1024)
            .ok()
            .filter(|read| !read.truncated)
            .map(|read| read.bytes)
    });

    if let Some(body) = served_bytes {
        #[expect(
            clippy::case_sensitive_file_extension_comparisons,
            reason = "the publisher only writes lowercase `.json` metadata names"
        )]
        let content_type = if rel_path.ends_with(".json") {
            "application/json"
        } else {
            "application/octet-stream"
        };
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(header.as_bytes()).await;
        let _ = socket.write_all(&body).await;
    } else {
        let body = b"not found";
        let header = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(header.as_bytes()).await;
        let _ = socket.write_all(body).await;
    }
    let _ = socket.shutdown().await;
}

fn test_tool_binary_bytes() -> Vec<u8> {
    let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_oms-store-test-tool"));
    fs::read(&bin_path).expect("read compiled oms-store-test-tool binary")
}

fn sample_fs_read_cap() -> CapabilitySpec {
    CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(1024 * 1024),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }
}

fn sample_fs_write_cap() -> CapabilitySpec {
    CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        max_write_bytes: Some(1024 * 1024),
    }
}

fn sample_process_spawn_cap() -> CapabilitySpec {
    CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new("git-bin").unwrap()],
        allow_network: false,
    }
}

fn build_test_manifest(
    module_id: &str,
    publisher_id: &str,
    version: &str,
    capabilities: Vec<CapabilitySpec>,
) -> ModuleManifest {
    ModuleManifest {
        manifest_schema_version: semver::Version::parse(MANIFEST_SCHEMA_VERSION).unwrap(),
        module_id: ModuleId::new(module_id).unwrap(),
        publisher_id: PublisherId::new(publisher_id).unwrap(),
        module_package_version: semver::Version::parse(version).unwrap(),
        rust_sdk_version: Some(semver::Version::parse(RUST_SDK_VERSION).unwrap()),
        target_triple: current_target_triple(),
        transport: ModuleTransport::NativeRpcStdio,
        trust_class: TrustClass::ConfinedNative,
        entrypoint: Some(RelativeResourcePath::parse("bin/oms-store-test-tool").unwrap()),
        description: "Confined RPC test tool for Phase 2 TUF multi-store tests".to_owned(),
        interfaces: vec![InterfaceDeclaration {
            slot: ContractSlot::Tool,
            version_range: semver::VersionReq::parse("^0.1").unwrap(),
            protocol_range: Some(semver::VersionReq::parse("^0.1").unwrap()),
            capabilities,
            negotiated_features: vec!["streaming".to_owned()],
        }],
        verification_claim: None,
    }
}

fn key_map(keys: &[&TufSigningKey]) -> BTreeMap<u64, String> {
    keys.iter().map(|key| key.public_key_entry()).collect()
}

fn flip_one_byte(path: &Path) {
    let mut bytes = fs::read(path).expect("read file to tamper");
    assert!(!bytes.is_empty(), "cannot flip byte in empty file");
    let idx = bytes.len() / 2;
    bytes[idx] ^= 0x01;
    fs::write(path, bytes).expect("write tampered file");
}

// ============================================================================
// Test 1: Full TUF Remote Install with 2-of-3 -> 2-of-3 Root Key Rotation
//         and Confined Landlock+seccomp RPC Handshake
// ============================================================================

#[tokio::test]
async fn test_tuf_full_remote_install_with_root_key_rotation_and_confined_handshake() {
    if is_wine() {
        return;
    }
    let env = TufTestEnv::new();
    let trust_root_id = StoreTrustRootId::new("official-tuf-root").unwrap();
    let publisher = TufRepositoryPublisher::new(&env.repo_dir, trust_root_id.clone()).unwrap();

    // 1. Initial 2-of-3 root keyset (k1, k2, k3) signed by (k1, k2) -> `1.root.json`.
    let k1 = TufSigningKey::generate(1);
    let k2 = TufSigningKey::generate(2);
    let k3 = TufSigningKey::generate(3);
    let root_v1 = publisher
        .publish_initial_root(2, key_map(&[&k1, &k2, &k3]), &[&k1, &k2], BASE_TIME + 3600)
        .expect("publish 1.root.json");

    // Out-of-band bootstrap uses ONLY `1.root.json`!
    let bootstrap_root =
        TufBootstrapRoot::from_signed_root(trust_root_id.clone(), root_v1, BASE_TIME)
            .expect("bootstrap 1.root.json");

    // Non-TUF mutable URIs (`git://`, `ssh://`, `oci://`) MUST still fail closed with R20!
    for forbidden_uri in [
        "git://github.com/org/oms-store.git",
        "ssh://git@github.com/org/oms-store.git",
        "oci://ghcr.io/oms/store",
    ] {
        let err =
            TufRemoteStoreConfig::new(trust_root_id.clone(), forbidden_uri, bootstrap_root.clone())
                .expect_err("non-TUF mutable URI must fail closed");
        assert!(matches!(
            err,
            StoreError::RemoteMutableStoreDisabledUntilTuf { .. }
        ));
    }

    // 2. Rotate root keys to (k3, k4, k5) with threshold=2 -> `2.root.json`,
    //    signed by 2 old keys (k1, k2) AND 2 new keys (k4, k5).
    let k4 = TufSigningKey::generate(4);
    let k5 = TufSigningKey::generate(5);
    let _root_v2 = publisher
        .publish_rotated_root(
            2,
            2,
            key_map(&[&k3, &k4, &k5]),
            &[&k1, &k2, &k4, &k5],
            BASE_TIME + 7200,
        )
        .expect("publish rotated 2.root.json");

    // 3. Package real `oms-store-test-tool` and sign `targets`/`snapshot`/`timestamp`
    //    exclusively with rotated keys (k4, k5) (proving rotation to 2.root.json took effect!).
    let caps = vec![sample_fs_read_cap()];
    let manifest =
        build_test_manifest("oms-store-test-tool", "oms-official", "0.1.0", caps.clone());
    let packaged =
        package_module_tar_gz(&manifest, &test_tool_binary_bytes(), &[]).expect("package tool");
    let target = publisher
        .add_packaged_artifact(&packaged)
        .expect("add packaged artifact");
    publisher
        .publish_metadata(1, 1, 1, vec![target.clone()], &[&k4, &k5], BASE_TIME + 3600)
        .expect("publish TUF metadata");

    // 4. Record exact context-bound grant in `HostGrantStore`.
    let project_ctx = project_context_scope(env.root_path().join("workspace-rot"));
    let policy_epoch = PolicyEpoch::initial();
    env.manager
        .grant_store()
        .grant(
            &target.module_identity(),
            &project_ctx,
            caps,
            policy_epoch,
            None,
        )
        .expect("record local context grant");

    // 5. Start live loopback HTTP server and run `install_from_tuf_remote_at`!
    let server = LoopbackTufHttpServer::start(env.repo_dir.clone()).await;
    let remote_cfg =
        TufRemoteStoreConfig::new(trust_root_id.clone(), &server.base_url, bootstrap_root)
            .expect("TufRemoteStoreConfig");

    let installed = env
        .manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &project_ctx,
            policy_epoch,
            false,
            BASE_TIME + 10,
        )
        .await
        .expect("full TUF remote install with 1->2 root rotation must succeed");

    assert!(installed.activated);
    assert!(installed.grant_check.is_authorized());
    assert_eq!(installed.identity, target.module_identity());
    assert_eq!(installed.discovered_tools.len(), 1);
    assert_eq!(installed.discovered_tools[0].tool_id, "store_echo");
    assert!(server.request_count() >= 5);

    // Persisted `TufStateStore` MUST reflect rotated root v2 and metadata v1 high-water marks!
    let persisted = env
        .tuf_state
        .load_state(&trust_root_id)
        .expect("load persisted TUF state")
        .expect("TUF state row exists");
    assert_eq!(persisted.high_water_root, 2);
    assert_eq!(persisted.current_root.signed.version, 2);
    assert_eq!(persisted.high_water_timestamp, 1);
    assert_eq!(persisted.high_water_snapshot, 1);
    assert_eq!(persisted.high_water_targets, 1);

    // Post-install integrity verification succeeds cleanly.
    let verify_report = env
        .manager
        .verify_installed("oms-store-test-tool", &project_ctx)
        .expect("verify_installed");
    assert_eq!(verify_report.verified_file_count, 2);
    assert!(verify_report.lockfile_verified);

    server.shutdown().await;
}

// ============================================================================
// Test 2: Rollback Attack Rejected Across Restarts (Persisted SQLite High-Water Marks)
// ============================================================================

#[tokio::test]
async fn test_tuf_rollback_attack_rejected_across_restarts() {
    if is_wine() {
        return;
    }
    let env = TufTestEnv::new();
    let trust_root_id = StoreTrustRootId::new("rollback-tuf-root").unwrap();
    let publisher = TufRepositoryPublisher::new(&env.repo_dir, trust_root_id.clone()).unwrap();

    let k1 = TufSigningKey::generate(1);
    let k2 = TufSigningKey::generate(2);
    let k3 = TufSigningKey::generate(3);
    let root_v1 = publisher
        .publish_initial_root(2, key_map(&[&k1, &k2, &k3]), &[&k1, &k2], BASE_TIME + 7200)
        .unwrap();
    let bootstrap_root =
        TufBootstrapRoot::from_signed_root(trust_root_id.clone(), root_v1, BASE_TIME).unwrap();

    let bin_bytes = test_tool_binary_bytes();
    let manifest = build_test_manifest("oms-store-test-tool", "oms-official", "0.1.0", Vec::new());

    // Publish v1 metadata and capture signed v1 metadata bytes.
    let pkg_v1 =
        package_module_tar_gz(&manifest, &bin_bytes, &[("rev.txt", b"v1", false)]).unwrap();
    let target_v1 = publisher.add_packaged_artifact(&pkg_v1).unwrap();
    let pub_v1 = publisher
        .publish_metadata(
            1,
            1,
            1,
            vec![target_v1.clone()],
            &[&k1, &k2],
            BASE_TIME + 3600,
        )
        .unwrap();
    let saved_ts_v1 = fs::read(env.repo_dir.join("timestamp.json")).unwrap();
    let saved_snap_v1 = fs::read(env.repo_dir.join("snapshot.json")).unwrap();
    let saved_targets_v1 = fs::read(env.repo_dir.join("targets.json")).unwrap();

    // Publish v2 metadata (`timestamp` v2, `snapshot` v2, `targets` v2).
    let pkg_v2 =
        package_module_tar_gz(&manifest, &bin_bytes, &[("rev.txt", b"v2", false)]).unwrap();
    let target_v2 = publisher.add_packaged_artifact(&pkg_v2).unwrap();
    publisher
        .publish_metadata(
            2,
            2,
            2,
            vec![target_v2.clone()],
            &[&k2, &k3],
            BASE_TIME + 3600,
        )
        .unwrap();

    let server = LoopbackTufHttpServer::start(env.repo_dir.clone()).await;
    let remote_cfg =
        TufRemoteStoreConfig::new(trust_root_id.clone(), &server.base_url, bootstrap_root).unwrap();
    let ctx = project_context_scope(env.root_path().join("workspace-rb"));
    let policy_epoch = PolicyEpoch::initial();

    env.manager
        .grant_store()
        .grant(
            &target_v2.module_identity(),
            &ctx,
            Vec::new(),
            policy_epoch,
            None,
        )
        .unwrap();

    // Client installs v2, advancing persisted high-water marks to (ts=2, snap=2, targets=2).
    let installed_v2 = env
        .manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            false,
            BASE_TIME + 20,
        )
        .await
        .expect("v2 install must succeed");
    assert!(installed_v2.activated);

    // ── Simulate full process restart: open fresh `TufStateStore` & `StoreManager` from disk! ──
    let restarted_tuf_state =
        TufStateStore::open(&env.tuf_db_path).expect("reopen tuf_state.sqlite");
    let restarted_grant_store =
        HostGrantStore::open(&env.grant_db_path).expect("reopen grants.sqlite");
    let restarted_manager = StoreManager::new(env.data_root.clone(), restarted_grant_store);

    // Vector A: Server rolls `timestamp.json` (and snapshot/targets) back from v2 to v1!
    fs::write(env.repo_dir.join("timestamp.json"), &saved_ts_v1).unwrap();
    fs::write(env.repo_dir.join("snapshot.json"), &saved_snap_v1).unwrap();
    fs::write(env.repo_dir.join("targets.json"), &saved_targets_v1).unwrap();

    let ts_rb_err = restarted_manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &restarted_tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 30,
        )
        .await
        .expect_err("rolled-back timestamp.json v1 MUST be rejected across restart");
    assert!(
        matches!(
            ts_rb_err,
            StoreError::StoreKernel(StoreKernelError::TimestampRollback)
        ),
        "expected TimestampRollback, got: {ts_rb_err:?}"
    );

    // Vector B: Server signs fresh `timestamp` v3 & `snapshot` v3 pointing to rolled-back `targets.json` v1!
    fs::write(env.repo_dir.join("targets.json"), &saved_targets_v1).unwrap();
    let (_snap_v3, snap_v3_sha) = publisher
        .write_snapshot(
            3,
            1, // rolled-back targets_version = 1 (< high_water_targets = 2)
            pub_v1.targets_sha256.clone(),
            &[&k1, &k3],
            BASE_TIME + 3600,
        )
        .unwrap();
    publisher
        .write_timestamp(3, 3, snap_v3_sha, &[&k1, &k3], BASE_TIME + 3600)
        .unwrap();

    // Reopen `TufStateStore` again to ensure high-water marks survived untouched!
    let restarted_tuf_state_2 =
        TufStateStore::open(&env.tuf_db_path).expect("reopen tuf_state.sqlite again");
    let targets_rb_err = restarted_manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &restarted_tuf_state_2,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 40,
        )
        .await
        .expect_err("rolled-back targets.json v1 under fresh timestamp/snapshot v3 MUST fail");
    assert!(
        matches!(
            targets_rb_err,
            StoreError::StoreKernel(StoreKernelError::TargetsRollback)
        ),
        "expected TargetsRollback, got: {targets_rb_err:?}"
    );

    // Vector C: Server signs fresh `timestamp` v3 pointing to rolled-back `snapshot.json` v1!
    fs::write(env.repo_dir.join("snapshot.json"), &saved_snap_v1).unwrap();
    publisher
        .write_timestamp(
            3,
            1, // rolled-back snapshot_version = 1 (< high_water_snapshot = 2)
            pub_v1.snapshot_sha256,
            &[&k1, &k2],
            BASE_TIME + 3600,
        )
        .unwrap();

    let snap_rb_err = restarted_manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &restarted_tuf_state_2,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 50,
        )
        .await
        .expect_err("rolled-back snapshot.json v1 MUST fail");
    assert!(
        matches!(
            snap_rb_err,
            StoreError::StoreKernel(StoreKernelError::SnapshotRollback)
        ),
        "expected SnapshotRollback, got: {snap_rb_err:?}"
    );

    server.shutdown().await;
}

// ============================================================================
// Test 3: Freeze Attack / Expired Metadata Rejected (`now >= expires_at` Online & Offline)
// ============================================================================

#[tokio::test]
async fn test_tuf_freeze_expired_metadata_rejected() {
    if is_wine() {
        return;
    }
    let env = TufTestEnv::new();
    let trust_root_id = StoreTrustRootId::new("freeze-tuf-root").unwrap();
    let publisher = TufRepositoryPublisher::new(&env.repo_dir, trust_root_id.clone()).unwrap();

    let k1 = TufSigningKey::generate(1);
    let k2 = TufSigningKey::generate(2);
    let root_v1 = publisher
        .publish_initial_root(2, key_map(&[&k1, &k2]), &[&k1, &k2], BASE_TIME + 500)
        .unwrap();
    let bootstrap_root =
        TufBootstrapRoot::from_signed_root(trust_root_id.clone(), root_v1, BASE_TIME).unwrap();

    let manifest = build_test_manifest("oms-store-test-tool", "oms-official", "0.1.0", Vec::new());
    let pkg = package_module_tar_gz(&manifest, &test_tool_binary_bytes(), &[]).unwrap();
    let target = publisher.add_packaged_artifact(&pkg).unwrap();

    // Metadata expires at `BASE_TIME + 100`, while root expires at `BASE_TIME + 500`.
    publisher
        .publish_metadata(1, 1, 1, vec![target.clone()], &[&k1, &k2], BASE_TIME + 100)
        .unwrap();

    let server = LoopbackTufHttpServer::start(env.repo_dir.clone()).await;
    let online_cfg =
        TufRemoteStoreConfig::new(trust_root_id.clone(), &server.base_url, bootstrap_root).unwrap();
    let ctx = project_context_scope(env.root_path().join("workspace-freeze"));
    let policy_epoch = PolicyEpoch::initial();

    // 1. Online mode at exact expiry boundary (`now == expires_at = BASE_TIME + 100`) -> MetadataExpired!
    let online_boundary_err = env
        .manager
        .install_from_tuf_remote_at(
            &online_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 100,
        )
        .await
        .expect_err("online freeze attack at now == expires_at MUST fail");
    assert!(
        matches!(
            online_boundary_err,
            StoreError::StoreKernel(StoreKernelError::MetadataExpired)
        ),
        "expected MetadataExpired at exact boundary, got: {online_boundary_err:?}"
    );

    // 2. Online mode past root expiry (`now == BASE_TIME + 500`) -> RootExpired!
    let online_root_exp_err = env
        .manager
        .install_from_tuf_remote_at(
            &online_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 500,
        )
        .await
        .expect_err("online install with expired root MUST fail");
    assert!(
        matches!(
            online_root_exp_err,
            StoreError::StoreKernel(StoreKernelError::RootExpired)
        ),
        "expected RootExpired, got: {online_root_exp_err:?}"
    );

    // 3. Populate cache while fresh (`now = BASE_TIME + 50 < BASE_TIME + 100`), then verify
    //    OFFLINE mode strictly rejects `now >= expires_at`!
    env.manager
        .install_from_tuf_remote_at(
            &online_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 50,
        )
        .await
        .expect("fresh online sync at BASE_TIME + 50 succeeds");

    let offline_cfg = online_cfg.clone().with_offline(true);
    let offline_exp_err = env
        .manager
        .install_from_tuf_remote_at(
            &offline_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 100,
        )
        .await
        .expect_err("offline mode MUST reject expired cached metadata at now == expires_at");
    assert!(
        matches!(
            offline_exp_err,
            StoreError::StoreKernel(StoreKernelError::MetadataExpired)
        ),
        "expected MetadataExpired in offline mode, got: {offline_exp_err:?}"
    );

    let offline_root_exp_err = env
        .manager
        .install_from_tuf_remote_at(
            &offline_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 600,
        )
        .await
        .expect_err("offline mode MUST reject expired root at now > root.expires_at");
    assert!(
        matches!(
            offline_root_exp_err,
            StoreError::StoreKernel(StoreKernelError::RootExpired)
        ),
        "expected RootExpired in offline mode, got: {offline_root_exp_err:?}"
    );

    server.shutdown().await;
}

// ============================================================================
// Test 4: Mix-and-Match, 2-of-3 Threshold Quorum, & Tampered Artifact Digest Enforced
// ============================================================================

#[tokio::test]
async fn test_tuf_mix_and_match_and_threshold_quorum_enforced() {
    let env = TufTestEnv::new();
    let trust_root_id = StoreTrustRootId::new("quorum-tuf-root").unwrap();
    let publisher = TufRepositoryPublisher::new(&env.repo_dir, trust_root_id.clone()).unwrap();

    let k1 = TufSigningKey::generate(1);
    let k2 = TufSigningKey::generate(2);
    let k3 = TufSigningKey::generate(3);
    let root_v1 = publisher
        .publish_initial_root(
            2, // 2-of-3 threshold!
            key_map(&[&k1, &k2, &k3]),
            &[&k1, &k2],
            BASE_TIME + 3600,
        )
        .unwrap();
    let bootstrap_root =
        TufBootstrapRoot::from_signed_root(trust_root_id.clone(), root_v1, BASE_TIME).unwrap();

    let manifest = build_test_manifest("oms-store-test-tool", "oms-official", "0.1.0", Vec::new());
    let pkg = package_module_tar_gz(&manifest, &test_tool_binary_bytes(), &[]).unwrap();
    let target = publisher.add_packaged_artifact(&pkg).unwrap();

    let server = LoopbackTufHttpServer::start(env.repo_dir.clone()).await;
    let remote_cfg =
        TufRemoteStoreConfig::new(trust_root_id.clone(), &server.base_url, bootstrap_root).unwrap();
    let ctx = project_context_scope(env.root_path().join("workspace-quorum"));
    let policy_epoch = PolicyEpoch::initial();

    // ── Vector A: Mix-and-match (`snapshot.version != timestamp.snapshot_version`) ──
    let (_targets_doc, targets_sha) = publisher
        .write_targets(1, vec![target.clone()], &[&k1, &k2], BASE_TIME + 3600)
        .unwrap();
    let (_snap_v1, snap_v1_sha) = publisher
        .write_snapshot(1, 1, targets_sha.clone(), &[&k1, &k2], BASE_TIME + 3600)
        .unwrap();
    // Timestamp claims `snapshot_version = 2`, while served `snapshot.json` has `version = 1`!
    publisher
        .write_timestamp(1, 2, snap_v1_sha, &[&k1, &k2], BASE_TIME + 3600)
        .unwrap();

    let mix_snap_err = env
        .manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 10,
        )
        .await
        .expect_err("mix-and-match snapshot.version != timestamp.snapshot_version MUST fail");
    assert!(
        matches!(
            mix_snap_err,
            StoreError::StoreKernel(StoreKernelError::SnapshotVersionMismatch)
        ),
        "expected SnapshotVersionMismatch, got: {mix_snap_err:?}"
    );

    // ── Vector B: Mix-and-match (`targets.version != snapshot.targets_version`) ──
    // Snapshot v2 claims `targets_version = 2`, while served `targets.json` has `version = 1`!
    let (_snap_v2_bad, snap_v2_bad_sha) = publisher
        .write_snapshot(2, 2, targets_sha.clone(), &[&k1, &k2], BASE_TIME + 3600)
        .unwrap();
    publisher
        .write_timestamp(2, 2, snap_v2_bad_sha, &[&k1, &k2], BASE_TIME + 3600)
        .unwrap();

    let mix_targets_err = env
        .manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 10,
        )
        .await
        .expect_err("mix-and-match targets.version != snapshot.targets_version MUST fail");
    assert!(
        matches!(
            mix_targets_err,
            StoreError::StoreKernel(StoreKernelError::TargetsVersionMismatch)
        ),
        "expected TargetsVersionMismatch, got: {mix_targets_err:?}"
    );

    // ── Vector C: 1-of-3 signatures when threshold=2 (plus duplicate k1 signature attempt!) ──
    publisher
        .publish_metadata(
            1,
            1,
            1,
            vec![target.clone()],
            &[&k1], // ONLY 1-of-3 key!
            BASE_TIME + 3600,
        )
        .unwrap();
    // Duplicate k1 signature entry inside `timestamp.json` to ensure duplicates never count as 2!
    let ts_path = env.repo_dir.join("timestamp.json");
    let mut ts_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&ts_path).unwrap()).unwrap();
    let single_sig = ts_json["signatures"][0].clone();
    ts_json["signatures"]
        .as_array_mut()
        .unwrap()
        .push(single_sig);
    fs::write(&ts_path, serde_json::to_vec_pretty(&ts_json).unwrap()).unwrap();

    let quorum_err = env
        .manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 10,
        )
        .await
        .expect_err("1-of-3 signature (even duplicated) when threshold=2 MUST fail");
    assert!(
        matches!(
            quorum_err,
            StoreError::StoreKernel(StoreKernelError::InsufficientRoleSignatures)
        ),
        "expected InsufficientRoleSignatures, got: {quorum_err:?}"
    );

    // Also test root rotation (`2.root.json`) signed by 2 new keys + only 1 old key -> rejected!
    let k4 = TufSigningKey::generate(4);
    let k5 = TufSigningKey::generate(5);
    publisher
        .publish_rotated_root(
            2,
            2,
            key_map(&[&k3, &k4, &k5]),
            &[&k1, &k4, &k5], // only 1 old key (k1) when old_root.threshold == 2!
            BASE_TIME + 7200,
        )
        .unwrap();
    let rot_quorum_err = env
        .manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 10,
        )
        .await
        .expect_err("root rotation with only 1-of-3 old root sigs MUST fail");
    assert!(
        matches!(
            rot_quorum_err,
            StoreError::StoreKernel(StoreKernelError::InsufficientOldRootSignatures)
        ),
        "expected InsufficientOldRootSignatures, got: {rot_quorum_err:?}"
    );
    fs::remove_file(env.repo_dir.join("2.root.json")).unwrap();

    // ── Vector D: Valid 2-of-3 metadata, but 1-byte tampered `.tar.gz` artifact on server ──
    publisher
        .publish_metadata(1, 1, 1, vec![target.clone()], &[&k1, &k3], BASE_TIME + 3600)
        .unwrap();
    let artifact_file = publisher.artifact_path(&target.archive_rel_path);
    flip_one_byte(&artifact_file);

    let digest_err = env
        .manager
        .install_from_tuf_remote_at(
            &remote_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx,
            policy_epoch,
            true,
            BASE_TIME + 10,
        )
        .await
        .expect_err(
            "tampered .tar.gz MUST be rejected by TufVerifierState::verify_targets_and_activate",
        );
    assert!(
        matches!(
            digest_err,
            StoreError::StoreKernel(StoreKernelError::ArtifactDigestMismatch)
        ),
        "expected ArtifactDigestMismatch, got: {digest_err:?}"
    );
    assert!(
        !env.manager.generation_dir(&pkg.artifact_digest).exists(),
        "tampered remote .tar.gz must NEVER be extracted or published"
    );

    server.shutdown().await;
}

// ============================================================================
// Test 5: Explicit Offline Mode Succeeds When Fresh and Fails When Expired
// ============================================================================

#[tokio::test]
async fn test_tuf_offline_mode_succeeds_when_fresh_and_fails_when_expired() {
    if is_wine() {
        return;
    }
    let env = TufTestEnv::new();
    let trust_root_id = StoreTrustRootId::new("offline-tuf-root").unwrap();
    let publisher = TufRepositoryPublisher::new(&env.repo_dir, trust_root_id.clone()).unwrap();

    let k1 = TufSigningKey::generate(1);
    let k2 = TufSigningKey::generate(2);
    let k3 = TufSigningKey::generate(3);
    let root_v1 = publisher
        .publish_initial_root(2, key_map(&[&k1, &k2, &k3]), &[&k1, &k2], BASE_TIME + 3600)
        .unwrap();
    let bootstrap_root =
        TufBootstrapRoot::from_signed_root(trust_root_id.clone(), root_v1, BASE_TIME).unwrap();

    let caps = vec![sample_fs_read_cap()];
    let manifest =
        build_test_manifest("oms-store-test-tool", "oms-official", "0.1.0", caps.clone());
    let pkg = package_module_tar_gz(&manifest, &test_tool_binary_bytes(), &[]).unwrap();
    let target = publisher.add_packaged_artifact(&pkg).unwrap();
    publisher
        .publish_metadata(
            1,
            1,
            1,
            vec![target.clone()],
            &[&k2, &k3],
            BASE_TIME + 600, // expires in 10 minutes
        )
        .unwrap();

    let server = LoopbackTufHttpServer::start(env.repo_dir.clone()).await;
    let online_cfg =
        TufRemoteStoreConfig::new(trust_root_id, &server.base_url, bootstrap_root).unwrap();
    let policy_epoch = PolicyEpoch::initial();
    let ctx_online = project_context_scope(env.root_path().join("workspace-online"));

    // 1. Online install at `BASE_TIME + 30` populates `tuf_state.sqlite` metadata + artifact cache.
    env.manager
        .grant_store()
        .grant(
            &target.module_identity(),
            &ctx_online,
            caps.clone(),
            policy_epoch,
            None,
        )
        .unwrap();
    let online_installed = env
        .manager
        .install_from_tuf_remote_at(
            &online_cfg,
            &env.tuf_state,
            "oms-store-test-tool",
            None,
            &ctx_online,
            policy_epoch,
            false,
            BASE_TIME + 30,
        )
        .await
        .expect("initial online install succeeds");
    assert!(online_installed.activated);

    // 2. Shut down the HTTP server completely so ANY network access would fail!
    server.shutdown().await;

    // 3. Create an isolated second `StoreManager` (with an empty `generations/` directory!)
    //    using the persisted `tuf_state.sqlite` in explicit `offline = true` mode!
    let offline_data_root = env.root_path().join("offline-host-data");
    let offline_grant_store =
        HostGrantStore::open(offline_data_root.join("grants.sqlite")).unwrap();
    let offline_ctx = project_context_scope(env.root_path().join("workspace-offline"));
    offline_grant_store
        .grant(
            &target.module_identity(),
            &offline_ctx,
            caps,
            policy_epoch,
            None,
        )
        .unwrap();
    let offline_manager = StoreManager::new(offline_data_root, offline_grant_store);
    let reopened_tuf_state = TufStateStore::open(&env.tuf_db_path).unwrap();
    let offline_cfg = online_cfg.with_offline(true);

    // Fresh offline install (`BASE_TIME + 120 < BASE_TIME + 600`) MUST succeed end-to-end
    // including full confined Landlock+seccomp handshake!
    let offline_installed = offline_manager
        .install_from_tuf_remote_at(
            &offline_cfg,
            &reopened_tuf_state,
            "oms-store-test-tool",
            None,
            &offline_ctx,
            policy_epoch,
            false,
            BASE_TIME + 120,
        )
        .await
        .expect("offline install MUST succeed while cached TUF metadata is fresh");
    assert!(offline_installed.activated);
    assert_eq!(offline_installed.discovered_tools[0].tool_id, "store_echo");

    // Expired offline install (`BASE_TIME + 600 >= BASE_TIME + 600`) MUST fail closed!
    let expired_err = offline_manager
        .install_from_tuf_remote_at(
            &offline_cfg,
            &reopened_tuf_state,
            "oms-store-test-tool",
            None,
            &offline_ctx,
            policy_epoch,
            false,
            BASE_TIME + 600,
        )
        .await
        .expect_err("offline install MUST fail once cached TUF metadata expires");
    assert!(
        matches!(
            expired_err,
            StoreError::StoreKernel(StoreKernelError::MetadataExpired)
        ),
        "expected MetadataExpired in offline mode when expired, got: {expired_err:?}"
    );

    let _ = offline_manager.remove_all_managed_data();
}

// ============================================================================
// Test 6: Multi-Store Priority & Project Shadowing Blocks Privileged Fallback
//         on Disabled Project Module (`oms_store_kernel::resolve_project_shadowing`)
// ============================================================================

#[tokio::test]
async fn test_multi_store_project_shadowing_blocks_privileged_fallback_on_disabled_project_module()
{
    if is_wine() {
        return;
    }
    let env = TufTestEnv::new();
    let bin_bytes = test_tool_binary_bytes();
    let policy_epoch = PolicyEpoch::initial();

    let project_a_ctx = project_context_scope(env.root_path().join("project-a"));
    let project_b_ctx = project_context_scope(env.root_path().join("project-b"));

    // ── Set up 3 real stores: `official` (TUF HTTP), `soup` (TUF HTTP), `local` (Ed25519 local) ──

    // 1. `official` TUF store: publishes attenuated read-only `oms-store-test-tool` (`FsRead` only).
    let official_dir = env.root_path().join("official-tuf-repo");
    let official_root_id = StoreTrustRootId::new("official-root").unwrap();
    let official_pub =
        TufRepositoryPublisher::new(&official_dir, official_root_id.clone()).unwrap();
    let ok1 = TufSigningKey::generate(1);
    let ok2 = TufSigningKey::generate(2);
    let official_r1 = official_pub
        .publish_initial_root(2, key_map(&[&ok1, &ok2]), &[&ok1, &ok2], BASE_TIME + 3600)
        .unwrap();
    let official_bootstrap =
        TufBootstrapRoot::from_signed_root(official_root_id.clone(), official_r1, BASE_TIME)
            .unwrap();
    let readonly_caps = vec![sample_fs_read_cap()];
    let official_manifest = build_test_manifest(
        "oms-store-test-tool",
        "oms-official",
        "0.1.0",
        readonly_caps.clone(),
    );
    let official_pkg = package_module_tar_gz(
        &official_manifest,
        &bin_bytes,
        &[("tier.txt", b"official", false)],
    )
    .unwrap();
    let official_target = official_pub.add_packaged_artifact(&official_pkg).unwrap();
    official_pub
        .publish_metadata(
            1,
            1,
            1,
            vec![official_target.clone()],
            &[&ok1, &ok2],
            BASE_TIME + 3600,
        )
        .unwrap();
    let official_server = LoopbackTufHttpServer::start(official_dir).await;
    let official_cfg = TufRemoteStoreConfig::new(
        official_root_id.clone(),
        &official_server.base_url,
        official_bootstrap,
    )
    .unwrap();

    // 2. `soup` TUF store: publishes PRIVILEGED `oms-store-test-tool` (`FsRead + FsWrite + ProcessSpawn`).
    let soup_dir = env.root_path().join("soup-tuf-repo");
    let soup_root_id = StoreTrustRootId::new("soup-root").unwrap();
    let soup_pub = TufRepositoryPublisher::new(&soup_dir, soup_root_id.clone()).unwrap();
    let sk1 = TufSigningKey::generate(10);
    let sk2 = TufSigningKey::generate(11);
    let soup_r1 = soup_pub
        .publish_initial_root(2, key_map(&[&sk1, &sk2]), &[&sk1, &sk2], BASE_TIME + 3600)
        .unwrap();
    let soup_bootstrap =
        TufBootstrapRoot::from_signed_root(soup_root_id.clone(), soup_r1, BASE_TIME).unwrap();
    let privileged_caps = vec![
        sample_fs_read_cap(),
        sample_fs_write_cap(),
        sample_process_spawn_cap(),
    ];
    let soup_manifest = build_test_manifest(
        "oms-store-test-tool",
        "soup-community",
        "0.1.0",
        privileged_caps.clone(),
    );
    let soup_pkg =
        package_module_tar_gz(&soup_manifest, &bin_bytes, &[("tier.txt", b"soup", false)]).unwrap();
    let soup_target = soup_pub.add_packaged_artifact(&soup_pkg).unwrap();
    soup_pub
        .publish_metadata(
            1,
            1,
            1,
            vec![soup_target.clone()],
            &[&sk1, &sk2],
            BASE_TIME + 3600,
        )
        .unwrap();
    let soup_server = LoopbackTufHttpServer::start(soup_dir).await;
    let soup_cfg =
        TufRemoteStoreConfig::new(soup_root_id.clone(), &soup_server.base_url, soup_bootstrap)
            .unwrap();

    // 3. `local` Ed25519-signed store: publishes project-custom `oms-store-test-tool` (`FsRead` only).
    let local_dir = env.root_path().join("local-signed-store");
    let local_root_id = StoreTrustRootId::new("local-dev-root").unwrap();
    let local_kp = StoreKeypair::generate();
    let local_manifest = build_test_manifest(
        "oms-store-test-tool",
        "local-team",
        "0.1.0",
        readonly_caps.clone(),
    );
    let local_pkg = package_module_tar_gz(
        &local_manifest,
        &bin_bytes,
        &[("tier.txt", b"local", false)],
    )
    .unwrap();
    let local_target =
        write_packaged_artifact_to_store(&local_dir, &local_root_id, &local_pkg).unwrap();
    let (local_trusted_root, _, _) = sign_local_store(
        &local_dir,
        local_root_id.clone(),
        &local_kp,
        vec![local_target.clone()],
        BASE_TIME,
    )
    .unwrap();

    // Build `MultiStoreResolver` with priority order: `official` (0) -> `local` (1) -> `soup` (2).
    let resolver = MultiStoreResolver::new(env.manager.grant_store().clone())
        .with_store(ConfiguredStore::official_tuf(
            "official",
            official_cfg,
            env.tuf_state.clone(),
        ))
        .with_store(ConfiguredStore::local_signed("local", local_trusted_root))
        .with_store(ConfiguredStore::soup_tuf(
            "soup",
            soup_cfg,
            env.tuf_state.clone(),
        ));

    let readonly_policy = store_cap_flags_from_specs(&readonly_caps);

    // Grant the privileged `soup` user candidate even in `project_b_ctx` AND `UserGlobal` so
    // the ONLY thing blocking fallback when the project module is Disabled is Verus
    // `resolve_project_shadowing`'s non-escalation invariant!
    env.manager
        .grant_store()
        .grant(
            &soup_target.module_identity(),
            &ExecutionContextScope::UserGlobal,
            privileged_caps.clone(),
            policy_epoch,
            None,
        )
        .unwrap();
    env.manager
        .grant_store()
        .grant(
            &soup_target.module_identity(),
            &project_b_ctx,
            privileged_caps.clone(),
            policy_epoch,
            None,
        )
        .unwrap();

    let privileged_user_cfg = UserScopeConfig::default().with_pinned_store("soup");

    // ── Case A: Disabled project module with default fail-closed policy ──
    let disabled_default_cfg = ProjectShadowingConfig::disabled(readonly_policy);
    let (dec_a, res_a) = resolver
        .evaluate_module_at(
            "oms-store-test-tool",
            &project_b_ctx,
            policy_epoch,
            &disabled_default_cfg,
            &privileged_user_cfg,
            BASE_TIME + 10,
        )
        .await
        .unwrap();
    assert_eq!(
        dec_a,
        ScopeDecision::Denied {
            reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback
        }
    );
    assert!(res_a.is_none());

    // ── Case B: Disabled project module EVEN WITH `allow_attenuated_fallback_on_disable = true`
    //            MUST BLOCK fallback to the more privileged `soup` user module (`FsWrite` + `ProcessSpawn`)! ──
    let disabled_attenuated_cfg = ProjectShadowingConfig::disabled(readonly_policy)
        .with_allow_attenuated_fallback_on_disable(true);
    let priv_fallback_err = resolver
        .resolve_module_at(
            "oms-store-test-tool",
            &project_b_ctx,
            policy_epoch,
            &disabled_attenuated_cfg,
            &privileged_user_cfg,
            BASE_TIME + 10,
        )
        .await
        .expect_err("disabled project MUST NEVER fall back to more privileged user module");
    assert!(
        matches!(
            priv_fallback_err,
            StoreError::ShadowingDenied {
                reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback,
                ..
            }
        ),
        "expected DisabledProjectBlocksPrivilegedFallback, got: {priv_fallback_err:?}"
    );

    // ── Case C: Enabled project module (`local`) granted ONLY in `project_a_ctx` (cross-context!)
    //            MUST fail closed with `CrossContextDenied` and NEVER silently fall back to user module! ──
    env.manager
        .grant_store()
        .grant(
            &local_target.module_identity(),
            &project_a_ctx,
            readonly_caps.clone(),
            policy_epoch,
            None,
        )
        .unwrap();
    let enabled_local_cfg =
        ProjectShadowingConfig::enabled(readonly_policy).with_pinned_store("local");
    let cross_ctx_err = resolver
        .resolve_module_at(
            "oms-store-test-tool",
            &project_b_ctx,
            policy_epoch,
            &enabled_local_cfg,
            &privileged_user_cfg,
            BASE_TIME + 10,
        )
        .await
        .expect_err("enabled project module without grant in project_b_ctx MUST NOT fall back");
    assert!(
        matches!(
            cross_ctx_err,
            StoreError::ShadowingDenied {
                reason: ScopeDenyReason::CrossContextDenied,
                ..
            }
        ),
        "expected CrossContextDenied, got: {cross_ctx_err:?}"
    );

    // ── Case D: Enabled project module failing cryptographic trust verification
    //            MUST fail closed with `TrustVerificationFailed` and NEVER fall back! ──
    let mut resolver_with_untrusted = resolver.clone();
    resolver_with_untrusted.add_store(ConfiguredStore::static_catalog(
        "tampered-project-store",
        StoreTier::Local,
        local_root_id,
        false, // trust_verified = false!
        vec![local_target.clone()],
    ));
    let enabled_untrusted_cfg = ProjectShadowingConfig::enabled(readonly_policy)
        .with_pinned_store("tampered-project-store");
    let trust_fail_err = resolver_with_untrusted
        .resolve_module_at(
            "oms-store-test-tool",
            &project_b_ctx,
            policy_epoch,
            &enabled_untrusted_cfg,
            &privileged_user_cfg,
            BASE_TIME + 10,
        )
        .await
        .expect_err("untrusted project store MUST fail closed with TrustVerificationFailed");
    assert!(
        matches!(
            trust_fail_err,
            StoreError::ShadowingDenied {
                reason: ScopeDenyReason::TrustVerificationFailed,
                ..
            }
        ),
        "expected TrustVerificationFailed, got: {trust_fail_err:?}"
    );

    // ── Case E: Once `local` project candidate receives an exact-context grant in `project_b_ctx`,
    //            `Enabled` project shadowing admits `ProjectScope` and installs cleanly! ──
    env.manager
        .grant_store()
        .grant(
            &local_target.module_identity(),
            &project_b_ctx,
            readonly_caps.clone(),
            policy_epoch,
            None,
        )
        .unwrap();
    let (resolved_proj, installed_proj) = resolver
        .install_resolved_module_at(
            &env.manager,
            "oms-store-test-tool",
            &project_b_ctx,
            policy_epoch,
            &enabled_local_cfg,
            &privileged_user_cfg,
            BASE_TIME + 10,
        )
        .await
        .expect("verified + exact-context granted project module shadows user module");
    assert_eq!(resolved_proj.origin, CandidateOrigin::ProjectScope);
    assert_eq!(resolved_proj.store_alias, "local");
    assert_eq!(resolved_proj.store_tier, StoreTier::Local);
    assert_eq!(
        resolved_proj.target.artifact_digest,
        local_target.artifact_digest
    );
    assert!(installed_proj.activated);

    // ── Case F: Multi-store priority (`official` > `local` > `soup`) + valid attenuated fallback
    //            when `Disabled` + `allow_attenuated_fallback_on_disable = true` and highest-priority
    //            `official` candidate is read-only (`requested_caps ⊆ readonly_policy`) and granted! ──
    env.manager
        .grant_store()
        .grant(
            &official_target.module_identity(),
            &project_b_ctx,
            readonly_caps,
            policy_epoch,
            None,
        )
        .unwrap();
    let unpinned_user_cfg = UserScopeConfig::default();
    let resolved_attenuated_user = resolver
        .resolve_module_at(
            "oms-store-test-tool",
            &project_b_ctx,
            policy_epoch,
            &disabled_attenuated_cfg,
            &unpinned_user_cfg,
            BASE_TIME + 10,
        )
        .await
        .expect("highest-priority attenuated `official` user module admitted");
    assert_eq!(resolved_attenuated_user.origin, CandidateOrigin::UserScope);
    assert_eq!(resolved_attenuated_user.store_alias, "official");
    assert_eq!(resolved_attenuated_user.store_tier, StoreTier::Official);
    assert_eq!(resolved_attenuated_user.effective_caps, readonly_policy);

    official_server.shutdown().await;
    soup_server.shutdown().await;
}

// ============================================================================
// Test 7: Expired older roots, metadata recorded on sync, and a clock that was set back
// ============================================================================

#[tokio::test]
async fn expired_older_roots_do_not_block_a_repository_with_a_valid_root() {
    let env = TufTestEnv::new();
    let trust_root_id = StoreTrustRootId::new("expired-roots").unwrap();
    let publisher = TufRepositoryPublisher::new(&env.repo_dir, trust_root_id.clone()).unwrap();
    let key = TufSigningKey::generate(1);
    publisher
        .publish_initial_root(1, key_map(&[&key]), &[&key], BASE_TIME + 100)
        .unwrap();
    publisher
        .publish_metadata(1, 1, 1, Vec::new(), &[&key], BASE_TIME + 9000)
        .unwrap();

    let first_root = env.repo_dir.join("1.root.json");
    let bootstrap = TufBootstrapRoot::from_trusted_path(trust_root_id.clone(), &first_root)
        .expect("the expiry of the first root is not checked");
    let server = LoopbackTufHttpServer::start(env.repo_dir.clone()).await;
    let config = TufRemoteStoreConfig::new(trust_root_id, &server.base_url, bootstrap).unwrap();
    let known = TufRemoteClient::new(config.clone(), env.tuf_state.clone()).unwrap();
    known
        .sync_verified_targets_at(BASE_TIME + 50)
        .await
        .unwrap();

    // Without a newer root, the expired one still blocks the repository.
    let blocked = known
        .sync_verified_targets_at(BASE_TIME + 300)
        .await
        .unwrap_err();
    assert!(
        matches!(
            blocked,
            StoreError::StoreKernel(StoreKernelError::RootExpired)
        ),
        "{blocked:?}"
    );

    // The second root expired too. The third one is valid.
    for (version, expires_at) in [(2, BASE_TIME + 200), (3, BASE_TIME + 8000)] {
        publisher
            .publish_rotated_root(version, 1, key_map(&[&key]), &[&key], expires_at)
            .unwrap();
    }
    let new_state = TufStateStore::open(env.data_root.join("tuf_new.sqlite")).unwrap();
    let new_client = TufRemoteClient::new(config, new_state).unwrap();
    for client in [&known, &new_client] {
        let catalog = client
            .sync_verified_targets_at(BASE_TIME + 300)
            .await
            .unwrap();
        assert_eq!(catalog.current_root.signed.version, 3);
        let expired = client
            .sync_verified_targets_at(BASE_TIME + 8000)
            .await
            .unwrap_err();
        assert!(
            matches!(
                expired,
                StoreError::StoreKernel(StoreKernelError::RootExpired)
            ),
            "{expired:?}"
        );
    }
    server.shutdown().await;
}

#[tokio::test]
async fn a_sync_records_versions_and_the_time() {
    let env = TufTestEnv::new();
    let trust_root_id = StoreTrustRootId::new("recorded-sync").unwrap();
    let publisher = TufRepositoryPublisher::new(&env.repo_dir, trust_root_id.clone()).unwrap();
    let key = TufSigningKey::generate(1);
    let root = publisher
        .publish_initial_root(1, key_map(&[&key]), &[&key], BASE_TIME + 9000)
        .unwrap();
    let bootstrap =
        TufBootstrapRoot::from_signed_root(trust_root_id.clone(), root, BASE_TIME).unwrap();
    let server = LoopbackTufHttpServer::start(env.repo_dir.clone()).await;
    let config =
        TufRemoteStoreConfig::new(trust_root_id.clone(), &server.base_url, bootstrap).unwrap();
    let publish = |version: u64, expires_at: u64| {
        publisher
            .publish_metadata(version, version, version, Vec::new(), &[&key], expires_at)
            .unwrap();
    };
    // Every sync uses a state store that was opened again, like a new process.
    let sync = |now: u64| {
        let state = TufStateStore::open(&env.tuf_db_path).unwrap();
        let client = TufRemoteClient::new(config.clone(), state).unwrap();
        async move { client.sync_verified_targets_at(now).await }
    };

    publish(2, BASE_TIME + 1000);
    sync(BASE_TIME + 200).await.unwrap();
    let state = env.tuf_state.load_state(&trust_root_id).unwrap().unwrap();
    assert_eq!(state.high_water_timestamp, 2);
    assert_eq!(state.high_water_snapshot, 2);
    assert_eq!(state.high_water_targets, 2);
    assert_eq!(state.trusted_time_unix_secs, BASE_TIME + 200);

    publish(1, BASE_TIME + 1000);
    let rollback = sync(BASE_TIME + 210).await.unwrap_err();
    assert!(
        matches!(
            rollback,
            StoreError::StoreKernel(StoreKernelError::TimestampRollback)
        ),
        "{rollback:?}"
    );

    // The clock was set back to a time at which this metadata was still valid.
    publish(3, BASE_TIME + 150);
    let expired = sync(BASE_TIME + 120).await.unwrap_err();
    assert!(
        matches!(
            expired,
            StoreError::StoreKernel(StoreKernelError::MetadataExpired)
        ),
        "{expired:?}"
    );

    // A small correction of the clock does not block fresh metadata.
    publish(4, BASE_TIME + 1000);
    sync(BASE_TIME + 190).await.unwrap();
    let state = env.tuf_state.load_state(&trust_root_id).unwrap().unwrap();
    assert_eq!(state.trusted_time_unix_secs, BASE_TIME + 200);
    server.shutdown().await;
}

/// Build the guest component of `oms-wasm-host` for `wasm32-wasip2`.
fn guest_component_bytes() -> Vec<u8> {
    let wasm_host = Path::new(env!("CARGO_MANIFEST_DIR")).join("../oms-wasm-host");
    let target_dir = wasm_host.join("target/guest-tool-build");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = std::process::Command::new(cargo)
        .args(["build", "--release", "--target", "wasm32-wasip2"])
        .arg("--manifest-path")
        .arg(wasm_host.join("tests/guest-tool/Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .output()
        .expect("run cargo for guest component");
    assert!(
        output.status.success(),
        "guest component build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::read(target_dir.join("wasm32-wasip2/release/oms_wasm_guest_tool.wasm"))
        .expect("read guest component")
}

/// Loopback HTTP server that serves `first_dir` until `targets.json` has been fetched once,
/// then switches to `second_dir` to deterministically reproduce a TUF metadata update between
/// resolution and installation.
struct SwitchingTufHttpServer {
    base_url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl SwitchingTufHttpServer {
    async fn start(first_dir: PathBuf, second_dir: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind switching loopback TcpListener");
        let addr = listener.local_addr().expect("local_addr");
        let base_url = format!("http://{addr}/");
        let targets_hits = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let Ok((mut socket, _)) = accept_res else {
                            break;
                        };
                        let d1 = first_dir.clone();
                        let d2 = second_dir.clone();
                        let hits = Arc::clone(&targets_hits);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(2048);
                            let mut chunk = [0u8; 1024];
                            loop {
                                let Ok(n) = socket.read(&mut chunk).await else {
                                    return;
                                };
                                if n == 0 {
                                    return;
                                }
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 {
                                    break;
                                }
                            }
                            let req_text = String::from_utf8_lossy(&buf);
                            let raw_target = req_text
                                .lines()
                                .next()
                                .and_then(|line| line.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let rel_path = raw_target
                                .split('?')
                                .next()
                                .unwrap_or("/")
                                .trim_start_matches('/');
                            let switched = if rel_path == "targets.json" {
                                hits.fetch_add(1, Ordering::SeqCst) >= 1
                            } else {
                                hits.load(Ordering::SeqCst) >= 1
                            };
                            let dir = if switched { &d2 } else { &d1 };
                            let served_bytes = ConfinedRoot::open(dir).ok().and_then(|confined| {
                                if rel_path.is_empty() {
                                    return None;
                                }
                                confined
                                    .read_file_bounded(rel_path, 64 * 1024 * 1024)
                                    .ok()
                                    .filter(|read| !read.truncated)
                                    .map(|read| read.bytes)
                            });
                            if let Some(body) = served_bytes {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = socket.write_all(header.as_bytes()).await;
                                let _ = socket.write_all(&body).await;
                            } else {
                                let header =
                                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = socket.write_all(header.as_bytes()).await;
                            }
                            let _ = socket.shutdown().await;
                        });
                    }
                }
            }
        });

        Self {
            base_url,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

#[tokio::test]
async fn install_resolved_module_pins_exact_resolved_target_across_tuf_update() {
    let wasm_bytes = guest_component_bytes();
    let native_bytes = test_tool_binary_bytes();
    let readonly_caps = vec![sample_fs_read_cap()];
    let readwrite_caps = vec![
        sample_fs_read_cap(),
        CapabilitySpec::FsWrite {
            root_handle: ResourceHandleId::new("workspace-root").unwrap(),
            subpath: None,
            max_write_bytes: Some(1024 * 1024),
        },
    ];
    let readonly_policy = store_cap_flags_from_specs(&readonly_caps);

    let wasm_manifest = ModuleManifest {
        manifest_schema_version: semver::Version::parse(MANIFEST_SCHEMA_VERSION).unwrap(),
        module_id: ModuleId::new("oms-store-test-tool").unwrap(),
        publisher_id: PublisherId::new("oms-official").unwrap(),
        module_package_version: semver::Version::new(0, 1, 0),
        rust_sdk_version: None,
        target_triple: oms_contracts::TargetTriple::new("wasm32-wasip2").unwrap(),
        transport: ModuleTransport::WasmComponent,
        trust_class: TrustClass::ConfinedComponent,
        entrypoint: Some(RelativeResourcePath::parse("bin/tool.wasm").unwrap()),
        description: "portable wasm component".to_owned(),
        interfaces: vec![InterfaceDeclaration {
            slot: ContractSlot::Tool,
            version_range: semver::VersionReq::parse("^0.1").unwrap(),
            protocol_range: None,
            capabilities: readonly_caps.clone(),
            negotiated_features: Vec::new(),
        }],
        verification_claim: None,
    };
    let native_manifest = ModuleManifest {
        manifest_schema_version: semver::Version::parse(MANIFEST_SCHEMA_VERSION).unwrap(),
        module_id: ModuleId::new("oms-store-test-tool").unwrap(),
        publisher_id: PublisherId::new("oms-official").unwrap(),
        module_package_version: semver::Version::new(0, 1, 0),
        rust_sdk_version: Some(semver::Version::parse(RUST_SDK_VERSION).unwrap()),
        target_triple: current_target_triple(),
        transport: ModuleTransport::NativeRpcStdio,
        trust_class: TrustClass::ConfinedNative,
        entrypoint: Some(RelativeResourcePath::parse("bin/oms-store-test-tool").unwrap()),
        description: "host-native privileged binary".to_owned(),
        interfaces: vec![InterfaceDeclaration {
            slot: ContractSlot::Tool,
            version_range: semver::VersionReq::parse("^0.1").unwrap(),
            protocol_range: Some(semver::VersionReq::parse("^0.1").unwrap()),
            capabilities: readwrite_caps.clone(),
            negotiated_features: Vec::new(),
        }],
        verification_claim: None,
    };

    let low_pkg = package_module_tar_gz(&wasm_manifest, &wasm_bytes, &[]).unwrap();
    let high_pkg = package_module_tar_gz(&native_manifest, &native_bytes, &[]).unwrap();

    // Case A: targets.json v2 adds host-native D_high alongside wasm32-wasip2 D_low at 1.0.0.
    // Pinned install must install D_low (the resolved policy-compliant target), never D_high.
    {
        let env = TufTestEnv::new();
        let trust_root_id = StoreTrustRootId::new("toctou-add-high").unwrap();
        let key = TufSigningKey::generate(1);
        let repo_v1 = env.root_path().join("repo-v1");
        let repo_v2 = env.root_path().join("repo-v2");
        fs::create_dir_all(&repo_v1).unwrap();
        fs::create_dir_all(&repo_v2).unwrap();

        let pub_v1 = TufRepositoryPublisher::new(&repo_v1, trust_root_id.clone()).unwrap();
        let root_signed = pub_v1
            .publish_initial_root(1, key_map(&[&key]), &[&key], BASE_TIME + 10_000)
            .unwrap();
        let low_target = pub_v1.add_packaged_artifact(&low_pkg).unwrap();
        pub_v1
            .publish_metadata(
                1,
                1,
                1,
                vec![low_target.clone()],
                &[&key],
                BASE_TIME + 9_000,
            )
            .unwrap();

        let pub_v2 = TufRepositoryPublisher::new(&repo_v2, trust_root_id.clone()).unwrap();
        pub_v2
            .publish_initial_root(1, key_map(&[&key]), &[&key], BASE_TIME + 10_000)
            .unwrap();
        let low_target_v2 = pub_v2.add_packaged_artifact(&low_pkg).unwrap();
        let high_target_v2 = pub_v2.add_packaged_artifact(&high_pkg).unwrap();
        assert_eq!(low_target, low_target_v2);
        pub_v2
            .publish_metadata(
                2,
                2,
                2,
                vec![low_target_v2, high_target_v2.clone()],
                &[&key],
                BASE_TIME + 9_000,
            )
            .unwrap();

        let project_ctx = project_context_scope(env.root_path().join("proj-a"));
        let policy_epoch = PolicyEpoch::initial();
        // Both targets have valid grants in HostGrantStore, but project_allowed_policy only allows FsRead!
        env.manager
            .grant_store()
            .grant(
                &low_target.module_identity(),
                &project_ctx,
                readonly_caps.clone(),
                policy_epoch,
                None,
            )
            .unwrap();
        env.manager
            .grant_store()
            .grant(
                &high_target_v2.module_identity(),
                &project_ctx,
                readwrite_caps.clone(),
                policy_epoch,
                None,
            )
            .unwrap();

        let server = SwitchingTufHttpServer::start(repo_v1, repo_v2).await;
        let bootstrap =
            TufBootstrapRoot::from_signed_root(trust_root_id.clone(), root_signed, BASE_TIME)
                .unwrap();
        let tuf_cfg =
            TufRemoteStoreConfig::new(trust_root_id, &server.base_url, bootstrap).unwrap();
        let resolver = MultiStoreResolver::new(env.manager.grant_store().clone()).with_store(
            ConfiguredStore::official_tuf("official", tuf_cfg, env.tuf_state.clone()),
        );

        let project_cfg = ProjectShadowingConfig {
            state: oms_store::ProjectModuleState::Enabled,
            pinned_store_alias: Some("official".to_owned()),
            pinned_version: Some("0.1.0".to_owned()),
            project_allowed_policy: readonly_policy,
            candidate_policy_caps: readonly_policy,
            allow_attenuated_fallback_on_disable: false,
        };
        let user_cfg = UserScopeConfig {
            pinned_store_alias: None,
            pinned_version: None,
            allowed_policy_caps: readonly_policy,
        };

        let (admitted, installed) = resolver
            .install_resolved_module_at(
                &env.manager,
                "oms-store-test-tool",
                &project_ctx,
                policy_epoch,
                &project_cfg,
                &user_cfg,
                BASE_TIME + 10,
            )
            .await
            .expect("pinned install of resolved D_low must succeed");
        assert_eq!(
            admitted.target.module_identity(),
            low_target.module_identity()
        );
        assert_eq!(
            installed.identity,
            admitted.target.module_identity(),
            "installed artifact MUST match resolved D_low, never switch to host-native D_high"
        );
        assert_eq!(installed.requested_capabilities, readonly_caps);
        server.shutdown().await;
    }

    // Case B: targets.json v2 replaces D_low with D_high at 1.0.0.
    // Pinned install must fail closed and never install/activate D_high.
    {
        let env = TufTestEnv::new();
        let trust_root_id = StoreTrustRootId::new("toctou-swap-high").unwrap();
        let key = TufSigningKey::generate(1);
        let repo_v1 = env.root_path().join("repo-v1");
        let repo_v2 = env.root_path().join("repo-v2");
        fs::create_dir_all(&repo_v1).unwrap();
        fs::create_dir_all(&repo_v2).unwrap();

        let pub_v1 = TufRepositoryPublisher::new(&repo_v1, trust_root_id.clone()).unwrap();
        let root_signed = pub_v1
            .publish_initial_root(1, key_map(&[&key]), &[&key], BASE_TIME + 10_000)
            .unwrap();
        let low_target = pub_v1.add_packaged_artifact(&low_pkg).unwrap();
        pub_v1
            .publish_metadata(
                1,
                1,
                1,
                vec![low_target.clone()],
                &[&key],
                BASE_TIME + 9_000,
            )
            .unwrap();

        let pub_v2 = TufRepositoryPublisher::new(&repo_v2, trust_root_id.clone()).unwrap();
        pub_v2
            .publish_initial_root(1, key_map(&[&key]), &[&key], BASE_TIME + 10_000)
            .unwrap();
        let high_target = pub_v2.add_packaged_artifact(&high_pkg).unwrap();
        pub_v2
            .publish_metadata(
                2,
                2,
                2,
                vec![high_target.clone()],
                &[&key],
                BASE_TIME + 9_000,
            )
            .unwrap();

        let project_ctx = project_context_scope(env.root_path().join("proj-b"));
        let policy_epoch = PolicyEpoch::initial();
        env.manager
            .grant_store()
            .grant(
                &low_target.module_identity(),
                &project_ctx,
                readonly_caps,
                policy_epoch,
                None,
            )
            .unwrap();
        env.manager
            .grant_store()
            .grant(
                &high_target.module_identity(),
                &project_ctx,
                readwrite_caps,
                policy_epoch,
                None,
            )
            .unwrap();

        let server = SwitchingTufHttpServer::start(repo_v1, repo_v2).await;
        let bootstrap =
            TufBootstrapRoot::from_signed_root(trust_root_id.clone(), root_signed, BASE_TIME)
                .unwrap();
        let tuf_cfg =
            TufRemoteStoreConfig::new(trust_root_id, &server.base_url, bootstrap).unwrap();
        let resolver = MultiStoreResolver::new(env.manager.grant_store().clone()).with_store(
            ConfiguredStore::official_tuf("official", tuf_cfg, env.tuf_state.clone()),
        );

        let project_cfg = ProjectShadowingConfig {
            state: oms_store::ProjectModuleState::Enabled,
            pinned_store_alias: Some("official".to_owned()),
            pinned_version: Some("0.1.0".to_owned()),
            project_allowed_policy: readonly_policy,
            candidate_policy_caps: readonly_policy,
            allow_attenuated_fallback_on_disable: false,
        };
        let user_cfg = UserScopeConfig {
            pinned_store_alias: None,
            pinned_version: None,
            allowed_policy_caps: readonly_policy,
        };

        let err = resolver
            .install_resolved_module_at(
                &env.manager,
                "oms-store-test-tool",
                &project_ctx,
                policy_epoch,
                &project_cfg,
                &user_cfg,
                BASE_TIME + 10,
            )
            .await
            .expect_err("swapping resolved target for disallowed D_high must fail closed");
        assert!(
            matches!(
                err,
                StoreError::DigestMismatch { .. } | StoreError::TargetNotFound { .. }
            ),
            "expected DigestMismatch or TargetNotFound, got {err:?}"
        );
        assert!(
            matches!(
                env.manager
                    .active_module("oms-store-test-tool", &project_ctx),
                Err(StoreError::ModuleNotInstalled { .. })
            ),
            "disallowed target must never be activated"
        );
        server.shutdown().await;
    }
}
