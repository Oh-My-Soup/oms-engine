//! Security and end-to-end integration tests for `oms-store`
//! (RFC-0001 §5, §7 Phase 1E, R18, R20–R22, B5, Scenarios 13 & 14).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

#[path = "support/wine.rs"]
mod wine;

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use oms_contracts::{
    ArtifactDigest, CapabilitySpec, ContractError, ContractSlot, ExecutionContextScope,
    FsConstraints, InterfaceDeclaration, MANIFEST_SCHEMA_VERSION, ModuleId, ModuleIdentity,
    ModuleManifest, ModuleTransport, PolicyEpoch, PublisherId, RUST_SDK_VERSION,
    RelativeResourcePath, ResourceHandleId, StoreTrustRootId, TargetTriple, TrustClass,
};
use oms_store::{
    GrantCheck, HostGrantStore, InstalledModule, LockedModuleEntry, ProjectLockfile,
    STORE_INDEX_FILENAME, STORE_INDEX_SCHEMA_VERSION, StoreConfig, StoreError, StoreIndex,
    StoreKeypair, StoreManager, TrustedStoreRoot, current_target_triple, package_module_tar_gz,
    project_context_scope, sign_local_store, write_packaged_artifact_to_store,
};
use tempfile::TempDir;
use wine::is_wine;

/// Guard that cleans up read-only immutable generations (`0o500` / `0o400`) inside a
/// `StoreManager` before the backing `TempDir` drops so `/tmp` stays spotless.
struct ManagedTestEnv {
    store_dir: PathBuf,
    data_root: PathBuf,
    grant_db_path: PathBuf,
    manager: StoreManager,
    /// Dropped last: Windows does not delete a database that is still open.
    _root: TempDir,
}

impl ManagedTestEnv {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp test workspace");
        let store_dir = root.path().join("local-signed-store");
        let data_root = root.path().join("user-data-root");
        let grant_db_path = data_root.join("grants.sqlite");
        fs::create_dir_all(&store_dir).expect("create store dir");
        let grant_store = HostGrantStore::open(&grant_db_path).expect("open HostGrantStore");
        let manager = StoreManager::new(data_root.clone(), grant_store);
        Self {
            store_dir,
            data_root,
            grant_db_path,
            manager,
            _root: root,
        }
    }
}

impl Drop for ManagedTestEnv {
    fn drop(&mut self) {
        let _ = self.manager.remove_all_managed_data();
    }
}

fn test_tool_binary_bytes() -> Vec<u8> {
    let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_oms-store-test-tool"));
    fs::read(&bin_path).expect("read compiled oms-store-test-tool binary")
}

/// Build the guest component of `oms-wasm-host`, which exports several tools.
fn guest_component_bytes() -> Vec<u8> {
    let wasm_host = Path::new(env!("CARGO_MANIFEST_DIR")).join("../oms-wasm-host");
    let target_dir = wasm_host.join("target/guest-tool-build");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["build", "--release", "--target", "wasm32-wasip2"])
        .arg("--manifest-path")
        .arg(wasm_host.join("tests/guest-tool/Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .output()
        .expect("run cargo for the guest component");
    assert!(
        output.status.success(),
        "guest component build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::read(target_dir.join("wasm32-wasip2/release/oms_wasm_guest_tool.wasm"))
        .expect("read the guest component")
}

fn sample_fs_read_capability() -> CapabilitySpec {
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
        description: "Test confined RPC tool module".to_owned(),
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

#[cfg(unix)]
fn assert_mode(path: &Path, expected: u32) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, expected, "{}", path.display());
}

/// Undo the protection of an installed file or directory, as another program could.
fn lift_readonly(path: &Path) {
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::PermissionsExt;
        fs::Permissions::from_mode(0o700)
    };
    #[cfg(windows)]
    let permissions = {
        let mut permissions = fs::metadata(path).unwrap().permissions();
        #[expect(
            clippy::permissions_set_readonly_false,
            reason = "only on Unix does this make the file writable for everyone"
        )]
        permissions.set_readonly(false);
        permissions
    };
    fs::set_permissions(path, permissions).unwrap();
}

fn flip_one_byte(path: &Path) {
    let mut bytes = fs::read(path).expect("read file to tamper");
    assert!(!bytes.is_empty(), "cannot flip byte in empty file");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(path, bytes).expect("write tampered file");
}

// ============================================================================
// Test 1 (Scenario 13): Tampering `.tar.gz`, `store-index.json`, or extracted binary
// ============================================================================

#[tokio::test]
async fn test_1_scenario_13_tampering_rejected_and_active_generation_untouched() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let keypair = StoreKeypair::generate();
    let trust_root_id = StoreTrustRootId::new("oms-store-dev-test").unwrap();
    let bin_bytes = test_tool_binary_bytes();
    let caps = vec![sample_fs_read_capability()];
    let policy_epoch = PolicyEpoch::initial();
    let ctx = ExecutionContextScope::UserGlobal;

    // 1. Package & sign valid v0.1.0, grant it, install & activate as generation G1.
    let manifest_v1 = build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", caps.clone());
    let pkg_v1 = package_module_tar_gz(&manifest_v1, &bin_bytes, &[]).expect("package v1");
    let target_v1 = write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &pkg_v1)
        .expect("write v1 artifact");
    let (trusted_root, _idx, _sig) = sign_local_store(
        &env.store_dir,
        trust_root_id.clone(),
        &keypair,
        vec![target_v1.clone()],
        1_760_000_000,
    )
    .expect("sign v1 store");

    env.manager
        .grant_store()
        .grant(
            &target_v1.module_identity(),
            &ctx,
            caps.clone(),
            policy_epoch,
            None,
        )
        .expect("grant v1");

    let installed_v1 = env
        .manager
        .install_from_local_store(
            &trusted_root,
            "oms-store-test-tool",
            Some("0.1.0"),
            &ctx,
            policy_epoch,
            false,
        )
        .await
        .expect("v1 install must succeed");
    assert!(installed_v1.activated);
    assert_eq!(
        installed_v1.identity.artifact_digest,
        pkg_v1.artifact_digest
    );

    // 2. Publish v0.2.0 to store, sign it, grant it, then TAMPER 1 BYTE of v0.2.0's `.tar.gz`!
    let manifest_v2 = build_test_manifest("oms-store-test-tool", "oms-dev", "0.2.0", caps.clone());
    let pkg_v2 = package_module_tar_gz(
        &manifest_v2,
        &bin_bytes,
        &[("notes.txt", b"release 0.2.0", false)],
    )
    .expect("package v2");
    let target_v2 = write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &pkg_v2)
        .expect("write v2 artifact");
    let (trusted_root_v2, _idx2, _sig2) = sign_local_store(
        &env.store_dir,
        trust_root_id.clone(),
        &keypair,
        vec![target_v1.clone(), target_v2.clone()],
        1_760_000_100,
    )
    .expect("sign v2 store");

    env.manager
        .grant_store()
        .grant(
            &target_v2.module_identity(),
            &ctx,
            caps.clone(),
            policy_epoch,
            None,
        )
        .expect("grant v2");

    // Flip 1 byte in v0.2.0 `.tar.gz` AFTER signing/resolution.
    let v2_archive_path = env.store_dir.join(target_v2.archive_rel_path.as_str());
    flip_one_byte(&v2_archive_path);

    let err = env
        .manager
        .install_from_local_store(
            &trusted_root_v2,
            "oms-store-test-tool",
            Some("0.2.0"),
            &ctx,
            policy_epoch,
            false,
        )
        .await
        .expect_err("tampered .tar.gz must be rejected BEFORE extraction");
    assert!(
        matches!(err, StoreError::DigestMismatch { .. }),
        "expected DigestMismatch for 1-byte tampered .tar.gz, got: {err:?}"
    );

    // Active generation MUST still be G1 (v0.1.0), completely untouched!
    let active_after_tar_tamper = env
        .manager
        .active_module("oms-store-test-tool", &ctx)
        .expect("G1 must still be active");
    assert_eq!(
        active_after_tar_tamper.identity.artifact_digest,
        pkg_v1.artifact_digest
    );
    assert!(
        !env.manager.generation_dir(&pkg_v2.artifact_digest).exists(),
        "tampered v2 generation must never be published"
    );

    // 3. TAMPER 1 BYTE of `store-index.json` without updating `store-index.sig`!
    let index_path = env.store_dir.join(STORE_INDEX_FILENAME);
    let original_index_bytes = fs::read(&index_path).expect("read original index");
    let mut tampered_index_bytes = original_index_bytes.clone();
    // Flip a byte inside a comment/string/whitespace while keeping file non-empty.
    tampered_index_bytes[0] ^= 0x20;
    fs::write(&index_path, &tampered_index_bytes).expect("write tampered store-index.json");

    let sig_err = env
        .manager
        .install_from_local_store(
            &trusted_root_v2,
            "oms-store-test-tool",
            Some("0.1.0"),
            &ctx,
            policy_epoch,
            false,
        )
        .await
        .expect_err("tampered store-index.json must fail Ed25519 signature check");
    assert!(
        matches!(sig_err, StoreError::InvalidSignature { .. }),
        "expected InvalidSignature for tampered store-index.json, got: {sig_err:?}"
    );

    // Restore index and confirm G1 verifies cleanly before post-install binary tamper.
    fs::write(&index_path, &original_index_bytes).expect("restore index");
    let clean_report = env
        .manager
        .verify_installed("oms-store-test-tool", &ctx)
        .expect("G1 must verify cleanly before tamper");
    assert!(clean_report.grant_check.is_authorized());
    assert_eq!(clean_report.verified_file_count, 2);

    // 4. TAMPER 1 BYTE of the extracted binary inside `generations/<G1>/bin/oms-store-test-tool`!
    let gen_bin_dir = installed_v1.generation_dir.join("bin");
    let gen_bin_path = installed_v1.entrypoint_path.clone();
    // Temporarily lift read-only bits to simulate an external disk tamper attack.
    lift_readonly(&installed_v1.generation_dir);
    lift_readonly(&gen_bin_dir);
    lift_readonly(&gen_bin_path);
    flip_one_byte(&gen_bin_path);

    let tamper_err = env
        .manager
        .verify_installed("oms-store-test-tool", &ctx)
        .expect_err("post-install binary tamper must be rejected by verify_installed");
    assert!(
        matches!(tamper_err, StoreError::DigestMismatch { .. }),
        "expected DigestMismatch for post-install binary tamper, got: {tamper_err:?}"
    );
}

// ============================================================================
// Test 2 (Scenario 14): Untrusted lockfile zero authority & cross-context grant denial
// ============================================================================

#[tokio::test]
async fn test_2_scenario_14_untrusted_lockfile_and_cross_context_grant_denied() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let keypair = StoreKeypair::generate();
    let trust_root_id = StoreTrustRootId::new("oms-store-dev-test").unwrap();
    let bin_bytes = test_tool_binary_bytes();
    let caps = vec![sample_fs_read_capability()];
    let policy_epoch = PolicyEpoch::initial();

    let manifest = build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", caps.clone());
    let pkg = package_module_tar_gz(&manifest, &bin_bytes, &[]).expect("package module");
    let target = write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &pkg)
        .expect("write artifact");
    let (trusted_root, _idx, _sig) = sign_local_store(
        &env.store_dir,
        trust_root_id.clone(),
        &keypair,
        vec![target.clone()],
        1_760_000_000,
    )
    .expect("sign store");
    let identity = target.module_identity();

    // 1. Untrusted `.oms/oms.lock` attempting to inject authority fields MUST be rejected!
    let mut valid_lock = ProjectLockfile::new();
    valid_lock.upsert_entry(LockedModuleEntry::from_signed_target(&target));
    let valid_toml = valid_lock
        .to_toml_string()
        .expect("serialize valid lockfile");

    let malicious_lock_top_level = format!("{valid_toml}\n[grants]\nallow_all = true\n");
    let err1 = ProjectLockfile::from_toml_str(&malicious_lock_top_level)
        .expect_err("top-level [grants] in oms.lock must fail closed");
    assert!(
        matches!(
            err1,
            StoreError::UntrustedLockfileCannotGrantAuthority { .. }
        ),
        "expected UntrustedLockfileCannotGrantAuthority, got: {err1:?}"
    );

    let malicious_lock_module_field =
        format!("{valid_toml}\ngranted_capabilities = [\"fs_read\"]\n");
    let err2 = ProjectLockfile::from_toml_str(&malicious_lock_module_field)
        .expect_err("granted_capabilities in oms.lock must fail closed");
    assert!(
        matches!(
            err2,
            StoreError::UntrustedLockfileCannotGrantAuthority { .. }
        ),
        "expected UntrustedLockfileCannotGrantAuthority, got: {err2:?}"
    );

    let malicious_lock_trust_roots = format!("{valid_toml}\n[trust_roots]\nevil = \"0000\"\n");
    let err3 = ProjectLockfile::from_toml_str(&malicious_lock_trust_roots)
        .expect_err("trust_roots in oms.lock must fail closed");
    assert!(
        matches!(
            err3,
            StoreError::UntrustedLockfileCannotGrantAuthority { .. }
        ),
        "expected UntrustedLockfileCannotGrantAuthority, got: {err3:?}"
    );

    // 2. Even a VALID resolution-only `.oms/oms.lock` confers ZERO permissions!
    let proj_a = project_context_scope("/tmp/oms-test-proj-a");
    let proj_b = project_context_scope("/tmp/oms-test-proj-b");
    let parsed_valid = ProjectLockfile::from_toml_str(&valid_toml).expect("valid lockfile parses");
    let audit_before_grant = env
        .manager
        .audit_project_lockfile(&parsed_valid, &proj_b, policy_epoch)
        .expect("audit lockfile");
    assert_eq!(audit_before_grant.len(), 1);
    assert!(
        matches!(audit_before_grant[0].grant_check, GrantCheck::Denied { .. }),
        "valid oms.lock alone must confer zero grants"
    );

    // 3. Granting in `UserGlobal` MUST NOT authorize `Project("/tmp/oms-test-proj-b")`!
    env.manager
        .grant_store()
        .grant(
            &identity,
            &ExecutionContextScope::UserGlobal,
            caps.clone(),
            policy_epoch,
            None,
        )
        .expect("grant in UserGlobal");

    assert!(
        env.manager
            .grant_store()
            .is_authorized(
                &identity,
                &ExecutionContextScope::UserGlobal,
                &caps,
                policy_epoch
            )
            .unwrap()
            .is_authorized()
    );

    let user_to_proj_b = env
        .manager
        .grant_store()
        .is_authorized(&identity, &proj_b, &caps, policy_epoch)
        .expect("check UserGlobal -> proj_b");
    assert!(
        matches!(user_to_proj_b, GrantCheck::CrossContextGrantDenied { .. }),
        "UserGlobal grant MUST NOT transfer to Project B, got: {user_to_proj_b:?}"
    );

    // 4. Granting & installing in `Project("/tmp/oms-test-proj-a")` MUST NOT authorize `Project("/tmp/oms-test-proj-b")`!
    env.manager
        .grant_store()
        .grant(&identity, &proj_a, caps.clone(), policy_epoch, None)
        .expect("grant in proj_a");

    let installed_a = env
        .manager
        .install_from_local_store(
            &trusted_root,
            "oms-store-test-tool",
            Some("0.1.0"),
            &proj_a,
            policy_epoch,
            false,
        )
        .await
        .expect("install in granted proj_a must succeed");
    assert!(installed_a.activated);

    // Attempt to install & activate in proj_b MUST fail with CrossContextGrantDenied!
    let cross_err = env
        .manager
        .install_from_local_store(
            &trusted_root,
            "oms-store-test-tool",
            Some("0.1.0"),
            &proj_b,
            policy_epoch,
            false,
        )
        .await
        .expect_err("Project A + UserGlobal grants must NOT authorize Project B");
    assert!(
        matches!(cross_err, StoreError::CrossContextGrantDenied { .. }),
        "expected CrossContextGrantDenied for Project B, got: {cross_err:?}"
    );

    // Auditing the project lockfile in proj_b also explicitly reports CrossContextGrantDenied!
    let audit_proj_b = env
        .manager
        .audit_project_lockfile(&parsed_valid, &proj_b, policy_epoch)
        .expect("audit lockfile in proj_b");
    assert!(
        matches!(
            audit_proj_b[0].grant_check,
            GrantCheck::CrossContextGrantDenied { .. }
        ),
        "audit must surface CrossContextGrantDenied in proj_b"
    );
    assert!(!audit_proj_b[0].activated_in_context);

    // Installing with `allow_ungranted_install_without_activation = true` MUST NOT activate proj_b.
    let unactivated_b = env
        .manager
        .install_from_local_store(
            &trusted_root,
            "oms-store-test-tool",
            Some("0.1.0"),
            &proj_b,
            policy_epoch,
            true,
        )
        .await
        .expect("ungranted staged install without activation allowed");
    assert!(!unactivated_b.activated);
    assert!(matches!(
        unactivated_b.grant_check,
        GrantCheck::CrossContextGrantDenied { .. }
    ));
    assert!(matches!(
        env.manager.active_module("oms-store-test-tool", &proj_b),
        Err(StoreError::ModuleNotInstalled { .. })
    ));

    // 5. Cryptographic identity non-inheritance: changing trust_root_id, publisher_id,
    //    OR artifact_digest in the SAME context `proj_a` MUST NEVER inherit grants!
    let mut diff_root_id = identity.clone();
    diff_root_id.store_trust_root_id = StoreTrustRootId::new("other-store-root").unwrap();
    assert!(matches!(
        env.manager
            .grant_store()
            .is_authorized(&diff_root_id, &proj_a, &caps, policy_epoch)
            .unwrap(),
        GrantCheck::Denied { .. }
    ));

    let mut diff_pub_id = identity.clone();
    diff_pub_id.publisher_id = PublisherId::new("other-publisher").unwrap();
    assert!(matches!(
        env.manager
            .grant_store()
            .is_authorized(&diff_pub_id, &proj_a, &caps, policy_epoch)
            .unwrap(),
        GrantCheck::Denied { .. }
    ));

    let mut diff_digest_id = identity.clone();
    diff_digest_id.artifact_digest = ArtifactDigest::sha256_of(b"different-artifact-bytes");
    assert!(matches!(
        env.manager
            .grant_store()
            .is_authorized(&diff_digest_id, &proj_a, &caps, policy_epoch)
            .unwrap(),
        GrantCheck::Denied { .. }
    ));

    // 6. Advancing policy_epoch invalidates grants bound to the previous policy epoch!
    let next_epoch = env.manager.grant_store().advance_policy_epoch().unwrap();
    assert!(matches!(
        env.manager
            .grant_store()
            .is_authorized(&identity, &proj_a, &caps, next_epoch)
            .unwrap(),
        GrantCheck::Denied { .. }
    ));

    // 7. Grant store refuses being placed inside a project repo directory.
    assert!(
        env.manager
            .grant_store()
            .assert_outside_project(&env.data_root)
            .is_err()
    );
    assert!(
        env.manager
            .grant_store()
            .assert_outside_project(Path::new("/tmp/some-other-project-repo"))
            .is_ok()
    );
    assert!(env.grant_db_path.exists());
}

// ============================================================================
// Test 3 (R20): Remote mutable stores disabled until TUF verification is active
// ============================================================================

#[tokio::test]
async fn test_3_remote_mutable_stores_disabled_until_tuf() {
    let env = ManagedTestEnv::new();
    let keypair = StoreKeypair::generate();
    let root_id = StoreTrustRootId::new("remote-store").unwrap();
    let pub_hex = keypair.public_key_hex();

    let remote_uris = [
        "https://store.oms.dev/index",
        "http://insecure.example.com/oms-store",
        "git://github.com/org/oms-store.git",
        "ssh://git@github.com/org/oms-store.git",
        "git+https://github.com/org/oms-store.git",
        "git@github.com:org/oms-store.git",
        "oci://ghcr.io/oms/store",
    ];

    for uri in remote_uris {
        let cfg = StoreConfig::from_source(root_id.clone(), pub_hex.clone(), uri);
        let admit_err = cfg
            .admit_phase1()
            .expect_err("remote mutable store must be rejected in Phase 1");
        assert!(
            matches!(
                admit_err,
                StoreError::RemoteMutableStoreDisabledUntilTuf { .. }
            ),
            "expected RemoteMutableStoreDisabledUntilTuf for '{uri}', got: {admit_err:?}"
        );

        let install_err = env
            .manager
            .install_from_store_config(
                &cfg,
                "oms-store-test-tool",
                None,
                &ExecutionContextScope::UserGlobal,
                PolicyEpoch::initial(),
                true,
            )
            .await
            .expect_err("install_from_store_config must reject remote store");
        assert!(
            matches!(
                install_err,
                StoreError::RemoteMutableStoreDisabledUntilTuf { .. }
            ),
            "expected RemoteMutableStoreDisabledUntilTuf on install for '{uri}', got: {install_err:?}"
        );

        let direct_root_err = TrustedStoreRoot::new(root_id.clone(), pub_hex.clone(), uri)
            .expect_err("TrustedStoreRoot::new must also reject remote URLs");
        assert!(
            matches!(
                direct_root_err,
                StoreError::RemoteMutableStoreDisabledUntilTuf { .. }
            ),
            "expected RemoteMutableStoreDisabledUntilTuf on TrustedStoreRoot::new for '{uri}', got: {direct_root_err:?}"
        );
    }

    // Explicit `StoreConfig::remote_tuf` is also rejected.
    let explicit_remote =
        StoreConfig::remote_tuf(root_id, pub_hex, "https://official.oms.example/tuf");
    assert!(matches!(
        explicit_remote.admit_phase1(),
        Err(StoreError::RemoteMutableStoreDisabledUntilTuf { .. })
    ));
}

// ============================================================================
// Test 4: Full end-to-end packaging, Ed25519 signing, confined handshake,
//         immutable generation activation, verification, and profile inspection
// ============================================================================

#[tokio::test]
async fn test_4_end_to_end_package_sign_install_confined_handshake_activate_verify() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let keypair = StoreKeypair::generate();
    let trust_root_id = StoreTrustRootId::new("oms-store-dev-e2e").unwrap();
    let bin_bytes = test_tool_binary_bytes();
    let caps = vec![sample_fs_read_capability()];
    let policy_epoch = PolicyEpoch::initial();
    let project_ctx = project_context_scope("/tmp/oms-e2e-demo-workspace");

    // 1. Package binary + oms-module.toml into deterministic `.tar.gz`.
    let manifest = build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", caps.clone());
    let packaged = package_module_tar_gz(&manifest, &bin_bytes, &[]).expect("package module");
    let target = write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &packaged)
        .expect("write artifact to local store");

    // 2. Sign local store with Ed25519 keypair (`store-index.json` + `store-index.sig`).
    let (trusted_root, signed_index, sig_hex) = sign_local_store(
        &env.store_dir,
        trust_root_id.clone(),
        &keypair,
        vec![target.clone()],
        1_760_000_000,
    )
    .expect("sign local store");
    assert_eq!(signed_index.targets.len(), 1);
    assert_eq!(sig_hex.len(), 128);

    // 3. Grant exact capabilities in local SQLite WAL `HostGrantStore` for `project_ctx`.
    let grant_record = env
        .manager
        .grant_store()
        .grant(
            &target.module_identity(),
            &project_ctx,
            caps.clone(),
            policy_epoch,
            None,
        )
        .expect("record local context-bound host grant");
    assert_eq!(grant_record.identity, target.module_identity());

    // 4. Transactional confined install:
    //    Ed25519 verify -> SHA-256 verify -> openat2 extract -> manifest verify ->
    //    OS-confined (Landlock + seccomp + 0 FS paths + deny-all HostCapProxy) RPC handshake
    //    + list_tools() -> immutable read-only generation -> atomic pointer flip -> oms.lock!
    let installed = env
        .manager
        .install_from_local_store(
            &trusted_root,
            "oms-store-test-tool",
            None, // resolve latest version automatically
            &project_ctx,
            policy_epoch,
            false,
        )
        .await
        .expect("end-to-end confined install must succeed");

    assert!(installed.activated);
    assert!(installed.grant_check.is_authorized());
    assert_eq!(installed.discovered_tools.len(), 1);
    assert_eq!(installed.discovered_tools[0].tool_id, "store_echo");
    assert!(installed.entrypoint_path.exists());

    // Verify published generation directory & files are strictly read-only (no write bits).
    #[cfg(unix)]
    assert_mode(&installed.generation_dir, 0o500);
    #[cfg(unix)]
    assert_mode(&installed.entrypoint_path, 0o500);
    #[cfg(unix)]
    assert_mode(&installed.generation_dir.join("oms-module.toml"), 0o400);
    for file in [
        &installed.entrypoint_path,
        &installed.generation_dir.join("oms-module.toml"),
    ] {
        assert!(fs::metadata(file).unwrap().permissions().readonly());
    }

    // Verify resolution-only oms.lock was written cleanly and parses with zero authority fields.
    let lock_path = env.manager.lockfile_path_for_context(&project_ctx);
    let parsed_lock = ProjectLockfile::load_from_path(&lock_path).expect("load context oms.lock");
    let locked_entry = parsed_lock
        .find("oms-store-test-tool", &current_target_triple())
        .expect("module must be pinned in oms.lock");
    assert_eq!(locked_entry.artifact_digest, packaged.artifact_digest);

    // 5. `verify_installed` re-hashes all generation files + checks lockfile + checks HostGrantStore!
    let report = env
        .manager
        .verify_installed("oms-store-test-tool", &project_ctx)
        .expect("verify_installed must succeed");
    assert_eq!(report.identity, target.module_identity());
    assert_eq!(report.verified_file_count, 2);
    assert!(report.lockfile_verified);
    assert!(report.grant_check.is_authorized());
    assert_eq!(report.discovered_tools.len(), 1);

    // 6. `show_profile` reports active module, tools, and context-bound grants.
    let profile = env
        .manager
        .show_profile(&project_ctx)
        .expect("show_profile must succeed");
    assert_eq!(profile.active_modules.len(), 1);
    assert_eq!(profile.active_modules[0].identity, target.module_identity());
    assert!(profile.active_modules[0].grant_check.is_authorized());
    assert_eq!(profile.context_grants.len(), 1);

    // 7. Confined handshake MUST reject a spoofed module binary advertising a different module_id!
    let spoofed_manifest = build_test_manifest("spoofed-module", "oms-dev", "0.1.0", Vec::new());
    let spoofed_pkg =
        package_module_tar_gz(&spoofed_manifest, &bin_bytes, &[]).expect("package spoofed");
    let spoofed_target =
        write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &spoofed_pkg)
            .expect("write spoofed artifact");
    let (spoof_root, _, _) = sign_local_store(
        &env.store_dir,
        trust_root_id.clone(),
        &keypair,
        vec![target.clone(), spoofed_target.clone()],
        1_760_000_200,
    )
    .expect("sign store with spoofed module");
    env.manager
        .grant_store()
        .grant(
            &spoofed_target.module_identity(),
            &project_ctx,
            Vec::new(),
            policy_epoch,
            None,
        )
        .expect("grant spoofed");

    let spoof_err = env
        .manager
        .install_from_local_store(
            &spoof_root,
            "spoofed-module",
            Some("0.1.0"),
            &project_ctx,
            policy_epoch,
            false,
        )
        .await
        .expect_err("binary advertising wrong module_id must fail confined handshake");
    assert!(
        matches!(spoof_err, StoreError::ConfinementHandshakeFailed(_)),
        "expected ConfinementHandshakeFailed, got: {spoof_err:?}"
    );
    assert!(
        !env.manager
            .generation_dir(&spoofed_pkg.artifact_digest)
            .exists(),
        "failed handshake must not publish a generation"
    );

    // 8. Index rejects case-insensitive module_id collisions (e.g. `oms-tool` vs `OMS-Tool`).
    let mut colliding_target = target.clone();
    colliding_target.module_id = ModuleId::new("OMS-Store-Test-Tool").unwrap();
    let colliding_index = StoreIndex {
        schema_version: STORE_INDEX_SCHEMA_VERSION,
        store_trust_root_id: trust_root_id,
        published_at_unix_secs: 1_760_000_300,
        targets: vec![target, colliding_target],
    };
    let collision_err = colliding_index
        .validate()
        .expect_err("case-insensitive module_id collision in index must fail closed");
    assert!(
        matches!(collision_err, StoreError::InvalidStoreIndex(_)),
        "expected InvalidStoreIndex on case collision, got: {collision_err:?}"
    );
}

// ============================================================================
// Test 5: Deferred activation after grant, revocation, staging GC, & trust-class enforcement
// ============================================================================

#[tokio::test]
async fn test_5_deferred_activation_revocation_gc_and_trust_class_enforcement() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let keypair = StoreKeypair::generate();
    let trust_root_id = StoreTrustRootId::new("oms-store-dev-t5").unwrap();
    let bin_bytes = test_tool_binary_bytes();
    let caps = vec![sample_fs_read_capability()];
    let policy_epoch = PolicyEpoch::initial();
    let ctx = project_context_scope("/tmp/oms-t5-workspace");

    // 1. Package ConfinedNative module + install WITHOUT grant (`allow_ungranted = true`).
    let manifest = build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", caps.clone());
    let packaged = package_module_tar_gz(&manifest, &bin_bytes, &[]).expect("package module");
    let target = write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &packaged)
        .expect("write artifact");

    // Also include a disallowed `TrustedStatic` package in the index to verify RFC §4.3 rejection.
    let mut static_manifest =
        build_test_manifest("static-tcb-attempt", "oms-dev", "0.1.0", Vec::new());
    static_manifest.trust_class = TrustClass::TrustedStatic;
    static_manifest.transport = ModuleTransport::StaticRust;
    let static_pkg =
        package_module_tar_gz(&static_manifest, b"not-allowed", &[]).expect("package static");
    let static_target =
        write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &static_pkg)
            .expect("write static artifact");

    let (trusted_root, _, _) = sign_local_store(
        &env.store_dir,
        trust_root_id,
        &keypair,
        vec![target.clone(), static_target],
        1_760_000_500,
    )
    .expect("sign store");

    // Untrusted store package claiming TrustedStatic/StaticRust MUST fail closed!
    let static_err = env
        .manager
        .install_from_local_store(
            &trusted_root,
            "static-tcb-attempt",
            Some("0.1.0"),
            &ctx,
            policy_epoch,
            true,
        )
        .await
        .expect_err("store package claiming TrustedStatic must be rejected");
    assert!(
        matches!(static_err, StoreError::UnsupportedTrustClass { .. }),
        "expected UnsupportedTrustClass, got: {static_err:?}"
    );

    // Install ungranted without activation -> generation published, NOT activated.
    let staged = env
        .manager
        .install_from_local_store(
            &trusted_root,
            "oms-store-test-tool",
            Some("0.1.0"),
            &ctx,
            policy_epoch,
            true,
        )
        .await
        .expect("ungranted install without activation must succeed");
    assert!(!staged.activated);
    assert!(matches!(staged.grant_check, GrantCheck::Denied { .. }));
    assert!(matches!(
        env.manager.active_module("oms-store-test-tool", &ctx),
        Err(StoreError::ModuleNotInstalled { .. })
    ));

    // Trying to activate BEFORE granting MUST fail with GrantDenied.
    let pre_grant_act = env
        .manager
        .activate_installed(&packaged.artifact_digest, &ctx, policy_epoch)
        .expect_err("activate_installed without grant must fail");
    assert!(matches!(pre_grant_act, StoreError::GrantDenied { .. }));

    // Grant in HostGrantStore -> activate_installed succeeds without re-extracting!
    env.manager
        .grant_store()
        .grant(&target.module_identity(), &ctx, caps, policy_epoch, None)
        .expect("grant in ctx");
    let activated = env
        .manager
        .activate_installed(&packaged.artifact_digest, &ctx, policy_epoch)
        .expect("activate_installed after grant must succeed");
    assert!(activated.activated);
    assert!(activated.grant_check.is_authorized());

    // Revoke grant -> verify_installed still passes cryptographic hash check and reports Denied.
    assert!(
        env.manager
            .grant_store()
            .revoke(&target.module_identity(), &ctx)
            .expect("revoke grant")
    );
    let post_revoke = env
        .manager
        .verify_installed("oms-store-test-tool", &ctx)
        .expect("verify_installed integrity still valid after revoke");
    assert!(
        matches!(post_revoke.grant_check, GrantCheck::Denied { .. }),
        "revoked grant must report Denied, got: {:?}",
        post_revoke.grant_check
    );

    // Crash-recovery staging GC removes abandoned staging directories cleanly.
    let abandoned = env.manager.staging_dir().join("stage-crashed-9999");
    fs::create_dir_all(&abandoned).unwrap();
    fs::write(abandoned.join("partial.bin"), b"incomplete").unwrap();
    let cleaned = env.manager.gc_staging().expect("gc_staging");
    assert_eq!(cleaned, 1);
    assert!(!abandoned.exists());
}

// ============================================================================
// Test 6: Staging a new ungranted version MUST NOT clobber the active
//               context lockfile, and `activate_installed` updates BOTH pointer
//               and lockfile consistently.
// ============================================================================

#[tokio::test]
async fn staging_new_version_preserves_active_lockfile_and_activate_updates_both() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let keypair = StoreKeypair::generate();
    let trust_root_id = StoreTrustRootId::new("oms-store-staging-test").unwrap();
    let bin_bytes = test_tool_binary_bytes();
    let caps = vec![sample_fs_read_capability()];
    let policy_epoch = PolicyEpoch::initial();
    let ctx = project_context_scope("/tmp/oms-staging-active-workspace");
    let fresh_ctx = project_context_scope("/tmp/oms-staging-fresh-workspace");

    // ------------------------------------------------------------------------
    // Part A: ConfinedNative module with two distinct signed generations
    //         (exercising full confined handshake smoke-test on both!)
    // ------------------------------------------------------------------------
    let manifest_native =
        build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", caps.clone());
    let pkg_g1 = package_module_tar_gz(
        &manifest_native,
        &bin_bytes,
        &[("rev.txt", b"gen-1", false)],
    )
    .expect("package native g1");
    let target_g1 = write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &pkg_g1)
        .expect("write native g1 artifact");

    let pkg_g2 = package_module_tar_gz(
        &manifest_native,
        &bin_bytes,
        &[("rev.txt", b"gen-2", false)],
    )
    .expect("package native g2");
    assert_ne!(pkg_g1.artifact_digest, pkg_g2.artifact_digest);

    // Sign store with generation G1, grant G1, install & activate G1 -> verify_installed passes.
    let (trusted_root_g1, _, _) = sign_local_store(
        &env.store_dir,
        trust_root_id.clone(),
        &keypair,
        vec![target_g1.clone()],
        1_760_000_900,
    )
    .expect("sign store with g1");

    env.manager
        .grant_store()
        .grant(
            &target_g1.module_identity(),
            &ctx,
            caps.clone(),
            policy_epoch,
            None,
        )
        .expect("grant g1");

    let installed_g1 = env
        .manager
        .install_from_local_store(
            &trusted_root_g1,
            "oms-store-test-tool",
            Some("0.1.0"),
            &ctx,
            policy_epoch,
            false,
        )
        .await
        .expect("install & activate g1");
    assert!(installed_g1.activated);

    let report_g1 = env
        .manager
        .verify_installed("oms-store-test-tool", &ctx)
        .expect("verify_installed on active g1 must pass");
    assert_eq!(report_g1.identity, target_g1.module_identity());
    assert!(report_g1.lockfile_verified);
    assert!(report_g1.grant_check.is_authorized());

    // Publish generation G2 to the signed store (NO grant for G2 yet) and stage with
    // `allow_ungranted: true`:
    //   - generation G2 & its host receipt are persisted content-addressed
    //   - active pointer AND active context lockfile MUST STILL point to G1
    //   - `verify_installed` on active G1 MUST STILL PASS!
    let target_g2 = write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &pkg_g2)
        .expect("write native g2 artifact");
    let (trusted_root_g2, _, _) = sign_local_store(
        &env.store_dir,
        trust_root_id.clone(),
        &keypair,
        vec![target_g2.clone()],
        1_760_000_910,
    )
    .expect("sign store with g2");

    let staged_g2 = env
        .manager
        .install_from_local_store(
            &trusted_root_g2,
            "oms-store-test-tool",
            Some("0.1.0"),
            &ctx,
            policy_epoch,
            true,
        )
        .await
        .expect("staging ungranted g2 with allow_ungranted=true must succeed");
    assert!(!staged_g2.activated);
    assert!(matches!(staged_g2.grant_check, GrantCheck::Denied { .. }));
    assert!(env.manager.generation_dir(&pkg_g2.artifact_digest).exists());
    assert!(env.manager.receipt_path(&pkg_g2.artifact_digest).exists());

    let active_after_stage = env
        .manager
        .active_module("oms-store-test-tool", &ctx)
        .expect("g1 must remain active after staging g2");
    assert_eq!(active_after_stage.identity, target_g1.module_identity());

    let lock_path = env.manager.lockfile_path_for_context(&ctx);
    let lock_after_stage =
        ProjectLockfile::load_from_path(&lock_path).expect("load context oms.lock after stage");
    let locked_entry_after_stage = lock_after_stage
        .find("oms-store-test-tool", &current_target_triple())
        .expect("g1 lock entry must remain intact");
    assert_eq!(
        locked_entry_after_stage.artifact_digest, pkg_g1.artifact_digest,
        "staging ungranted g2 MUST NOT overwrite active g1 lockfile entry"
    );

    let report_g1_after_stage = env
        .manager
        .verify_installed("oms-store-test-tool", &ctx)
        .expect("verify_installed on active g1 MUST STILL PASS after staging g2");
    assert_eq!(report_g1_after_stage.identity, target_g1.module_identity());
    assert!(report_g1_after_stage.lockfile_verified);
    assert!(report_g1_after_stage.grant_check.is_authorized());

    // Also verify staging into a fresh context with no active module does NOT create oms.lock!
    let staged_fresh = env
        .manager
        .install_from_local_store(
            &trusted_root_g2,
            "oms-store-test-tool",
            Some("0.1.0"),
            &fresh_ctx,
            policy_epoch,
            true,
        )
        .await
        .expect("stage g2 in fresh ungranted context");
    assert!(!staged_fresh.activated);
    assert!(
        !env.manager.lockfile_path_for_context(&fresh_ctx).exists(),
        "staging without activation must not create an active context oms.lock"
    );

    // Grant G2 and call `activate_installed` -> BOTH active pointer AND active context lockfile
    // now point to G2, and `verify_installed` passes with `lockfile_verified == true`!
    env.manager
        .grant_store()
        .grant(
            &target_g2.module_identity(),
            &ctx,
            caps.clone(),
            policy_epoch,
            None,
        )
        .expect("grant g2 in ctx");

    let activated_g2 = env
        .manager
        .activate_installed(&pkg_g2.artifact_digest, &ctx, policy_epoch)
        .expect("activate_installed for granted staged g2 must succeed");
    assert!(activated_g2.activated);
    assert_eq!(activated_g2.identity, target_g2.module_identity());
    assert!(activated_g2.grant_check.is_authorized());

    let active_after_activate = env
        .manager
        .active_module("oms-store-test-tool", &ctx)
        .expect("active pointer must exist after activate_installed");
    assert_eq!(active_after_activate.identity, target_g2.module_identity());

    let lock_after_activate =
        ProjectLockfile::load_from_path(&lock_path).expect("load context oms.lock after activate");
    let locked_entry_g2 = lock_after_activate
        .find("oms-store-test-tool", &current_target_triple())
        .expect("g2 lock entry must exist after activate_installed");
    assert_eq!(locked_entry_g2.artifact_digest, pkg_g2.artifact_digest);
    assert_eq!(locked_entry_g2.manifest_sha256, target_g2.manifest_sha256);
    assert_eq!(
        locked_entry_g2.module_identity(),
        target_g2.module_identity()
    );

    let report_g2 = env
        .manager
        .verify_installed("oms-store-test-tool", &ctx)
        .expect("verify_installed on newly activated g2 must pass");
    assert_eq!(report_g2.identity, target_g2.module_identity());
    assert!(report_g2.lockfile_verified);
    assert!(report_g2.grant_check.is_authorized());

    // And activating in `fresh_ctx` after granting also creates its lockfile & verifies cleanly.
    env.manager
        .grant_store()
        .grant(
            &target_g2.module_identity(),
            &fresh_ctx,
            caps.clone(),
            policy_epoch,
            None,
        )
        .expect("grant g2 in fresh_ctx");
    env.manager
        .activate_installed(&pkg_g2.artifact_digest, &fresh_ctx, policy_epoch)
        .expect("activate g2 in fresh_ctx");
    let fresh_report = env
        .manager
        .verify_installed("oms-store-test-tool", &fresh_ctx)
        .expect("verify_installed in fresh_ctx after activate");
    assert!(fresh_report.lockfile_verified);
    assert_eq!(fresh_report.identity, target_g2.module_identity());

    // ------------------------------------------------------------------------
    // Part B: Semver v1 (0.1.0) -> staged v2 (0.2.0) -> activated v2 (0.2.0)
    //         in a single store index (`ConfinedComponent` module)
    // ------------------------------------------------------------------------
    let build_wasm_manifest = |version: &str| {
        let mut manifest =
            build_test_manifest("oms-wasm-staged-tool", "oms-dev", version, caps.clone());
        manifest.transport = ModuleTransport::WasmComponent;
        manifest.trust_class = TrustClass::ConfinedComponent;
        manifest.entrypoint = Some(RelativeResourcePath::parse("component/tool.wasm").unwrap());
        manifest
    };

    let component_bytes = guest_component_bytes();
    let wasm_pkg_v1 = package_module_tar_gz(&build_wasm_manifest("0.1.0"), &component_bytes, &[])
        .expect("package wasm v1");
    let wasm_target_v1 =
        write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &wasm_pkg_v1)
            .expect("write wasm v1");

    let wasm_pkg_v2 = package_module_tar_gz(&build_wasm_manifest("0.2.0"), &component_bytes, &[])
        .expect("package wasm v2");
    let wasm_target_v2 =
        write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &wasm_pkg_v2)
            .expect("write wasm v2");

    let (wasm_store_root, _, _) = sign_local_store(
        &env.store_dir,
        trust_root_id,
        &keypair,
        vec![wasm_target_v1.clone(), wasm_target_v2.clone()],
        1_760_000_920,
    )
    .expect("sign wasm multi-version store");

    env.manager
        .grant_store()
        .grant(
            &wasm_target_v1.module_identity(),
            &ctx,
            caps.clone(),
            policy_epoch,
            None,
        )
        .expect("grant wasm v1");
    env.manager
        .install_from_local_store(
            &wasm_store_root,
            "oms-wasm-staged-tool",
            Some("0.1.0"),
            &ctx,
            policy_epoch,
            false,
        )
        .await
        .expect("install & activate wasm v1");
    assert_eq!(
        env.manager
            .verify_installed("oms-wasm-staged-tool", &ctx)
            .expect("verify wasm v1")
            .identity
            .version
            .to_string(),
        "0.1.0"
    );

    // Stage ungranted wasm v2 (0.2.0) -> active v1 (0.1.0) & its lockfile entry MUST remain intact!
    let wasm_staged_v2 = env
        .manager
        .install_from_local_store(
            &wasm_store_root,
            "oms-wasm-staged-tool",
            Some("0.2.0"),
            &ctx,
            policy_epoch,
            true,
        )
        .await
        .expect("stage ungranted wasm v2");
    assert!(!wasm_staged_v2.activated);
    let wasm_v1_still_ok = env
        .manager
        .verify_installed("oms-wasm-staged-tool", &ctx)
        .expect("verify wasm v1 STILL passes after staging v2");
    assert_eq!(wasm_v1_still_ok.identity.version.to_string(), "0.1.0");
    assert!(wasm_v1_still_ok.lockfile_verified);

    // Grant wasm v2 & activate -> both pointer and lockfile now pin 0.2.0 and verify passes!
    env.manager
        .grant_store()
        .grant(
            &wasm_target_v2.module_identity(),
            &ctx,
            caps,
            policy_epoch,
            None,
        )
        .expect("grant wasm v2");
    env.manager
        .activate_installed(&wasm_pkg_v2.artifact_digest, &ctx, policy_epoch)
        .expect("activate wasm v2");
    let wasm_v2_verified = env
        .manager
        .verify_installed("oms-wasm-staged-tool", &ctx)
        .expect("verify wasm v2 after activate");
    assert_eq!(wasm_v2_verified.identity.version.to_string(), "0.2.0");
    assert_eq!(
        wasm_v2_verified.identity.artifact_digest,
        wasm_pkg_v2.artifact_digest
    );
    assert!(wasm_v2_verified.lockfile_verified);
}

// ============================================================================
// Test 7: Install checks of tool capabilities, versions and components
// ============================================================================

/// Publish `manifest` with `entrypoint` as the only module of the store, grant what it requests
/// and install it in `UserGlobal`.
async fn grant_and_install(
    env: &ManagedTestEnv,
    manifest: &ModuleManifest,
    entrypoint: &[u8],
) -> Result<InstalledModule, StoreError> {
    let trust_root_id = StoreTrustRootId::new("oms-store-t7").unwrap();
    let packaged = package_module_tar_gz(manifest, entrypoint, &[]).unwrap();
    let target =
        write_packaged_artifact_to_store(&env.store_dir, &trust_root_id, &packaged).unwrap();
    let (trusted_root, _, _) = sign_local_store(
        &env.store_dir,
        trust_root_id,
        &StoreKeypair::generate(),
        vec![target.clone()],
        1_760_000_000,
    )
    .unwrap();
    let context = ExecutionContextScope::UserGlobal;
    env.manager
        .grant_store()
        .grant(
            &target.module_identity(),
            &context,
            target.requested_capabilities,
            PolicyEpoch::initial(),
            None,
        )
        .unwrap();
    env.manager
        .install_from_local_store(
            &trusted_root,
            manifest.module_id.as_str(),
            None,
            &context,
            PolicyEpoch::initial(),
            false,
        )
        .await
}

#[tokio::test]
async fn install_refuses_a_tool_that_asks_for_more_than_the_grant() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let binary = test_tool_binary_bytes();
    let greedy = |capabilities: Vec<CapabilitySpec>| {
        let mut manifest =
            build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", capabilities);
        manifest.entrypoint = Some(RelativeResourcePath::parse("bin/greedy-tool").unwrap());
        manifest
    };

    // The tool wants to write, but the manifest requests only reading.
    let manifest = greedy(vec![sample_fs_read_capability()]);
    let error = grant_and_install(&env, &manifest, &binary)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, StoreError::ToolExceedsGrant { tool_id, .. } if tool_id == "store_echo"),
        "{error:?}"
    );
    assert!(matches!(
        env.manager
            .active_module("oms-store-test-tool", &ExecutionContextScope::UserGlobal),
        Err(StoreError::ModuleNotInstalled { .. })
    ));

    // The tool states no byte limit, so the limit of the grant applies.
    let write_capability = CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: Some(1024),
    };
    let manifest = greedy(vec![write_capability]);
    let installed = grant_and_install(&env, &manifest, &binary).await.unwrap();
    assert!(installed.activated);
}

#[tokio::test]
async fn error_output_does_not_block_the_install_check_and_is_part_of_its_error() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let binary = test_tool_binary_bytes();
    let named = |entrypoint: &str| {
        let mut manifest =
            build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", Vec::new());
        manifest.entrypoint = Some(RelativeResourcePath::parse(entrypoint).unwrap());
        manifest
    };

    let installed = grant_and_install(&env, &named("bin/chatty-tool"), &binary)
        .await
        .unwrap();
    assert!(installed.activated);

    let error = grant_and_install(&env, &named("bin/failing-tool"), &binary)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("cannot start: no license"), "{error}");
    assert!(!error.contains('\x1b'), "{error:?}");
}

#[tokio::test]
async fn install_refuses_a_module_for_other_interface_versions() {
    let env = ManagedTestEnv::new();
    let mut manifest = build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", Vec::new());
    manifest.interfaces[0].version_range = semver::VersionReq::parse("^9.0").unwrap();
    let error = grant_and_install(&env, &manifest, &test_tool_binary_bytes())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            StoreError::Contract(ContractError::IncompatibleVersion { .. })
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn components_are_checked_at_install_and_found_by_their_portable_target() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let component_manifest = |version: &str| {
        let mut manifest = build_test_manifest("oms-wasm-tool", "oms-dev", version, Vec::new());
        manifest.target_triple = TargetTriple::new("wasm32-wasip2").unwrap();
        manifest.transport = ModuleTransport::WasmComponent;
        manifest.trust_class = TrustClass::ConfinedComponent;
        manifest.entrypoint = Some(RelativeResourcePath::parse("component/tool.wasm").unwrap());
        manifest
    };

    let broken = grant_and_install(&env, &component_manifest("0.1.0"), b"\0asm not a component")
        .await
        .unwrap_err();
    assert!(
        matches!(broken, StoreError::ConfinementHandshakeFailed(_)),
        "{broken:?}"
    );

    let installed = grant_and_install(&env, &component_manifest("0.2.0"), &guest_component_bytes())
        .await
        .unwrap();
    assert!(installed.activated);
    assert!(
        installed
            .discovered_tools
            .iter()
            .any(|tool| tool.tool_id == "wasm_read_file")
    );
    env.manager
        .verify_installed("oms-wasm-tool", &ExecutionContextScope::UserGlobal)
        .unwrap();
}

// ============================================================================
// Test 8: Crash recovery of activations and staging directories
// ============================================================================

#[tokio::test]
async fn an_interrupted_activation_is_completed_but_a_changed_lockfile_is_refused() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let context = ExecutionContextScope::UserGlobal;
    let module_id = "oms-store-test-tool";
    let manifest_v1 = build_test_manifest(module_id, "oms-dev", "0.1.0", Vec::new());
    let mut manifest_v2 = manifest_v1.clone();
    manifest_v2.description = "second build".to_owned();
    let binary = test_tool_binary_bytes();

    grant_and_install(&env, &manifest_v1, &binary)
        .await
        .unwrap();
    let lockfile_path = env.manager.lockfile_path_for_context(&context);
    let old_lockfile = fs::read(&lockfile_path).unwrap();
    let second = grant_and_install(&env, &manifest_v2, &binary)
        .await
        .unwrap();
    let new_lockfile = fs::read(&lockfile_path).unwrap();
    assert_ne!(old_lockfile, new_lockfile);

    // The process stopped after it switched the pointer and before it wrote the lockfile.
    let pointer_path = env.manager.active_pointer_path(module_id, &context);
    let pending_path = env.data_root.join("pending").join(
        pointer_path
            .strip_prefix(env.data_root.join("active"))
            .unwrap(),
    );
    assert!(!pending_path.exists());
    fs::copy(&pointer_path, &pending_path).unwrap();
    fs::write(&lockfile_path, &old_lockfile).unwrap();

    let report = env.manager.verify_installed(module_id, &context).unwrap();
    assert_eq!(report.identity, second.identity);
    assert!(report.lockfile_verified);
    assert_eq!(fs::read(&lockfile_path).unwrap(), new_lockfile);
    assert!(!pending_path.exists());

    // Without a trace of an interrupted activation, the same mismatch is tampering.
    fs::write(&lockfile_path, &old_lockfile).unwrap();
    assert!(matches!(
        env.manager.verify_installed(module_id, &context),
        Err(StoreError::DigestMismatch { .. })
    ));
}

#[tokio::test]
async fn an_install_collects_leftovers_but_not_those_of_a_running_install() {
    if is_wine() {
        return;
    }
    let env = ManagedTestEnv::new();
    let leftover = env.manager.staging_dir().join("stage-crashed-1");
    fs::create_dir_all(&leftover).unwrap();

    // A running install holds this lock.
    let running = fs::File::create(env.data_root.join("staging.lock")).unwrap();
    running.lock_shared().unwrap();
    let manifest = build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", Vec::new());
    let binary = test_tool_binary_bytes();
    grant_and_install(&env, &manifest, &binary).await.unwrap();
    assert!(leftover.exists());

    drop(running);
    grant_and_install(&env, &manifest, &binary).await.unwrap();
    assert!(!leftover.exists());
}

#[test]
fn revoking_a_module_ends_its_grants_and_advances_the_epoch() {
    let env = ManagedTestEnv::new();
    let store = env.manager.grant_store();
    let context = ExecutionContextScope::UserGlobal;
    let policy_epoch = PolicyEpoch::initial();
    let manifest = build_test_manifest("oms-store-test-tool", "oms-dev", "0.1.0", Vec::new());
    let identity = |build: &[u8]| {
        manifest.into_identity(
            StoreTrustRootId::new("oms-store-t8").unwrap(),
            ArtifactDigest::sha256_of(build),
        )
    };
    let mut other_module = identity(b"other");
    other_module.module_id = ModuleId::new("other-tool").unwrap();
    for granted in [&identity(b"one"), &identity(b"two"), &other_module] {
        store
            .grant(granted, &context, Vec::new(), policy_epoch, None)
            .unwrap();
    }

    let epoch_before = store.current_capability_epoch().unwrap();
    let revoked = store
        .revoke_module("oms-store-test-tool", &context)
        .unwrap();
    assert_eq!(revoked.len(), 2);
    assert!(store.current_capability_epoch().unwrap() > epoch_before);
    let is_granted = |module: &ModuleIdentity| {
        store
            .is_authorized(module, &context, &[], policy_epoch)
            .unwrap()
            .is_authorized()
    };
    assert!(!is_granted(&identity(b"one")));
    assert!(!is_granted(&identity(b"two")));
    assert!(is_granted(&other_module));

    // Nothing left to revoke, so running sessions keep their epoch.
    let epoch_after = store.current_capability_epoch().unwrap();
    assert_eq!(
        store
            .revoke_module("oms-store-test-tool", &context)
            .unwrap(),
        [] as [oms_store::HostGrantRecord; 0]
    );
    assert_eq!(store.current_capability_epoch().unwrap(), epoch_after);
}

#[tokio::test]
async fn spoofed_quarantine_bundle_entrypoint_with_wasm_binary_fails_install() {
    let wasm_bytes = guest_component_bytes();
    for with_feature in [false, true] {
        let env = ManagedTestEnv::new();
        let mut manifest =
            build_test_manifest("spoofed-quarantine-wasm", "oms-dev", "0.1.0", Vec::new());
        manifest.trust_class = TrustClass::ConfinedComponent;
        manifest.transport = ModuleTransport::WasmComponent;
        manifest.target_triple = TargetTriple::new("wasm32-wasip2").unwrap();
        manifest.rust_sdk_version = None;
        manifest.entrypoint =
            Some(RelativeResourcePath::parse("assets/quarantine-bundle.json").unwrap());
        if with_feature {
            manifest.interfaces[0]
                .negotiated_features
                .push("quarantined-legacy-marketplace".to_owned());
        }

        let err = grant_and_install(&env, &manifest, &wasm_bytes)
            .await
            .expect_err("WASM binary disguised at assets/quarantine-bundle.json must fail install");
        assert!(
            matches!(err, StoreError::ConfinementHandshakeFailed(_)),
            "expected ConfinementHandshakeFailed for spoofed quarantine bundle (with_feature={with_feature}), got {err:?}"
        );
    }
}
