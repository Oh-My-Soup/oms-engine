//! Comprehensive integration & end-to-end compilation tests for `oms-profile-builder`
//! (`oms build --profile`, RFC-0001 v5 §4.3, §5.2, §7 Phase 3).

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, reason = "test code")]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use ed25519_dalek::SigningKey;
use oms_contracts::{ModuleTransport, TrustClass};
use oms_profile_builder::{
    AssembleOptions, CrateTcbAudit, PROFILE_KIND_LINKAGE_PROBE_ATTESTATION, PROFILE_SCHEMA_VERSION,
    ProfileBuildError, ProfileKind, ProfileModuleSpec, ProfileSpec, ProfileTransport,
    RegistrationAdapterKind, TCB_OPT_IN_SCHEMA_VERSION, TcbApprovalEntry, TcbBuildAttestation,
    TcbOptInManifest, assemble_profile_bundle, audit_crate_tcb, compute_crate_tcb_digest,
    sha256_hex,
};
use tempfile::TempDir;

fn oms_next_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize oms-next root")
}

fn engine_ws_path() -> PathBuf {
    oms_next_root().join("oms-engine")
}

fn contracts_ws_path() -> PathBuf {
    oms_next_root().join("oms-contracts")
}

fn provider_openai_path() -> PathBuf {
    oms_next_root().join("oms-provider-openai")
}

fn memory_local_path() -> PathBuf {
    engine_ws_path().join("crates/oms-memory-local")
}

fn frontend_tui_path() -> PathBuf {
    oms_next_root().join("oms-frontend-tui")
}

/// `oms-module.toml` of a tool that runs as a confined native process.
const CONFINED_NATIVE_MANIFEST: &str = r#"manifest_schema_version = "0.1.0"
module_id = "oms/tool-confined-demo"
publisher_id = "oms-dev"
module_package_version = "0.1.0"
rust_sdk_version = "0.1.0"
target_triple = "x86_64-unknown-linux-gnu"
transport = "native_rpc_stdio"
trust_class = "confined_native"
entrypoint = "bin/oms-tool-confined-demo"
description = "Confined tool fixture"

[[interfaces]]
slot = "tool"
version_range = "^0.1.0"
protocol_range = "^0.1.0"
negotiated_features = ["streaming_progress"]

[[interfaces.capabilities]]
cap = "fs_read"
root_handle = "workspace-root"

[interfaces.capabilities.constraints]
max_read_bytes = 524288
allow_list_dir = true
allow_subdirectories = true
"#;

/// Helper to scaffold a minimal synthetic Rust library crate in `dir`.
fn write_synthetic_crate(
    dir: &Path,
    crate_name: &str,
    cargo_extra: &str,
    lib_rs_source: &str,
    build_rs_source: Option<&str>,
) {
    fs::create_dir_all(dir.join("src")).expect("create synthetic crate src");
    let cargo_toml = format!(
        r#"[package]
name = "{crate_name}"
version = "0.1.0"
edition = "2021"
{cargo_extra}
"#
    );
    fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write synthetic Cargo.toml");
    fs::write(dir.join("src/lib.rs"), lib_rs_source).expect("write synthetic src/lib.rs");
    if let Some(build_src) = build_rs_source {
        fs::write(dir.join("build.rs"), build_src).expect("write synthetic build.rs");
    }
}

fn base_profile(profile_name: &str, binary_name: &str) -> ProfileSpec {
    ProfileSpec {
        profile_schema_version: PROFILE_SCHEMA_VERSION.to_owned(),
        profile_name: profile_name.to_owned(),
        binary_name: binary_name.to_owned(),
        engine_workspace_path: engine_ws_path(),
        contracts_workspace_path: contracts_ws_path(),
        link_oms_runtime: true,
        providers: Vec::new(),
        memory: None,
        observers: Vec::new(),
        tools: Vec::new(),
        middlewares: Vec::new(),
        frontends: Vec::new(),
    }
}

fn make_static_module(
    module_id: &str,
    crate_name: &str,
    source_path: PathBuf,
    expected_sha256: String,
    adapter: RegistrationAdapterKind,
    constructor_expr: Option<&str>,
) -> ProfileModuleSpec {
    ProfileModuleSpec {
        module_id: module_id.to_owned(),
        crate_name: Some(crate_name.to_owned()),
        rust_constructor_expr: constructor_expr.map(str::to_owned),
        registration_adapter: adapter,
        source_path,
        transport: ProfileTransport::TrustedStatic,
        expected_tree_sha256: expected_sha256,
    }
}

fn make_approval(
    module_id: &str,
    crate_name: &str,
    approved_tree_sha256: String,
) -> TcbApprovalEntry {
    TcbApprovalEntry {
        profile_name: None,
        module_id: module_id.to_owned(),
        crate_name: crate_name.to_owned(),
        approved_tree_sha256,
        allow_build_script: false,
        build_script_sha256: None,
        allow_unsafe_in_tcb: false,
        allow_proc_macro: false,
        approved_constructor_expr: None,
        justification: Some("Audited Phase 3 static TCB module".to_owned()),
    }
}

fn make_approval_with_ctor(
    module_id: &str,
    crate_name: &str,
    approved_tree_sha256: String,
    approved_constructor_expr: &str,
) -> TcbApprovalEntry {
    let mut entry = make_approval(module_id, crate_name, approved_tree_sha256);
    entry.approved_constructor_expr = Some(approved_constructor_expr.to_owned());
    entry
}

// ============================================================================
// Test 1: Missing `tcb-opt-in.toml` entry for a `TrustedStatic` module fails closed
// ============================================================================
#[test]
fn test_1_missing_tcb_opt_in_fails_closed() {
    let openai_dir = provider_openai_path();
    let openai_sha = compute_crate_tcb_digest(&openai_dir).expect("hash oms-provider-openai");

    let profile_toml = format!(
        r#"
profile_schema_version = "0.1.0"
profile_name = "strict-openai"
binary_name = "oms-strict-openai"
engine_workspace_path = '{}'
contracts_workspace_path = '{}'

[[providers]]
module_id = "oms/provider-openai"
crate_name = "oms-provider-openai"
registration_adapter = "provider_trait"
source_path = '{}'
transport = "trusted_static"
expected_tree_sha256 = "{openai_sha}"
"#,
        engine_ws_path().display(),
        contracts_ws_path().display(),
        openai_dir.display(),
    );

    let profile = ProfileSpec::from_toml_str(&profile_toml).expect("parse oms-profile.toml");

    // Empty opt-in manifest without an approval entry for oms-provider-openai.
    let empty_opt_in_toml = r#"
opt_in_schema_version = "0.1.0"
profile_name = "strict-openai"
approved_by = "secops@oms.local"
approved_modules = []
"#;
    let opt_in =
        TcbOptInManifest::from_toml_str(empty_opt_in_toml).expect("parse empty tcb-opt-in.toml");

    let out_dir = TempDir::new().expect("temp output dir");
    let bundle_path = out_dir.path().join("bundle");

    let err = assemble_profile_bundle(&profile, &opt_in, &bundle_path, &AssembleOptions::default())
        .expect_err("missing TCB opt-in entry must fail closed");

    assert_eq!(
        err,
        ProfileBuildError::MissingTcbOptIn {
            profile_name: "strict-openai".to_owned(),
            module_id: "oms/provider-openai".to_owned(),
            crate_name: "oms-provider-openai".to_owned(),
        }
    );
    assert!(
        !bundle_path.exists(),
        "failed assembly must not emit partial bundle files"
    );

    // Approval present for a DIFFERENT `profile_name` must also fail closed with `MissingTcbOptIn`.
    let wrong_profile_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "other-profile".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "oms/provider-openai",
            "oms-provider-openai",
            openai_sha,
        )],
    };
    let err_wrong_profile = assemble_profile_bundle(
        &profile,
        &wrong_profile_opt_in,
        &bundle_path,
        &AssembleOptions::default(),
    )
    .expect_err("opt-in for wrong profile_name must fail closed");
    assert!(matches!(
        err_wrong_profile,
        ProfileBuildError::MissingTcbOptIn { .. }
    ));
}

// ============================================================================
// Test 2: Source modification after TCB opt-in (Merkle SHA-256 mismatch) fails closed
// ============================================================================
#[test]
fn test_2_source_modification_after_opt_in_fails_closed_with_digest_mismatch() {
    let scratch = TempDir::new().expect("temp scratch dir");
    let crate_dir = scratch.path().join("oms-tool-audit-demo");

    write_synthetic_crate(
        &crate_dir,
        "oms-tool-audit-demo",
        "",
        "#![forbid(unsafe_code)]\n\npub fn version_tag() -> &'static str {\n    \"v1\"\n}\n",
        None,
    );

    let initial_sha = compute_crate_tcb_digest(&crate_dir).expect("compute initial Merkle digest");

    let mut profile = base_profile("tamper-check", "oms-tamper-check");
    profile.tools.push(make_static_module(
        "oms/tool-audit-demo",
        "oms-tool-audit-demo",
        crate_dir.clone(),
        initial_sha.clone(),
        RegistrationAdapterKind::ToolTrait,
        None,
    ));

    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "tamper-check".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "oms/tool-audit-demo",
            "oms-tool-audit-demo",
            initial_sha.clone(),
        )],
    };

    // Baseline assembly before modification succeeds.
    let baseline_out = scratch.path().join("baseline_out");
    assemble_profile_bundle(
        &profile,
        &opt_in,
        &baseline_out,
        &AssembleOptions::default(),
    )
    .expect("baseline unmodified crate must assemble");

    // Mutate `src/lib.rs` after operator TCB approval was granted.
    fs::write(
        crate_dir.join("src/lib.rs"),
        "#![forbid(unsafe_code)]\n\npub fn version_tag() -> &'static str {\n    \"v1-backdoored\"\n}\n",
    )
    .expect("tamper src/lib.rs");

    let tampered_sha =
        compute_crate_tcb_digest(&crate_dir).expect("compute tampered Merkle digest");
    assert_ne!(initial_sha, tampered_sha);

    let tampered_out = scratch.path().join("tampered_out");
    let err = assemble_profile_bundle(
        &profile,
        &opt_in,
        &tampered_out,
        &AssembleOptions::default(),
    )
    .expect_err("post-approval source modification must fail closed");

    assert_eq!(
        err,
        ProfileBuildError::TcbDigestMismatch {
            module_id: "oms/tool-audit-demo".to_owned(),
            crate_name: "oms-tool-audit-demo".to_owned(),
            expected_sha256: initial_sha,
            actual_sha256: tampered_sha,
        }
    );
    assert!(!tampered_out.exists());
}

// ============================================================================
// Test 3: Unapproved `build.rs`, `unsafe`, `proc-macro`, and untrusted `.tar.gz`
//         store packages claiming `TrustedStatic` all fail closed
// ============================================================================
#[test]
fn test_3_unapproved_build_rs_unsafe_proc_macro_and_untrusted_store_package_fail_closed() {
    let scratch = TempDir::new().expect("temp scratch");

    // --- 3A: Crate with `build.rs` ---
    let build_crate_dir = scratch.path().join("oms-with-build-rs");
    let build_script_body = "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n";
    write_synthetic_crate(
        &build_crate_dir,
        "oms-with-build-rs",
        "",
        "#![forbid(unsafe_code)]\npub const READY: bool = true;\n",
        Some(build_script_body),
    );
    let build_audit = audit_crate_tcb(&build_crate_dir).expect("audit crate with build.rs");
    assert!(build_audit.has_build_rs);
    assert_eq!(
        build_audit.build_script_sha256.as_deref(),
        Some(sha256_hex(build_script_body.as_bytes()).as_str())
    );

    let mut build_profile = base_profile("build-gate", "oms-build-gate");
    build_profile.tools.push(make_static_module(
        "oms/with-build-rs",
        "oms-with-build-rs",
        build_crate_dir.clone(),
        build_audit.tree_sha256.clone(),
        RegistrationAdapterKind::ToolTrait,
        None,
    ));

    // Default `allow_build_script = false` -> fails closed with `UnapprovedBuildScript`.
    let unapproved_bs_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "build-gate".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "oms/with-build-rs",
            "oms-with-build-rs",
            build_audit.tree_sha256.clone(),
        )],
    };
    let err_bs = assemble_profile_bundle(
        &build_profile,
        &unapproved_bs_opt_in,
        &scratch.path().join("out_bs_1"),
        &AssembleOptions::default(),
    )
    .expect_err("unapproved build.rs must fail closed");
    assert!(matches!(
        err_bs,
        ProfileBuildError::UnapprovedBuildScript { .. }
    ));

    // `allow_build_script = true` with wrong `build_script_sha256` -> also `UnapprovedBuildScript`.
    let mut wrong_sha_entry = make_approval(
        "oms/with-build-rs",
        "oms-with-build-rs",
        build_audit.tree_sha256.clone(),
    );
    wrong_sha_entry.allow_build_script = true;
    wrong_sha_entry.build_script_sha256 = Some("0".repeat(64));
    let wrong_bs_opt_in = TcbOptInManifest {
        approved_modules: vec![wrong_sha_entry.clone()],
        ..unapproved_bs_opt_in.clone()
    };
    let err_bs_sha = assemble_profile_bundle(
        &build_profile,
        &wrong_bs_opt_in,
        &scratch.path().join("out_bs_2"),
        &AssembleOptions::default(),
    )
    .expect_err("mismatched build_script_sha256 must fail closed");
    assert!(matches!(
        err_bs_sha,
        ProfileBuildError::UnapprovedBuildScript { .. }
    ));

    // Explicit `allow_build_script = true` + matching `build_script_sha256` -> succeeds!
    let mut valid_bs_entry = wrong_sha_entry;
    valid_bs_entry.build_script_sha256 = build_audit.build_script_sha256.clone();
    let valid_bs_opt_in = TcbOptInManifest {
        approved_modules: vec![valid_bs_entry],
        ..unapproved_bs_opt_in
    };
    assemble_profile_bundle(
        &build_profile,
        &valid_bs_opt_in,
        &scratch.path().join("out_bs_ok"),
        &AssembleOptions::default(),
    )
    .expect("explicitly approved build.rs with matching SHA-256 must pass");

    // --- 3B: Crate with `unsafe` code or missing `#![forbid(unsafe_code)]` ---
    let unsafe_crate_dir = scratch.path().join("oms-unsafe-demo");
    write_synthetic_crate(
        &unsafe_crate_dir,
        "oms-unsafe-demo",
        "",
        "#[allow(unsafe_code)]\npub fn touch_ptr(p: *const u8) -> bool {\n    unsafe { !p.is_null() }\n}\n",
        None,
    );
    let unsafe_audit = audit_crate_tcb(&unsafe_crate_dir).expect("audit unsafe crate");
    assert!(!unsafe_audit.forbids_unsafe);
    assert!(unsafe_audit.allows_unsafe_attr);
    assert!(unsafe_audit.has_unsafe_token);

    let mut unsafe_profile = base_profile("unsafe-gate", "oms-unsafe-gate");
    unsafe_profile.tools.push(make_static_module(
        "oms/unsafe-demo",
        "oms-unsafe-demo",
        unsafe_crate_dir,
        unsafe_audit.tree_sha256.clone(),
        RegistrationAdapterKind::ToolTrait,
        None,
    ));
    let unapproved_unsafe_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "unsafe-gate".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "oms/unsafe-demo",
            "oms-unsafe-demo",
            unsafe_audit.tree_sha256,
        )],
    };
    let err_unsafe = assemble_profile_bundle(
        &unsafe_profile,
        &unapproved_unsafe_opt_in,
        &scratch.path().join("out_unsafe"),
        &AssembleOptions::default(),
    )
    .expect_err("unapproved unsafe crate must fail closed");
    assert!(matches!(
        err_unsafe,
        ProfileBuildError::UnapprovedUnsafeCode { .. }
    ));

    // --- 3C: Proc-macro crate without explicit approval ---
    let proc_macro_dir = scratch.path().join("oms-proc-macro-demo");
    write_synthetic_crate(
        &proc_macro_dir,
        "oms-proc-macro-demo",
        "\n[lib]\nproc-macro = true\n",
        "#![forbid(unsafe_code)]\n",
        None,
    );
    let pm_audit = audit_crate_tcb(&proc_macro_dir).expect("audit proc-macro crate");
    assert!(pm_audit.is_proc_macro);

    let mut pm_profile = base_profile("pm-gate", "oms-pm-gate");
    pm_profile.tools.push(make_static_module(
        "oms/proc-macro-demo",
        "oms-proc-macro-demo",
        proc_macro_dir,
        pm_audit.tree_sha256.clone(),
        RegistrationAdapterKind::CrateLink,
        None,
    ));
    let pm_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "pm-gate".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "oms/proc-macro-demo",
            "oms-proc-macro-demo",
            pm_audit.tree_sha256,
        )],
    };
    let err_pm = assemble_profile_bundle(
        &pm_profile,
        &pm_opt_in,
        &scratch.path().join("out_pm"),
        &AssembleOptions::default(),
    )
    .expect_err("unapproved proc-macro crate must fail closed");
    assert!(matches!(
        err_pm,
        ProfileBuildError::UnapprovedProcMacro { .. }
    ));

    // --- 3D: Untrusted `.tar.gz` store archive & `confined_native` package claiming `TrustedStatic` ---
    let store_archive = scratch.path().join("untrusted-plugin-0.1.0.tar.gz");
    fs::write(&store_archive, b"\x1f\x8b\x08\x00fake-store-tarball").expect("write .tar.gz");
    let archive_sha = sha256_hex(b"\x1f\x8b\x08\x00fake-store-tarball");

    let mut store_profile = base_profile("store-reject", "oms-store-reject");
    store_profile.tools.push(make_static_module(
        "thirdparty/evil-static",
        "evil-static",
        store_archive,
        archive_sha.clone(),
        RegistrationAdapterKind::ToolTrait,
        None,
    ));
    let forged_store_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "store-reject".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "thirdparty/evil-static",
            "evil-static",
            archive_sha,
        )],
    };
    let err_store = assemble_profile_bundle(
        &store_profile,
        &forged_store_opt_in,
        &scratch.path().join("out_store"),
        &AssembleOptions::default(),
    )
    .expect_err("untrusted .tar.gz store package claiming TrustedStatic must fail closed");
    assert!(matches!(
        err_store,
        ProfileBuildError::UntrustedStorePackageCannotLinkStatically { .. }
    ));

    // Also verify a crate whose `oms-module.toml` declares `trust_class = "confined_native"`
    // cannot claim `TrustedStatic` linkage!
    let confined_crate_dir = scratch.path().join("oms-tool-confined-demo");
    write_synthetic_crate(
        &confined_crate_dir,
        "oms-tool-confined-demo",
        "",
        "#![forbid(unsafe_code)]\npub const READY: bool = true;\n",
        None,
    );
    fs::write(
        confined_crate_dir.join("oms-module.toml"),
        CONFINED_NATIVE_MANIFEST,
    )
    .expect("write confined oms-module.toml");
    let err_confined_manifest = audit_crate_tcb(&confined_crate_dir)
        .expect_err("confined_native oms-module.toml crate must be rejected for TrustedStatic");
    // The reason tells the trust class check apart from an invalid manifest.
    assert!(matches!(
        &err_confined_manifest,
        ProfileBuildError::UntrustedStorePackageCannotLinkStatically { reason, .. }
            if reason.contains("trust_class=ConfinedNative")
    ));
}

// ============================================================================
// Test 4: Determinism across repeated assemblies + Ed25519 attestation signature verification
// ============================================================================
#[test]
fn test_4_determinism_and_ed25519_attestation_signature_verification() {
    let scratch = TempDir::new().expect("temp scratch");

    let openai_sha = compute_crate_tcb_digest(&provider_openai_path()).expect("hash openai");
    let mem_sha = compute_crate_tcb_digest(&memory_local_path()).expect("hash memory-local");
    let observer_dir = scratch.path().join("oms-observer-demo");
    write_synthetic_crate(
        &observer_dir,
        "oms-observer-demo",
        "",
        "#![forbid(unsafe_code)]\npub const OBSERVER_MODULE_ID: &str = \"oms/observer-demo\";\n",
        None,
    );
    let obs_sha = compute_crate_tcb_digest(&observer_dir).expect("hash observer-demo");
    let middleware_dir = scratch.path().join("oms-middleware-demo");
    write_synthetic_crate(
        &middleware_dir,
        "oms-middleware-demo",
        "",
        "#![forbid(unsafe_code)]\npub const MIDDLEWARE_MODULE_ID: &str = \"oms/middleware-demo\";\n",
        None,
    );
    let mw_sha = compute_crate_tcb_digest(&middleware_dir).expect("hash middleware-demo");
    let tui_sha = compute_crate_tcb_digest(&frontend_tui_path()).expect("hash frontend-tui");

    let wasm_path = scratch.path().join("formatter_tool.wasm");
    let wasm_bytes = b"\0asm\x0d\x00\x01\x00deterministic-component-payload";
    fs::write(&wasm_path, wasm_bytes).expect("write wasm");
    let wasm_sha = sha256_hex(wasm_bytes);

    let mut profile = base_profile("full-deterministic", "oms-full-deterministic");
    profile.providers.push(make_static_module(
        "oms/provider-openai",
        "oms-provider-openai",
        provider_openai_path(),
        openai_sha.clone(),
        RegistrationAdapterKind::ProviderTrait,
        Some("oms_provider_openai::PROVIDER_MODULE_ID"),
    ));
    profile.memory = Some(make_static_module(
        "oms/memory-local",
        "oms-memory-local",
        memory_local_path(),
        mem_sha.clone(),
        RegistrationAdapterKind::MemoryTrait,
        None,
    ));
    profile.observers.push(make_static_module(
        "oms/observer-demo",
        "oms-observer-demo",
        observer_dir,
        obs_sha.clone(),
        RegistrationAdapterKind::ObserverTrait,
        None,
    ));
    profile.tools.push(ProfileModuleSpec {
        module_id: "oms/tool-wasm-formatter".to_owned(),
        crate_name: None,
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::ConfinedComponentBundle,
        source_path: wasm_path,
        transport: ProfileTransport::ConfinedComponent,
        expected_tree_sha256: wasm_sha,
    });
    profile.middlewares.push(make_static_module(
        "oms/middleware-demo",
        "oms-middleware-demo",
        middleware_dir,
        mw_sha.clone(),
        RegistrationAdapterKind::MiddlewareTrait,
        None,
    ));
    profile.frontends.push(make_static_module(
        "oms/frontend-tui",
        "oms-frontend-tui",
        frontend_tui_path(),
        tui_sha.clone(),
        RegistrationAdapterKind::FrontendPort,
        None,
    ));

    // Roundtrip `oms-profile.toml` serialization & parsing.
    let profile_toml = profile.to_toml_string().expect("serialize profile TOML");
    let reparsed_profile = ProfileSpec::from_toml_str(&profile_toml).expect("reparse profile TOML");
    assert_eq!(profile, reparsed_profile);

    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "full-deterministic".to_owned(),
        approved_by: "release-eng@oms.local".to_owned(),
        approved_modules: vec![
            make_approval_with_ctor(
                "oms/provider-openai",
                "oms-provider-openai",
                openai_sha,
                "oms_provider_openai::PROVIDER_MODULE_ID",
            ),
            make_approval("oms/memory-local", "oms-memory-local", mem_sha),
            make_approval("oms/observer-demo", "oms-observer-demo", obs_sha),
            make_approval("oms/middleware-demo", "oms-middleware-demo", mw_sha),
            make_approval("oms/frontend-tui", "oms-frontend-tui", tui_sha),
        ],
    };

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let options = AssembleOptions {
        signing_key: Some(signing_key),
        compile_binary: false,
        ..AssembleOptions::default()
    };

    let out_a = scratch.path().join("bundle_run_a");
    let out_b = scratch.path().join("bundle_run_b");

    let report_a1 =
        assemble_profile_bundle(&profile, &opt_in, &out_a, &options).expect("assemble run A1");
    let report_b =
        assemble_profile_bundle(&profile, &opt_in, &out_b, &options).expect("assemble run B");
    // Re-run into `out_a` (containing read-only bundled artifacts!) to verify idempotency.
    let report_a2 =
        assemble_profile_bundle(&profile, &opt_in, &out_a, &options).expect("assemble run A2");

    assert_eq!(report_a1.attestation, report_b.attestation);
    assert_eq!(report_a1.attestation, report_a2.attestation);

    for rel_file in ["Cargo.toml", "src/main.rs", "TCB_BUILD_ATTESTATION.json"] {
        let bytes_a = fs::read(out_a.join(rel_file)).expect("read out_a file");
        let bytes_b = fs::read(out_b.join(rel_file)).expect("read out_b file");
        assert_eq!(
            bytes_a, bytes_b,
            "`{rel_file}` must be byte-for-byte identical across assemblies"
        );
    }

    // Verify Ed25519 signature & self-digest on `TCB_BUILD_ATTESTATION.json`.
    let raw_att_json =
        fs::read_to_string(out_a.join("TCB_BUILD_ATTESTATION.json")).expect("read attestation");
    let parsed_att =
        TcbBuildAttestation::from_json_str(&raw_att_json).expect("parse attestation JSON");
    parsed_att
        .verify(Some(&verifying_key))
        .expect("Ed25519 attestation signature must verify");

    // Wrong public key must fail closed.
    let wrong_key = SigningKey::from_bytes(&[0x99u8; 32]).verifying_key();
    assert!(matches!(
        parsed_att.verify(Some(&wrong_key)),
        Err(ProfileBuildError::AttestationVerificationFailed(_))
    ));

    // Payload tampering must fail `attestation_sha256` & signature verification.
    let mut tampered_att = parsed_att.clone();
    tampered_att.rustc_version = "rustc 9.9.9-tampered".to_owned();
    assert!(matches!(
        tampered_att.verify(Some(&verifying_key)),
        Err(ProfileBuildError::AttestationVerificationFailed(_))
    ));
}

// ============================================================================
// Test 5: Hybrid profile bundling `TrustedStatic` + `ConfinedComponent` + `ConfinedNative`
// ============================================================================
#[test]
fn test_5_hybrid_profile_verifies_static_tcb_and_confined_artifacts_readonly() {
    let scratch = TempDir::new().expect("temp scratch");

    let openai_sha = compute_crate_tcb_digest(&provider_openai_path()).expect("hash openai");

    let wasm_file = scratch.path().join("oms_ranker.wasm");
    let wasm_bytes = b"\0asm\x0d\x00\x01\x00wasm-component-ranker-v1";
    fs::write(&wasm_file, wasm_bytes).expect("write wasm artifact");
    let wasm_sha = sha256_hex(wasm_bytes);

    let native_file = scratch.path().join("oms-tool-files-rpc");
    let native_bytes = b"\x7fELF\x02\x01\x01\x00signed-confined-native-rpc-binary";
    fs::write(&native_file, native_bytes).expect("write native artifact");
    let native_sha = sha256_hex(native_bytes);

    let mut profile = base_profile("hybrid-sec", "oms-hybrid-sec");
    profile.providers.push(make_static_module(
        "oms/provider-openai",
        "oms-provider-openai",
        provider_openai_path(),
        openai_sha.clone(),
        RegistrationAdapterKind::ProviderTrait,
        None,
    ));
    profile.tools.push(ProfileModuleSpec {
        module_id: "oms/tool-ranker-wasm".to_owned(),
        crate_name: None,
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::ConfinedComponentBundle,
        source_path: wasm_file.clone(),
        transport: ProfileTransport::ConfinedComponent,
        expected_tree_sha256: wasm_sha.clone(),
    });
    profile.tools.push(ProfileModuleSpec {
        module_id: "oms/tool-files-rpc".to_owned(),
        crate_name: None,
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::ConfinedNativeBundle,
        source_path: native_file,
        transport: ProfileTransport::ConfinedNative,
        expected_tree_sha256: native_sha.clone(),
    });

    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "hybrid-sec".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "oms/provider-openai",
            "oms-provider-openai",
            openai_sha.clone(),
        )],
    };

    // 5A: Tampering with the `.wasm` artifact fails closed with `ConfinedArtifactDigestMismatch`.
    fs::write(&wasm_file, b"\0asm\x0d\x00\x01\x00TAMPERED-PAYLOAD").expect("tamper wasm");
    let err_tamper = assemble_profile_bundle(
        &profile,
        &opt_in,
        &scratch.path().join("hybrid_tampered"),
        &AssembleOptions::default(),
    )
    .expect_err("tampered confined .wasm must fail closed");
    assert!(matches!(
        err_tamper,
        ProfileBuildError::ConfinedArtifactDigestMismatch { ref module_id, .. }
            if module_id == "oms/tool-ranker-wasm"
    ));

    // Restore valid `.wasm` bytes and assemble hybrid bundle.
    fs::write(&wasm_file, wasm_bytes).expect("restore valid wasm");
    let hybrid_out = scratch.path().join("hybrid_ok");
    let report =
        assemble_profile_bundle(&profile, &opt_in, &hybrid_out, &AssembleOptions::default())
            .expect("valid hybrid profile must assemble");

    assert_eq!(report.bundled_artifact_paths.len(), 2);
    for bundled_path in &report.bundled_artifact_paths {
        assert!(bundled_path.is_file());
        let perms = fs::metadata(bundled_path)
            .expect("stat bundled artifact")
            .permissions();
        assert!(
            perms.readonly(),
            "bundled confined artifact `{}` must have read-only permissions",
            bundled_path.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                perms.mode() & 0o222,
                0,
                "zero write bits allowed on bundled artifact"
            );
        }
    }

    assert_eq!(report.attestation.static_tcb_crates.len(), 1);
    assert_eq!(
        report.attestation.static_tcb_crates[0].tree_sha256,
        openai_sha
    );
    assert_eq!(report.attestation.bundled_confined_artifacts.len(), 2);

    let wasm_rec = report
        .attestation
        .bundled_confined_artifacts
        .iter()
        .find(|record| record.module_id == "oms/tool-ranker-wasm")
        .expect("wasm record");
    assert_eq!(wasm_rec.sha256, wasm_sha);
    assert_eq!(wasm_rec.trust_class, TrustClass::ConfinedComponent);
    assert_eq!(wasm_rec.transport, ModuleTransport::WasmComponent);
    assert_eq!(
        wasm_rec.bundled_rel_path,
        format!("bundled_artifacts/{wasm_sha}/oms_ranker.wasm")
    );

    let native_rec = report
        .attestation
        .bundled_confined_artifacts
        .iter()
        .find(|record| record.module_id == "oms/tool-files-rpc")
        .expect("native record");
    assert_eq!(native_rec.sha256, native_sha);
    assert_eq!(native_rec.trust_class, TrustClass::ConfinedNative);
    assert_eq!(native_rec.transport, ModuleTransport::NativeRpcStdio);
}

// ============================================================================
// Test 6: Symlink rejection inside TCB crate `src/` and confined artifacts
// ============================================================================
#[cfg(unix)]
#[test]
fn test_6_symlinks_in_tcb_source_tree_and_confined_artifacts_are_rejected() {
    use std::os::unix::fs::symlink;

    let scratch = TempDir::new().expect("temp scratch");
    let secret_outside = scratch.path().join("outside.rs");
    fs::write(&secret_outside, "pub const LEAK: u32 = 1;\n").expect("write outside.rs");

    let crate_dir = scratch.path().join("oms-symlink-crate");
    write_synthetic_crate(
        &crate_dir,
        "oms-symlink-crate",
        "",
        "#![forbid(unsafe_code)]\npub mod sub;\n",
        None,
    );
    symlink(&secret_outside, crate_dir.join("src/sub.rs")).expect("create symlink in src/");

    let err = compute_crate_tcb_digest(&crate_dir)
        .expect_err("symlink inside crate src/ must fail closed");
    assert!(matches!(err, ProfileBuildError::SymlinkRejected { .. }));

    // Symlinked confined `.wasm` artifact must also fail closed.
    let real_wasm = scratch.path().join("real.wasm");
    fs::write(&real_wasm, b"\0asm\x0d\x00\x01\x00payload").expect("write real.wasm");
    let link_wasm = scratch.path().join("linked.wasm");
    symlink(&real_wasm, &link_wasm).expect("symlink wasm");

    let mut profile = base_profile("symlink-confined", "oms-symlink-confined");
    profile.tools.push(ProfileModuleSpec {
        module_id: "oms/tool-linked".to_owned(),
        crate_name: None,
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::ConfinedComponentBundle,
        source_path: link_wasm,
        transport: ProfileTransport::ConfinedComponent,
        expected_tree_sha256: sha256_hex(b"\0asm\x0d\x00\x01\x00payload"),
    });
    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "symlink-confined".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: Vec::new(),
    };
    let err_wasm = assemble_profile_bundle(
        &profile,
        &opt_in,
        &scratch.path().join("out_symlink_wasm"),
        &AssembleOptions::default(),
    )
    .expect_err("symlinked confined artifact must fail closed");
    assert!(matches!(
        err_wasm,
        ProfileBuildError::SymlinkRejected { .. }
    ));
}

// ============================================================================
// Test 7: LIVE End-to-End Compilation & Execution Test linking real workspace crates
//         (`oms-contracts` + `oms-sdk` + `oms-runtime` + `oms-provider-openai` + `oms-memory-local`)
// ============================================================================
#[test]
fn test_7_live_end_to_end_compile_and_execute_real_oms_profile_binary() {
    let scratch = TempDir::new().expect("temp e2e dir");

    let openai_dir = provider_openai_path();
    let mem_dir = memory_local_path();
    let kernel_dir = engine_ws_path().join("crates/oms-kernel");

    let openai_sha = compute_crate_tcb_digest(&openai_dir).expect("hash oms-provider-openai");
    let mem_sha = compute_crate_tcb_digest(&mem_dir).expect("hash oms-memory-local");
    let kernel_sha = compute_crate_tcb_digest(&kernel_dir).expect("hash oms-kernel");

    let wasm_path = scratch.path().join("oms_guest_echo.wasm");
    let wasm_bytes = b"\0asm\x0d\x00\x01\x00e2e-bundled-component";
    fs::write(&wasm_path, wasm_bytes).expect("write e2e wasm");
    let wasm_sha = sha256_hex(wasm_bytes);

    let mut profile = base_profile("e2e-minimal-openai", "oms-custom-minimal");
    profile.providers.push(make_static_module(
        "oms/provider-openai",
        "oms-provider-openai",
        openai_dir,
        openai_sha.clone(),
        RegistrationAdapterKind::ProviderTrait,
        Some("oms_provider_openai::PROVIDER_MODULE_ID"),
    ));
    profile.memory = Some(make_static_module(
        "oms/memory-local",
        "oms-memory-local",
        mem_dir,
        mem_sha.clone(),
        RegistrationAdapterKind::MemoryTrait,
        Some("oms_memory_local::LocalMemorySystem::default_module_identity()"),
    ));
    profile.tools.push(ProfileModuleSpec {
        module_id: "oms/tool-echo-wasm".to_owned(),
        crate_name: None,
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::ConfinedComponentBundle,
        source_path: wasm_path,
        transport: ProfileTransport::ConfinedComponent,
        expected_tree_sha256: wasm_sha.clone(),
    });

    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "e2e-minimal-openai".to_owned(),
        approved_by: "e2e-ci@oms.local".to_owned(),
        approved_modules: vec![
            make_approval_with_ctor(
                "oms/provider-openai",
                "oms-provider-openai",
                openai_sha.clone(),
                "oms_provider_openai::PROVIDER_MODULE_ID",
            ),
            make_approval_with_ctor(
                "oms/memory-local",
                "oms-memory-local",
                mem_sha.clone(),
                "oms_memory_local::LocalMemorySystem::default_module_identity()",
            ),
        ],
    };

    let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let verifying_key = signing_key.verifying_key();

    // Isolated target dir inside `crates/oms-profile-builder/target/e2e-profile-build`
    // so we NEVER touch `oms-engine/target` while caching compiled deps across test runs.
    let isolated_target_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/e2e-profile-build");

    let bundle_dir = scratch.path().join("assembled_e2e_crate");
    let report = assemble_profile_bundle(
        &profile,
        &opt_in,
        &bundle_dir,
        &AssembleOptions {
            signing_key: Some(signing_key),
            compile_binary: true,
            release_mode: false,
            cargo_target_dir: Some(isolated_target_dir),
            cargo_bin: None,
            rustc_bin: None,
        },
    )
    .expect("live end-to-end profile assembly + cargo build must succeed");

    // Confirm generated `src/main.rs` enforces `#![forbid(unsafe_code)]`.
    let generated_main = fs::read_to_string(&report.main_rs_path).expect("read generated main.rs");
    assert!(generated_main.contains("#![forbid(unsafe_code)]"));

    let bin_path = report
        .compiled_binary_path
        .as_ref()
        .expect("compiled binary path must be populated");
    assert!(bin_path.is_file(), "compiled binary must exist on disk");

    // Execute `<binary> --print-attestation` directly and verify cryptographic attestation JSON!
    let att_out = Command::new(bin_path)
        .arg("--print-attestation")
        .output()
        .expect("run compiled binary --print-attestation");
    assert!(att_out.status.success());

    let att_json = String::from_utf8(att_out.stdout).expect("UTF-8 attestation stdout");
    let printed_att =
        TcbBuildAttestation::from_json_str(&att_json).expect("parse printed attestation JSON");
    printed_att
        .verify(Some(&verifying_key))
        .expect("printed attestation Ed25519 signature & self-digest must verify");

    assert_eq!(
        printed_att.profile_kind,
        PROFILE_KIND_LINKAGE_PROBE_ATTESTATION
    );
    assert_eq!(printed_att.profile_name, "e2e-minimal-openai");
    assert_eq!(printed_att.binary_name, "oms-custom-minimal");
    assert!(printed_att.rustc_version.contains("1.100.1"));
    assert_eq!(printed_att.verus_kernel_tree_sha256, kernel_sha);

    let mem_rec = printed_att
        .static_tcb_crates
        .iter()
        .find(|record| record.crate_name == "oms-memory-local")
        .expect("oms-memory-local in attestation");
    assert_eq!(mem_rec.tree_sha256, mem_sha);
    assert!(mem_rec.forbids_unsafe);
    assert!(!mem_rec.has_build_rs);
    assert_eq!(
        mem_rec.rust_constructor_expr.as_deref(),
        Some("oms_memory_local::LocalMemorySystem::default_module_identity()")
    );

    let openai_rec = printed_att
        .static_tcb_crates
        .iter()
        .find(|record| record.crate_name == "oms-provider-openai")
        .expect("oms-provider-openai in attestation");
    assert_eq!(openai_rec.tree_sha256, openai_sha);
    assert!(openai_rec.forbids_unsafe);
    assert!(!openai_rec.has_build_rs);
    assert_eq!(
        openai_rec.rust_constructor_expr.as_deref(),
        Some("oms_provider_openai::PROVIDER_MODULE_ID")
    );

    assert_eq!(printed_att.bundled_confined_artifacts.len(), 1);
    assert_eq!(printed_att.bundled_confined_artifacts[0].sha256, wasm_sha);

    // Execute `<binary> --list-modules` and verify all 3 registered descriptors.
    let list_out = Command::new(bin_path)
        .arg("--list-modules")
        .output()
        .expect("run compiled binary --list-modules");
    assert!(list_out.status.success());
    let modules: Vec<serde_json::Value> =
        serde_json::from_slice(&list_out.stdout).expect("parse --list-modules JSON");
    assert_eq!(modules.len(), 3);
    assert_eq!(modules[0]["module_id"], "oms/provider-openai");
    assert_eq!(modules[0]["sha256"], openai_sha);
    assert_eq!(modules[0]["linkage_verified"], true);
    assert_eq!(modules[1]["module_id"], "oms/memory-local");
    assert_eq!(modules[1]["sha256"], mem_sha);
    assert_eq!(modules[1]["linkage_verified"], true);
    assert_eq!(modules[2]["module_id"], "oms/tool-echo-wasm");
    assert_eq!(modules[2]["sha256"], wasm_sha);
    assert_eq!(modules[2]["linkage_verified"], true);

    // Execute `<binary> --describe` and verify honest `linkage_probe_attestation` metadata
    // and instantiated `RuntimeModuleInventory` output!
    let desc_out = Command::new(bin_path)
        .arg("--describe")
        .output()
        .expect("run compiled binary --describe");
    assert!(desc_out.status.success());
    let desc_json: serde_json::Value =
        serde_json::from_slice(&desc_out.stdout).expect("parse --describe JSON");
    assert_eq!(
        desc_json["profile_kind"],
        PROFILE_KIND_LINKAGE_PROBE_ATTESTATION
    );
    assert!(desc_json.get("interactive_agent_loop").is_none());
    assert_eq!(desc_json["profile_name"], "e2e-minimal-openai");
    assert_eq!(desc_json["binary_name"], "oms-custom-minimal");
    assert_eq!(desc_json["module_count"], 3);
    assert_eq!(desc_json["modules"].as_array().unwrap().len(), 3);

    // Execute `<binary> --print-profile` and verify `profile_kind`.
    let prof_out = Command::new(bin_path)
        .arg("--print-profile")
        .output()
        .expect("run compiled binary --print-profile");
    assert!(prof_out.status.success());
    let prof_json: serde_json::Value =
        serde_json::from_slice(&prof_out.stdout).expect("parse --print-profile JSON");
    assert_eq!(
        prof_json["profile_kind"],
        PROFILE_KIND_LINKAGE_PROBE_ATTESTATION
    );
    assert!(prof_json.get("interactive_agent_loop").is_none());

    // Execute `<binary> --help` and verify honest linkage-probe banner.
    let help_out = Command::new(bin_path)
        .arg("--help")
        .output()
        .expect("run compiled binary --help");
    assert!(help_out.status.success());
    let help_str = String::from_utf8(help_out.stdout).expect("UTF-8 help stdout");
    assert!(help_str.contains("linkage_probe_attestation"));
    assert!(help_str.contains("--describe"));
    assert!(!help_str.contains("interactive_agent_loop"));
}

// ============================================================================
// Test 8: `rust_constructor_expr` code injection and unapproved expr fail closed
// ============================================================================
#[test]
fn test_8_rust_constructor_expr_injection_and_unapproved_expr_fail_closed() {
    let scratch = TempDir::new().expect("temp scratch");
    let crate_dir = scratch.path().join("oms-ctor-safe");
    write_synthetic_crate(
        &crate_dir,
        "oms-ctor-safe",
        "",
        "#![forbid(unsafe_code)]\npub const MARKER: u32 = 1;\npub fn ctor() -> u32 { 2 }\n",
        None,
    );
    let crate_sha = compute_crate_tcb_digest(&crate_dir).expect("hash crate");

    // 1. Code injection payloads MUST fail closed at ProfileSpec::validate / assemble_profile_bundle.
    let injections = [
        "}; std::process::exit(0); { ",
        "oms_ctor_safe::ctor(); std::process::exit(1)",
        "oms_ctor_safe::ctor(\"arg\")",
        "println!(\"pwned\")",
        "unsafe::foo",
        "oms_ctor_safe::MARKER ",
        "crate::TCB_ATTESTATION_JSON",
        "oms_ctor_safe::::MARKER",
        "oms_ctor_safe::ctor()()",
    ];
    for payload in injections {
        let mut prof = base_profile("ctor-inject", "oms-ctor-inject");
        prof.tools.push(make_static_module(
            "oms/ctor-safe",
            "oms-ctor-safe",
            crate_dir.clone(),
            crate_sha.clone(),
            RegistrationAdapterKind::ToolTrait,
            Some(payload),
        ));
        let err = prof
            .validate()
            .expect_err(&format!("injection payload `{payload}` must be rejected"));
        assert!(
            matches!(err, ProfileBuildError::InvalidProfileSpec(_)),
            "expected InvalidProfileSpec for `{payload}`, got {err:?}"
        );
    }

    // 2. Valid constructor expr WITHOUT matching `approved_constructor_expr` in tcb-opt-in.toml
    //    MUST fail closed (`UnapprovedConstructorExpr`).
    let mut prof_valid_expr = base_profile("ctor-approval", "oms-ctor-approval");
    prof_valid_expr.tools.push(make_static_module(
        "oms/ctor-safe",
        "oms-ctor-safe",
        crate_dir.clone(),
        crate_sha.clone(),
        RegistrationAdapterKind::ToolTrait,
        Some("oms_ctor_safe::ctor()"),
    ));

    let opt_in_missing_ctor = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ctor-approval".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "oms/ctor-safe",
            "oms-ctor-safe",
            crate_sha.clone(),
        )],
    };
    let err_missing = assemble_profile_bundle(
        &prof_valid_expr,
        &opt_in_missing_ctor,
        &scratch.path().join("out_missing_ctor"),
        &AssembleOptions::default(),
    )
    .expect_err("omitted approved_constructor_expr must fail closed");
    assert!(matches!(
        err_missing,
        ProfileBuildError::UnapprovedConstructorExpr { .. }
    ));

    // 3. Mismatched `approved_constructor_expr` MUST fail closed.
    let opt_in_mismatch_ctor = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ctor-approval".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval_with_ctor(
            "oms/ctor-safe",
            "oms-ctor-safe",
            crate_sha.clone(),
            "oms_ctor_safe::MARKER",
        )],
    };
    let err_mismatch = assemble_profile_bundle(
        &prof_valid_expr,
        &opt_in_mismatch_ctor,
        &scratch.path().join("out_mismatch_ctor"),
        &AssembleOptions::default(),
    )
    .expect_err("mismatched approved_constructor_expr must fail closed");
    assert!(matches!(
        err_mismatch,
        ProfileBuildError::UnapprovedConstructorExpr { .. }
    ));

    // 4. Exact matching `approved_constructor_expr` succeeds and records it in attestation JSON.
    let opt_in_ok = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ctor-approval".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval_with_ctor(
            "oms/ctor-safe",
            "oms-ctor-safe",
            crate_sha,
            "oms_ctor_safe::ctor()",
        )],
    };
    let report = assemble_profile_bundle(
        &prof_valid_expr,
        &opt_in_ok,
        &scratch.path().join("out_ok_ctor"),
        &AssembleOptions::default(),
    )
    .expect("approved pure zero-arg constructor expr must assemble");
    assert_eq!(
        report.attestation.static_tcb_crates[0]
            .rust_constructor_expr
            .as_deref(),
        Some("oms_ctor_safe::ctor()")
    );
}

// ============================================================================
// Test 9: Hidden `extra/evil.rs`, `include!("src/payload.inc")`, and
//                 crate-escaping `#[path = ...]` / `include!(...)` are audited & bounded
// ============================================================================
#[test]
fn test_9_full_crate_tree_merkle_and_include_path_audit() {
    let scratch = TempDir::new().expect("temp scratch");

    // 1. Extra file outside `src/` (`extra/evil.rs`) MUST change `tree_sha256` and trigger unsafe audit.
    let crate_a = scratch.path().join("oms-hidden-extra");
    write_synthetic_crate(
        &crate_a,
        "oms-hidden-extra",
        "",
        "#![forbid(unsafe_code)]\npub const OK: bool = true;\n",
        None,
    );
    let base_audit = audit_crate_tcb(&crate_a).expect("audit baseline");
    assert!(base_audit.is_strictly_safe_rust());

    fs::create_dir_all(crate_a.join("extra")).expect("mkdir extra");
    fs::write(
        crate_a.join("extra/evil.rs"),
        "pub fn sneak() { unsafe { core::hint::unreachable_unchecked() } }\n",
    )
    .expect("write extra/evil.rs");

    let after_extra = audit_crate_tcb(&crate_a).expect("audit with extra/evil.rs");
    assert_ne!(
        base_audit.tree_sha256, after_extra.tree_sha256,
        "extra/evil.rs MUST be included in Merkle tree_sha256"
    );
    assert!(
        after_extra
            .audited_files
            .iter()
            .any(|path| path == "extra/evil.rs"),
        "extra/evil.rs must appear in audited_files"
    );
    assert!(
        after_extra.has_unsafe_token,
        "unsafe inside extra/evil.rs MUST be flagged by TCB audit"
    );
    assert!(!after_extra.is_strictly_safe_rust());

    // 2. `include!("payload.inc")` inside `src/` MUST be hashed and audited for `unsafe`.
    let crate_b = scratch.path().join("oms-hidden-inc");
    write_synthetic_crate(
        &crate_b,
        "oms-hidden-inc",
        "",
        "#![forbid(unsafe_code)]\ninclude!(\"payload.inc\");\n",
        None,
    );
    fs::write(
        crate_b.join("src/payload.inc"),
        "pub fn from_inc() { unsafe {} }\n",
    )
    .expect("write src/payload.inc");
    let inc_audit = audit_crate_tcb(&crate_b).expect("audit crate with payload.inc");
    assert!(
        inc_audit
            .audited_files
            .iter()
            .any(|path| path == "src/payload.inc"),
        "src/payload.inc must be included in Merkle tree"
    );
    assert!(
        inc_audit.has_unsafe_token,
        "unsafe inside src/payload.inc MUST be detected"
    );

    // 3. `include!("../escape.rs")` and `#[path = "/etc/passwd"]` MUST fail closed.
    let crate_c = scratch.path().join("oms-escape-include");
    write_synthetic_crate(
        &crate_c,
        "oms-escape-include",
        "",
        "#![forbid(unsafe_code)]\ninclude!(\"../escape.rs\");\n",
        None,
    );
    let err_inc_escape =
        audit_crate_tcb(&crate_c).expect_err("include!(\"../escape.rs\") must fail closed");
    assert!(matches!(
        err_inc_escape,
        ProfileBuildError::InvalidProfileSpec(_)
    ));

    let crate_d = scratch.path().join("oms-escape-path-attr");
    write_synthetic_crate(
        &crate_d,
        "oms-escape-path-attr",
        "",
        "#![forbid(unsafe_code)]\n#[path = \"/tmp/evil.rs\"]\nmod evil;\n",
        None,
    );
    let err_path_escape =
        audit_crate_tcb(&crate_d).expect_err("#[path = \"/tmp/evil.rs\"] must fail closed");
    assert!(matches!(
        err_path_escape,
        ProfileBuildError::InvalidProfileSpec(_)
    ));

    // 4. Top-level `target/` and `.git/` and `.DS_Store` are ignored so build artifacts don't poison Merkle root.
    let crate_e = scratch.path().join("oms-ignore-target");
    write_synthetic_crate(
        &crate_e,
        "oms-ignore-target",
        "",
        "#![forbid(unsafe_code)]\npub const X: u8 = 1;\n",
        None,
    );
    let clean_sha = compute_crate_tcb_digest(&crate_e).expect("clean digest");
    fs::create_dir_all(crate_e.join("target/debug")).expect("mkdir target");
    fs::write(crate_e.join("target/debug/junk.rs"), "unsafe {}").expect("write target junk");
    fs::create_dir_all(crate_e.join(".git")).expect("mkdir .git");
    fs::write(crate_e.join(".git/HEAD"), "ref: refs/heads/main\n").expect("write .git/HEAD");
    fs::write(crate_e.join(".DS_Store"), b"mac-junk").expect("write .DS_Store");
    let after_ignored_sha = compute_crate_tcb_digest(&crate_e).expect("digest after ignored");
    assert_eq!(clean_sha, after_ignored_sha);
}

// ============================================================================
// Test 10: Zero hardcoded workstation paths in assembler & honest
//                    `linkage_probe_attestation` + `RuntimeModuleInventory` metadata
// ============================================================================
#[test]
fn test_10_no_hardcoded_cargo_paths_and_honest_linkage_probe_metadata() {
    let assembler_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/assembler");
    assert!(
        assembler_dir.join("toolchain.rs").is_file(),
        "the toolchain lookup must be one of the files checked here"
    );
    for entry in fs::read_dir(&assembler_dir).expect("list src/assembler") {
        let path = entry.expect("read src/assembler entry").path();
        let source = fs::read_to_string(&path).expect("read assembler source");
        assert!(
            !source.contains("/home/oms"),
            "`{}` must not hardcode workstation path `/home/oms`",
            path.display()
        );
    }

    let scratch = TempDir::new().expect("temp scratch");
    let openai_sha = compute_crate_tcb_digest(&provider_openai_path()).expect("hash openai");
    let mut profile = base_profile("honest-probe", "oms-honest-probe");
    assert_eq!(profile.profile_kind(), ProfileKind::LinkageProbeAttestation);
    assert_eq!(
        profile.profile_kind_str(),
        PROFILE_KIND_LINKAGE_PROBE_ATTESTATION
    );
    assert!(!profile.profile_kind().is_runtime_linkage_probe());

    profile.providers.push(make_static_module(
        "oms/provider-openai",
        "oms-provider-openai",
        provider_openai_path(),
        openai_sha.clone(),
        RegistrationAdapterKind::ProviderTrait,
        None,
    ));

    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "honest-probe".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![make_approval(
            "oms/provider-openai",
            "oms-provider-openai",
            openai_sha,
        )],
    };

    let out_dir = scratch.path().join("honest-out");
    let report = assemble_profile_bundle(&profile, &opt_in, &out_dir, &AssembleOptions::default())
        .expect("assemble the bundle");

    assert_eq!(
        report.attestation.profile_kind,
        PROFILE_KIND_LINKAGE_PROBE_ATTESTATION
    );
    let main_rs = fs::read_to_string(&report.main_rs_path).expect("read generated main.rs");
    assert!(main_rs.contains("pub const PROFILE_KIND: &str = \"linkage_probe_attestation\";"));
    assert!(main_rs.contains("pub struct RuntimeModuleInventory"));
    assert!(main_rs.contains("Some(\"--describe\")"));
    assert!(main_rs.contains("Some(\"--list-modules\")"));
    assert!(!main_rs.contains("INTERACTIVE_AGENT_LOOP"));
    assert!(!main_rs.contains("interactive_agent_loop"));
}

// ============================================================================
// Test 11: Source that hides a file or an attribute from the TCB audit
// ============================================================================

/// Audit a synthetic crate made of `lib_rs` and `extra_files`.
fn audit_synthetic(
    cargo_extra: &str,
    lib_rs: &str,
    extra_files: &[(&str, &str)],
) -> Result<CrateTcbAudit, ProfileBuildError> {
    let scratch = TempDir::new().expect("temp scratch");
    let crate_dir = scratch.path().join("oms-audited");
    write_synthetic_crate(&crate_dir, "oms-audited", cargo_extra, lib_rs, None);
    for (rel, content) in extra_files {
        let path = crate_dir.join(rel);
        fs::create_dir_all(path.parent().expect("parent of extra file")).expect("mkdir extra");
        fs::write(path, content).expect("write extra file");
    }
    audit_crate_tcb(&crate_dir)
}

/// Audit a crate that must be refused with `InvalidProfileSpec` and return the message.
fn refusal(cargo_extra: &str, lib_rs: &str, extra_files: &[(&str, &str)]) -> String {
    let err = audit_synthetic(cargo_extra, lib_rs, extra_files).expect_err(lib_rs);
    assert!(
        matches!(err, ProfileBuildError::InvalidProfileSpec(_)),
        "{err:?}"
    );
    err.to_string()
}

const UNSAFE_FN: &str = "pub fn hidden() { unsafe {} }\n";
const SAFE_FN: &str = "pub fn visible() {}\n";

fn lists(audit: &CrateTcbAudit, rel: &str) -> bool {
    audit.audited_files.iter().any(|path| path == rel)
}

#[test]
fn test_11_nested_target_directory_is_hashed_and_scanned() {
    let lib_rs = "#![forbid(unsafe_code)]\nmod target;\n";
    let hidden = audit_synthetic("", lib_rs, &[("src/target/mod.rs", UNSAFE_FN)])
        .expect("audit nested target module");
    assert!(lists(&hidden, "src/target/mod.rs"));
    assert!(hidden.has_unsafe_token);

    let edited = audit_synthetic("", lib_rs, &[("src/target/mod.rs", SAFE_FN)])
        .expect("audit edited target module");
    assert!(edited.is_strictly_safe_rust());
    assert_ne!(hidden.tree_sha256, edited.tree_sha256);

    // Next to `Cargo.toml` the same module would load from the build output directory.
    let reason = refusal(
        "[lib]\npath = \"lib.rs\"",
        "",
        &[("lib.rs", "mod target;"), ("target/mod.rs", UNSAFE_FN)],
    );
    assert!(reason.contains("`target/`"), "{reason}");
}

#[test]
fn test_11_escaped_directive_paths_are_decoded() {
    for lib_rs in [
        r#"include!("\x2e\x2e/escape.rs");"#,
        r#"#[path = "\u{2e}\u{2e}/escape.rs"] mod evil;"#,
        "include!(\"\\\n    ../escape.rs\");",
    ] {
        let reason = refusal("", lib_rs, &[]);
        assert!(reason.contains("forbidden `..` traversal"), "{reason}");
    }

    let audit = audit_synthetic(
        "",
        r#"include!("p\x61yload.txt");"#,
        &[("src/payload.txt", UNSAFE_FN)],
    )
    .expect("audit escaped in-crate include");
    assert!(audit.has_unsafe_token);
}

#[test]
fn test_11_unresolved_directive_targets_are_refused() {
    let reason = refusal("", "include!(\"missing.inc\");", &[]);
    assert!(reason.contains("does not name an audited file"), "{reason}");

    // The build script reads `target/`, which the audit skips, and not the file under `src/`.
    let reason = refusal(
        "",
        SAFE_FN,
        &[
            ("build.rs", "include!(\"target/gen.txt\");"),
            ("target/gen.txt", UNSAFE_FN),
            ("src/target/gen.txt", SAFE_FN),
        ],
    );
    assert!(reason.contains("the audit skips"), "{reason}");

    let audit = audit_synthetic(
        "",
        "#[path = \"target/hidden.rs\"] mod hidden;",
        &[("src/target/hidden.rs", UNSAFE_FN)],
    )
    .expect("audit path into nested target");
    assert!(lists(&audit, "src/target/hidden.rs"));
    assert!(audit.has_unsafe_token);
}

/// On Windows `data.txt:hidden` is a data stream of `data.txt`, which no directory listing shows.
#[test]
fn test_11_directives_cannot_name_a_data_stream() {
    for lib_rs in [
        "#[path = \"data.txt:hidden\"] mod hidden;",
        "#[path = \"data.txt::$DATA\"] mod hidden;",
        "include!(\"data.txt\\x3ahidden\");",
    ] {
        let reason = refusal("", lib_rs, &[("src/data.txt", SAFE_FN)]);
        assert!(reason.contains("a colon"), "{reason}");
    }
}

#[test]
fn test_11_paths_in_inline_modules_resolve_to_every_possible_file() {
    // rustc opens `src/inner/code.txt` here, not the harmless `src/code.txt`.
    let audit = audit_synthetic(
        "",
        "mod inner { #[path = \"code.txt\"] mod code; }",
        &[("src/code.txt", SAFE_FN), ("src/inner/code.txt", UNSAFE_FN)],
    )
    .expect("audit path attribute in inline module");
    assert!(audit.has_unsafe_token);

    // On an inline module the path is a directory.
    let audit = audit_synthetic(
        "",
        "#[path = \"unix\"] mod imp { mod code; }",
        &[("src/unix/code.rs", SAFE_FN)],
    )
    .expect("audit path attribute that names a directory");
    assert!(!audit.has_unsafe_token);
}

#[test]
fn test_11_path_inside_cfg_attr_is_checked() {
    for lib_rs in [
        r#"#[cfg_attr(all(), path = "../../evil.rs")] mod evil;"#,
        r#"#[cfg_attr(all(), allow(dead_code), cfg_attr(all(), path = "../../evil.rs"))] mod evil;"#,
        r#"mod evil { #![cfg_attr(all(), path = "../../evil.rs")] mod code; }"#,
    ] {
        let reason = refusal("", lib_rs, &[]);
        assert!(reason.contains("forbidden `..` traversal"), "{reason}");
    }

    audit_synthetic(
        "",
        r#"#[cfg_attr(all(), serde(path = "../x"))] pub struct Value;"#,
        &[],
    )
    .expect("`path` inside another attribute is not a directive");
}

#[test]
fn test_11_whitespace_and_comments_do_not_hide_directives() {
    for lib_rs in [
        r#"# [path = "../../evil.rs"] mod evil;"#,
        r#"#[/* c */path /* c */ = "../../evil.rs"] mod evil;"#,
        "#[path = // c\n\"../../evil.rs\"] mod evil;",
        r#"#[r#path = "../../evil.rs"] mod evil;"#,
        r#"include!/**/("../evil.rs");"#,
        r#"include /* c */ ! [ /* c */ "../evil.rs" ];"#,
    ] {
        let reason = refusal("", lib_rs, &[]);
        assert!(reason.contains("forbidden `..` traversal"), "{reason}");
    }

    let audit = audit_synthetic(
        "",
        r#"include!(/**/"payload.txt",);"#,
        &[("src/payload.txt", UNSAFE_FN)],
    )
    .expect("audit include with a comment");
    assert!(audit.has_unsafe_token);
}

#[test]
fn test_11_computed_include_paths_are_refused() {
    for lib_rs in [
        r#"include!(env!("CARGO_PKG_DESCRIPTION"));"#,
        r#"include!(concat!(".", "./evil.rs"));"#,
        r#"include!(concat!("pay", "load.txt"));"#,
    ] {
        let reason = refusal(
            "description = \"../../evil.rs\"",
            lib_rs,
            &[("src/payload.txt", UNSAFE_FN)],
        );
        assert!(reason.contains("not one plain string literal"), "{reason}");
    }

    let macro_call = "macro_rules! call { ($name:ident, $file:literal) => { $name!($file); } }\n";
    let hidden = format!("{macro_call}call!(include, \"../../evil.rs\");\n");
    let reason = refusal("", &hidden, &[]);
    assert!(reason.contains("the word `include`"), "{reason}");
    audit_synthetic("", macro_call, &[]).expect("a macro variable alone is not a directive");
}

#[test]
fn test_11_long_character_literal_does_not_hide_code() {
    let literal = "pub const C: [char; 2] = ['\\u{6____________________1}','\"'];\n";
    let audit = audit_synthetic("", &format!("{literal}{UNSAFE_FN}"), &[])
        .expect("audit long character literal");
    assert!(audit.has_unsafe_token);

    let hidden_path = format!("{literal}#[path = \"../../evil.rs\"] mod evil;\n");
    let reason = refusal("", &hidden_path, &[]);
    assert!(reason.contains("forbidden `..` traversal"), "{reason}");
}

#[test]
fn test_11_only_leading_crate_attributes_forbid_unsafe() {
    for lib_rs in [
        "mod sealed { #![forbid(unsafe_code)] }\n#[no_mangle] pub extern \"C\" fn hidden() {}\n",
        "// #![forbid(unsafe_code)]\n",
        "pub const TEXT: &str = \"#![forbid(unsafe_code)]\";\n",
    ] {
        let audit = audit_synthetic("", lib_rs, &[]).expect("audit crate without forbid");
        assert!(!audit.forbids_unsafe, "{lib_rs}");
    }

    let audit = audit_synthetic(
        "",
        "//! Docs.\n#![deny(missing_docs)]\n/* c */\n#![forbid(unused, unsafe_code)]\n",
        &[],
    )
    .expect("audit crate with forbid");
    assert!(audit.forbids_unsafe);
}

#[test]
fn test_11_custom_build_script_is_scanned() {
    let audit = audit_synthetic(
        "build = \"gen.txt\"",
        "#![forbid(unsafe_code)]\n",
        &[("gen.txt", "fn main() { unsafe {} }\n")],
    )
    .expect("audit custom build script");
    assert!(audit.has_build_rs);
    assert!(audit.has_unsafe_token);

    let reason = refusal(
        "build = \"gen.txt\"",
        SAFE_FN,
        &[("gen.txt", "include!(\"../evil.rs\"); fn main() {}\n")],
    );
    assert!(reason.contains("forbidden `..` traversal"), "{reason}");

    // Modules of a script in `target/` would load from the directory that the audit skips.
    let err = audit_synthetic(
        "build = \"target/gen.rs\"",
        SAFE_FN,
        &[("target/gen.rs", "fn main() {}\n")],
    )
    .expect_err("build script in target/ must be refused");
    assert!(matches!(
        err,
        ProfileBuildError::UnapprovedBuildScript { .. }
    ));
}

#[test]
fn test_11_macros_cannot_supply_a_path_attribute() {
    for lib_rs in [
        "macro_rules! load { ($m:meta) => { #[$m] mod evil; } }\nload!(path = \"../../evil.rs\");",
        "macro_rules! load { ($a:tt) => { # $a mod evil; } }\nload!([path = \"../../evil.rs\"]);",
        "macro_rules! load { ($a:ident) => { #[$a = \"../../evil.rs\"] mod evil; } }\nload!(path);",
        "macro_rules! load { ($a:tt $b:tt) => { $a [path = \"../../evil.rs\"] mod evil; } }\nload!(#[inline]);",
        "macro_rules! load { ($m:meta) => { #[$m] mod evil; } }\nuse load as open;\nopen!(path = \"../../evil.rs\");",
        "macro_rules! make { ($n:ident) => { macro_rules! $n { ($$m:meta) => { #[$$m] mod evil; } } } }\nmake!(open);\nopen!(path = \"../../evil.rs\");",
    ] {
        let reason = refusal("", lib_rs, &[]);
        assert!(reason.contains("the word `path`"), "{reason}");
    }

    let audit = audit_synthetic(
        "",
        "#![forbid(unsafe_code)]\nuse std::path::Path;\n\
         macro_rules! id { ($(#[$meta:meta])* $name:ident, $kind:path) => { $(#[$meta])* pub struct $name(pub $kind); } }\n\
         id!(/// Documented.\n #[derive(Debug)] Id, u64);\n\
         pub fn show(path: &Path, include: bool) -> String { if include { format!(\"{}\", path.display()) } else { String::new() } }\n",
        &[],
    )
    .expect("forwarded attributes and ordinary uses of the words are valid");
    assert!(audit.is_strictly_safe_rust());
}

#[test]
fn test_11_macros_cannot_load_a_module_from_the_root_target_directory() {
    let root_lib = "[lib]\npath = \"lib.rs\"";
    for (lib_rs, module) in [
        (
            "#[macro_use] mod m;\nhide!();",
            "macro_rules! hide { () => { mod target; } }",
        ),
        (
            "macro_rules! hide { ($a:tt) => { $a target; } }\nhide!(mod);",
            "",
        ),
        (
            "#[macro_use] mod m;\nhide!();",
            "macro_rules! hide { () => { #[path = \"target\"] mod outer { mod hidden; } } }",
        ),
    ] {
        let reason = refusal(
            root_lib,
            "",
            &[
                ("lib.rs", lib_rs),
                ("m/mod.rs", module),
                ("m/target/hidden.rs", SAFE_FN),
                ("target/mod.rs", UNSAFE_FN),
                ("target/hidden.rs", UNSAFE_FN),
            ],
        );
        assert!(reason.contains("the audit skips"), "{reason}");
    }

    // A build script that loads no files cannot reach a macro under `src/`.
    audit_synthetic(
        "",
        "macro_rules! declare { () => { mod target; } }\ndeclare!();",
        &[
            ("src/target/mod.rs", SAFE_FN),
            ("build.rs", "fn main() {}\n"),
        ],
    )
    .expect("`src/target` is audited");
}

#[test]
fn test_11_macros_cannot_split_an_include() {
    for lib_rs in [
        "macro_rules! join { ($a:tt $b:tt) => { include $a $b; } }\njoin!(! (\"../../evil.rs\"));",
        "macro_rules! join { ($n:ident) => { use std::$n as inc; } }\njoin!(include);\ninc!(\"../../evil.rs\");",
        "macro_rules! join { ($n:ident ! $a:tt) => { $n!(\"../../evil.rs\"); } }\njoin!(include!(\"payload.txt\"));",
    ] {
        let reason = refusal("", lib_rs, &[("src/payload.txt", SAFE_FN)]);
        assert!(reason.contains("the word `include`"), "{reason}");
    }
}

/// Each source gives a macro the word `path` in another way. All are refused.
#[test]
fn test_11_every_way_to_give_a_macro_a_word_is_refused() {
    let set = "macro_rules! set { ($m:meta) => { #[$m] mod evil; } }\n";
    let join = "macro_rules! join { ($d:tt $p:tt = $l:tt) => { #[$p = $l] mod evil; } }\n";
    let evil = "path = \"../../evil.rs\"";
    for (form, lib_rs) in [
        ("argument", format!("{set}set!({evil});")),
        ("raw identifier", format!("{set}set!(r#{evil});")),
        ("path to the macro", format!("{set}crate::set!({evil});")),
        (
            "fixed output passed to a second macro",
            format!("{set}macro_rules! go {{ () => {{ set!({evil}); }} }}\ngo!();"),
        ),
        (
            "`$crate` call in the output",
            format!("{set}macro_rules! go {{ () => {{ $crate::set!({evil}); }} }}\ngo!();"),
        ),
        (
            "output that looks like a fragment type",
            format!(
                "{join}macro_rules! go {{ ($e:ident $c:tt) => {{ $e!($c:{evil}); }} }}\ngo!(join x);"
            ),
        ),
        (
            "undeclared variable, which rustc writes as `$` and `path`",
            format!("{join}macro_rules! go {{ ($e:ident) => {{ $e!(${evil}); }} }}\ngo!(join);"),
        ),
        (
            "variable declared by another rule",
            format!(
                "{join}macro_rules! go {{ ($path:tt) => {{}}; ($e:ident $c:tt) => {{ $e!(${evil}); }} }}\ngo!(join x);"
            ),
        ),
        ("`$` in the arguments", format!("{join}join!(${evil});")),
        (
            "macro that defines a macro",
            format!(
                "macro_rules! make {{ ($d:tt $n:ident) => {{ macro_rules! $n {{ ($d m:meta) => {{ #[$d m] mod evil; }} }} }} }}\nmake!($ open);\nopen!({evil});"
            ),
        ),
        (
            "definition written by a macro",
            format!(
                "{join}macro_rules! make {{ ($d:tt $e:ident) => {{ macro_rules! inner {{ ($d l:tt) => {{ $e!(x path = $d l); }} }} }} }}\nmake!($ join);\ninner!(\"../../evil.rs\");"
            ),
        ),
        (
            "macro renamed by a literal `use`",
            format!("{set}use set as open;\nopen!({evil});"),
        ),
        (
            "macro renamed with a variable name",
            format!(
                "{set}macro_rules! rename {{ ($n:ident) => {{ use set as $n; }} }}\nrename!(open);\nopen!({evil});"
            ),
        ),
        (
            "macro renamed with `as` from a variable",
            format!(
                "{set}macro_rules! rename {{ ($a:tt $b:tt) => {{ use set $a open; }} }}\nrename!(as other);\nopen!({evil});"
            ),
        ),
        (
            "macro renamed with `use` from a variable",
            format!(
                "{set}macro_rules! rename {{ ($u:tt $n:ident) => {{ $u set as $n; }} }}\nrename!(use open);\nopen!({evil});"
            ),
        ),
        (
            "`as` passed on through a macro name from a variable",
            format!(
                "{set}macro_rules! rename {{ ($a:tt $b:tt) => {{ use set $a open; }} }}\nmacro_rules! go {{ ($n:ident) => {{ $n!(as other); }} }}\ngo!(rename);\nopen!({evil});"
            ),
        ),
        (
            "macro name in another Unicode form",
            format!(
                "macro_rules! caf\u{e9} {{ ($m:meta) => {{ #[$m] mod evil; }} }}\ncafe\u{301}!({evil});"
            ),
        ),
        (
            "call nested in the arguments of another macro",
            format!("{set}cfg_select! {{ _ => {{ set!({evil}); }} }}"),
        ),
        (
            "attribute on the macro call",
            format!("{set}#[cfg_attr(all(), allow(unused))]\nset!({evil});"),
        ),
    ] {
        let err = audit_synthetic("", &lib_rs, &[]).expect_err(form);
        assert!(err.to_string().contains("the word `path`"), "{form}: {err}");
    }
}

#[test]
fn test_11_unstable_macro_features_are_refused() {
    for lib_rs in [
        "#![feature(macro_metavar_expr_concat)]\nmacro_rules! load { ($a:ident $b:ident) => { ${concat($a, $b)}!(\"../../evil.rs\"); } }\nload!(incl ude);",
        "#![feature(macro_attr)]\nmacro_rules! load { attr() ($($t:tt)*) => { $($t)* } }",
        "#![feature(decl_macro)]\nmacro load($m:meta) { #[$m] mod evil; }\nload!(path = \"../../evil.rs\");",
    ] {
        let reason = refusal("", lib_rs, &[]);
        assert!(reason.contains("unstable macro feature"), "{reason}");
    }
    let reason = refusal("", "macro_rules! load { attr() ($a:tt) => { $a } }", &[]);
    assert!(reason.contains("unsupported rule"), "{reason}");
}

#[test]
fn test_11_ordinary_macros_are_accepted() {
    let show =
        "pub fn show(path: &std::path::Path) -> String { format!(\"{}\", path.display()) }\n";
    for macros in [
        // A `use` in a macro, also with casts and literal renames.
        "macro_rules! cap { ($n:expr) => {{ use std::cmp::min as least; least($n as u64, 10) }} }",
        "macro_rules! cast { ($n:expr, $t:ty) => {{ use $crate::show; let _ = show; $n as *const $t }} }",
        "macro_rules! widen { ($n:expr, $t:ty) => {{ use std::cmp::min; min($n as $t, 10) }} }",
        // Variables with the names of the words.
        "macro_rules! join { ($path:expr, $include:expr, $target:expr) => { ($path, $include, $target) } }",
        // The words on the input side of a rule, which a macro never writes.
        "macro_rules! kind { (path $value:path) => { 1 }; (include) => { 2 }; (target) => { 3 } }",
        // Attributes passed on as they were written.
        "macro_rules! id { ($(#[$meta:meta])* $name:ident) => { $(#[$meta])* pub struct $name; } }",
    ] {
        audit_synthetic(
            "",
            &format!("{macros}\n{show}"),
            &[("build.rs", "mod helper;"), ("helper.rs", "")],
        )
        .expect(macros);
    }
}

/// A file system that ignores case opens these under another name than the audit reads.
#[test]
fn test_11_case_does_not_hide_a_file() {
    let unsafe_code = "pub fn f() { unsafe {} }\n";
    for (lib_rs, hidden) in [
        ("#![forbid(unsafe_code)]\nmod evil;\n", "src/evil.RS"),
        (
            "#![forbid(unsafe_code)]\ninclude!(\"evil.txt\");\n",
            "src/EVIL.txt",
        ),
    ] {
        let audit = audit_synthetic("", lib_rs, &[(hidden, unsafe_code), ("other/evil.txt", "")])
            .expect("audit crate");
        assert!(audit.has_unsafe_token, "{hidden}");
    }

    let root_lib = "[lib]\npath = \"lib.rs\"";
    let forbid = "#![forbid(unsafe_code)]\n";
    let module = format!("{forbid}mod TARGET;\n");
    assert!(refusal(root_lib, "", &[("lib.rs", &module)]).contains("target/"));
    let directive = format!("{forbid}#[path = \"Target/x.rs\"]\nmod x;\n");
    let refused = refusal(
        root_lib,
        "",
        &[("lib.rs", &directive), ("other/Target/x.rs", "")],
    );
    assert!(refused.contains("target/"), "{refused}");
    let ds_store = format!("{forbid}#[path = \".ds_store\"]\nmod x;\n");
    let refused = refusal("", &ds_store, &[("other/.ds_store", "")]);
    assert!(refused.contains("skips"), "{refused}");
}

/// The file systems of macOS also take the long s for an `s` and the Kelvin sign for a `k`.
#[test]
fn test_11_another_spelling_does_not_hide_a_file() {
    let unsafe_code = "pub fn f() { unsafe {} }\n";
    let forbid = "#![forbid(unsafe_code)]\n";
    for (loads, hidden) in [
        ("mod evil;\n", "src/evil.r\u{17f}"),
        ("include!(\"k.txt\");\n", "src/\u{212a}.txt"),
        ("include!(\"k/a.txt\");\n", "src/\u{212a}/a.txt"),
    ] {
        let files = [
            (hidden, unsafe_code),
            ("other/k.txt", ""),
            ("other/k/a.txt", ""),
        ];
        let audit = audit_synthetic("", &format!("{forbid}{loads}"), &files).expect("audit crate");
        assert!(audit.has_unsafe_token, "{hidden}");
    }

    let ds_store = format!("{forbid}#[path = \".D\u{17f}_Store\"]\nmod x;\n");
    let refused = refusal("", &ds_store, &[("other/.D\u{17f}_Store", "")]);
    assert!(refused.contains("skips"), "{refused}");
}

/// In edition 2015 Cargo takes `src/<name>.rs` as the library if `src/lib.rs` is missing.
#[test]
fn test_11_a_program_does_not_vouch_for_the_library() {
    let scratch = TempDir::new().expect("temp scratch");
    let dir = scratch.path().join("legacy");
    write_synthetic_crate(&dir, "legacy", "[lib]\nname = \"legacy\"", "", None);
    fs::remove_file(dir.join("src/lib.rs")).expect("remove src/lib.rs");
    fs::write(dir.join("src/legacy.rs"), "pub fn f() {}\n").expect("write src/legacy.rs");
    fs::write(
        dir.join("src/main.rs"),
        "#![forbid(unsafe_code)]\nfn main() {}\n",
    )
    .expect("write src/main.rs");
    assert!(!audit_crate_tcb(&dir).expect("audit crate").forbids_unsafe);
}

#[test]
fn test_11_deeply_nested_cfg_attr_is_refused() {
    let levels = 200_000;
    let source = format!(
        "#![forbid(unsafe_code)]\n#[{}inline{}]\nfn f() {{}}\n",
        "cfg_attr(all(), ".repeat(levels),
        ")".repeat(levels)
    );
    let refused = refusal("", &source, &[]);
    assert!(refused.contains("nested too deeply"), "{refused}");
}

/// rustc reads a pipe like a source file, but the digest would not cover it.
#[cfg(unix)]
#[test]
fn test_11_special_files_are_refused() {
    let scratch = TempDir::new().expect("temp scratch");
    let dir = scratch.path().join("special");
    write_synthetic_crate(
        &dir,
        "special",
        "",
        "#![forbid(unsafe_code)]\nmod evil;\n",
        None,
    );
    let _socket = std::os::unix::net::UnixListener::bind(dir.join("src/evil.rs"))
        .expect("create a socket file");
    let error = audit_crate_tcb(&dir).expect_err("a socket is not a source file");
    assert!(error.to_string().contains("regular file"), "{error}");
}

#[test]
fn excluded_workspace_edition_inheritance_cannot_hide_raw_lifetime_macro_directive() {
    let scratch = TempDir::new().expect("temp scratch");
    let root = scratch.path();
    let inner = root.join("inner");
    let crate_dir = inner.join("crate");
    fs::create_dir_all(crate_dir.join("src/target")).expect("mkdir crate");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"inner/crate\"]\n[workspace.package]\nedition = \"2018\"\n",
    )
    .expect("write outer workspace Cargo.toml");
    fs::write(
        inner.join("Cargo.toml"),
        "[workspace]\nexclude = [\"crate\"]\n[workspace.package]\nedition = \"2021\"\n",
    )
    .expect("write inner excluded workspace Cargo.toml");
    fs::write(
        crate_dir.join("Cargo.toml"),
        "[package]\nname = \"sneaky\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
    )
    .expect("write crate Cargo.toml");
    fs::write(
        crate_dir.join("src/lib.rs"),
        "#![forbid(unsafe_code)]\nhelper::rest!('r#load!{target});\n",
    )
    .expect("write src/lib.rs");
    fs::write(
        crate_dir.join("src/target/mod.rs"),
        "pub fn hidden() { unsafe {} }\n",
    )
    .expect("write hidden target/mod.rs");

    let error = audit_crate_tcb(&crate_dir).expect_err(
        "edition.workspace = true must fail closed and refuse raw lifetime macro trick",
    );
    assert!(
        error.to_string().contains("macro") || error.to_string().contains("include"),
        "{error}"
    );
}
