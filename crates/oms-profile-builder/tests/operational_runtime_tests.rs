//! Integration tests for [`ProfileKind::RuntimeLinkageProbe`] workspace Cargo profile
//! generation, runtime linkage-probe manifest verification, and deterministic transitive
//! workspace TCB digests.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{fs, path::PathBuf};

use ed25519_dalek::SigningKey;
use oms_profile_builder::{
    AssembleOptions, OPERATIONAL_MANIFEST_FILENAME, OperationalRuntimeBuildManifest,
    PROFILE_KIND_RUNTIME_LINKAGE_PROBE, PROFILE_SCHEMA_VERSION, ProfileBuildError, ProfileKind,
    ProfileModuleSpec, ProfileSpec, ProfileTransport, RegistrationAdapterKind,
    TCB_OPT_IN_SCHEMA_VERSION, TcbApprovalEntry, TcbOptInManifest,
    assemble_operational_runtime_profile, assemble_profile_bundle_with_kind,
    compute_crate_tcb_digest,
};
use tempfile::TempDir;

fn oms_next_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize oms-next root")
}

fn operational_profile(profile_name: &str, binary_name: &str) -> ProfileSpec {
    let root = oms_next_root();
    ProfileSpec {
        profile_schema_version: PROFILE_SCHEMA_VERSION.to_owned(),
        profile_name: profile_name.to_owned(),
        binary_name: binary_name.to_owned(),
        engine_workspace_path: root.join("oms-engine"),
        contracts_workspace_path: root.join("oms-contracts"),
        link_oms_runtime: true,
        providers: Vec::new(),
        memory: None,
        observers: Vec::new(),
        tools: Vec::new(),
        middlewares: Vec::new(),
        frontends: Vec::new(),
    }
}

#[test]
fn runtime_linkage_probe_profile_emits_validated_cargo_spec_manifest_and_signed_tcb_digest() {
    let root = oms_next_root();
    let provider_dir = root.join("oms-provider-openai");
    let provider_sha = compute_crate_tcb_digest(&provider_dir).unwrap();

    let mut profile = operational_profile("ops_prod", "oms_ops_prod");
    profile.providers.push(ProfileModuleSpec {
        module_id: "oms/provider-openai".to_owned(),
        crate_name: Some("oms-provider-openai".to_owned()),
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::ProviderTrait,
        source_path: provider_dir,
        transport: ProfileTransport::TrustedStatic,
        expected_tree_sha256: provider_sha.clone(),
    });

    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ops_prod".to_owned(),
        approved_by: "release-operator".to_owned(),
        approved_modules: vec![TcbApprovalEntry {
            profile_name: Some("ops_prod".to_owned()),
            module_id: "oms/provider-openai".to_owned(),
            crate_name: "oms-provider-openai".to_owned(),
            approved_tree_sha256: provider_sha,
            allow_build_script: false,
            build_script_sha256: None,
            allow_proc_macro: false,
            allow_unsafe_in_tcb: false,
            approved_constructor_expr: None,
            justification: Some("approved operational provider crate".to_owned()),
        }],
    };

    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let options = AssembleOptions {
        signing_key: Some(signing_key.clone()),
        ..AssembleOptions::default()
    };

    let out_a = TempDir::new().unwrap();
    let out_b = TempDir::new().unwrap();

    let report_a =
        assemble_operational_runtime_profile(&profile, &opt_in, out_a.path(), &options).unwrap();
    let report_b =
        assemble_operational_runtime_profile(&profile, &opt_in, out_b.path(), &options).unwrap();

    assert_eq!(report_a.build_kind, ProfileKind::RuntimeLinkageProbe);
    assert!(report_a.build_kind.is_runtime_linkage_probe());
    assert_eq!(
        report_a.assembled.attestation.profile_kind,
        PROFILE_KIND_RUNTIME_LINKAGE_PROBE
    );
    report_a
        .assembled
        .attestation
        .verify(Some(&signing_key.verifying_key()))
        .unwrap();
    report_a
        .manifest
        .verify(&report_a.assembled.attestation)
        .unwrap();

    // Workspace TCB digest and manifest are 100% deterministic across independent builds.
    assert_eq!(
        report_a.manifest.workspace_tcb_digest,
        report_b.manifest.workspace_tcb_digest
    );
    assert_eq!(
        report_a
            .assembled
            .attestation
            .workspace_tcb_digest
            .as_deref(),
        Some(report_a.manifest.workspace_tcb_digest.as_str()),
        "signed TCB_BUILD_ATTESTATION.json must cryptographically bind workspace_tcb_digest"
    );
    // RFC-0002 CS-35: release panic MUST be "unwind", NEVER "abort".
    assert_eq!(report_a.manifest.cargo_profile_spec.release_panic, "unwind");
    // Host absolute paths must NEVER appear in workspace_path_dependencies.
    for (dep_name, coord) in &report_a
        .manifest
        .cargo_profile_spec
        .workspace_path_dependencies
    {
        assert!(
            !coord.starts_with('/') && !coord.contains('\\'),
            "dependency `{dep_name}` leaked raw host path `{coord}`"
        );
    }

    for core_crate in [
        "oms-contracts",
        "oms-sdk",
        "oms-kernel",
        "oms-runtime",
        "oms-storage-sqlite",
        "oms-memory-local",
        "oms-security-runtime",
        "oms-daemon",
        "oms-model-catalog",
        // Transitive local path-dependency crates MUST be hashed into core_tcb_crates too.
        "oms-confinement",
        "oms-store",
        "oms-wasm-host",
        "oms-redaction-kernel",
        "oms-wire",
        "oms-wit",
        "oms-platform-fs-safe",
        "oms-platform-ipc",
        "oms-platform-user",
        "oms-compaction-kernel",
        "oms-move-kernel",
        "oms-store-kernel",
        "oms-provider-support",
    ] {
        assert!(
            report_a.manifest.core_tcb_crates.contains_key(core_crate),
            "expected runtime linkage-probe TCB to include `{core_crate}`"
        );
        assert!(
            report_a
                .assembled
                .attestation
                .core_tcb_crates
                .contains_key(core_crate),
            "expected signed attestation core_tcb_crates to include `{core_crate}`"
        );
    }

    let cargo_toml = fs::read_to_string(&report_a.assembled.cargo_toml_path).unwrap();
    assert!(cargo_toml.contains("rust-version = \"1.100.1\""));
    assert!(cargo_toml.contains("[profile.release]"));
    assert!(cargo_toml.contains("panic = \"unwind\""));
    assert!(!cargo_toml.contains("panic = \"abort\""));
    assert!(cargo_toml.contains("oms-runtime"));
    assert!(cargo_toml.contains("oms-daemon"));

    let main_rs = fs::read_to_string(&report_a.assembled.main_rs_path).unwrap();
    assert!(!main_rs.contains("interactive_agent_loop"));
    assert!(!main_rs.contains("INTERACTIVE_AGENT_LOOP"));
    assert!(main_rs.contains("pub const PROFILE_KIND: &str = \"runtime_linkage_probe\";"));
    assert!(main_rs.contains("use oms_storage_sqlite as _;"));
    assert!(main_rs.contains("use oms_memory_local as _;"));
    assert!(main_rs.contains("use oms_security_runtime as _;"));
    assert!(main_rs.contains("use oms_daemon as _;"));
    assert!(main_rs.contains("use oms_model_catalog as _;"));
    assert!(main_rs.contains("--print-runtime-manifest"));
    assert!(out_a.path().join(OPERATIONAL_MANIFEST_FILENAME).is_file());
    let raw_manifest_json = fs::read_to_string(&report_a.manifest_path).unwrap();
    assert!(!raw_manifest_json.contains("interactive_agent_loop"));

    // Tampering with workspace_tcb_digest, core_tcb_crates, slots, or release_panic fails closed.
    let mut tampered = OperationalRuntimeBuildManifest::from_json_str(
        &fs::read_to_string(&report_a.manifest_path).unwrap(),
    )
    .unwrap();
    tampered.workspace_tcb_digest = "0".repeat(64);
    assert!(matches!(
        tampered.verify(&report_a.assembled.attestation),
        Err(ProfileBuildError::AttestationVerificationFailed(_))
    ));

    let mut spoofed_panic = report_a.manifest.clone();
    spoofed_panic.cargo_profile_spec.release_panic = "abort".to_owned();
    assert!(matches!(
        spoofed_panic.verify(&report_a.assembled.attestation),
        Err(ProfileBuildError::AttestationVerificationFailed(_))
    ));

    let mut spoofed_slots = report_a.manifest.clone();
    spoofed_slots.slots.clear();
    assert!(matches!(
        spoofed_slots.verify(&report_a.assembled.attestation),
        Err(ProfileBuildError::AttestationVerificationFailed(_))
    ));

    let mut spoofed_core = report_a.manifest.clone();
    spoofed_core.core_tcb_crates.remove("oms-daemon");
    assert!(matches!(
        spoofed_core.verify(&report_a.assembled.attestation),
        Err(ProfileBuildError::AttestationVerificationFailed(_))
    ));
}

#[test]
fn runtime_linkage_probe_without_openai_opt_in_does_not_transitively_link_oms_model_catalog() {
    let profile = operational_profile("ops_no_provider", "oms_ops_no_provider");
    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ops_no_provider".to_owned(),
        approved_by: "release-operator".to_owned(),
        approved_modules: Vec::new(),
    };
    let out = TempDir::new().unwrap();
    let report = assemble_operational_runtime_profile(
        &profile,
        &opt_in,
        out.path(),
        &AssembleOptions::default(),
    )
    .unwrap();

    assert!(
        !report
            .manifest
            .core_tcb_crates
            .contains_key("oms-model-catalog"),
        "oms-model-catalog must NOT be linked when oms-provider-openai is unapproved"
    );
    let cargo_toml = fs::read_to_string(&report.assembled.cargo_toml_path).unwrap();
    assert!(!cargo_toml.contains("oms-model-catalog"));
    assert!(!cargo_toml.contains("oms-provider-openai"));
    assert!(cargo_toml.contains("oms-daemon"));
    assert!(cargo_toml.contains("oms-storage-sqlite"));
    report
        .manifest
        .verify(&report.assembled.attestation)
        .unwrap();
}

#[test]
fn runtime_linkage_probe_profile_rejects_disabled_oms_runtime_fail_closed() {
    let mut profile = operational_profile("ops_no_runtime", "oms_ops_no_runtime");
    profile.link_oms_runtime = false;
    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ops_no_runtime".to_owned(),
        approved_by: "release-operator".to_owned(),
        approved_modules: Vec::new(),
    };
    let out = TempDir::new().unwrap();
    let result = assemble_profile_bundle_with_kind(
        &profile,
        &opt_in,
        out.path(),
        ProfileKind::RuntimeLinkageProbe,
        &AssembleOptions::default(),
    );
    assert!(matches!(
        result,
        Err(ProfileBuildError::InvalidProfileSpec(_))
    ));
}

#[test]
fn runtime_linkage_probe_custom_openai_fork_does_not_link_workspace_catalog_and_detects_catalog_conflict()
 {
    let root = oms_next_root();
    let tmp = TempDir::new().unwrap();

    // Create a minimal safe-Rust custom fork named `oms-provider-openai` outside the workspace path.
    let fork_dir = tmp.path().join("custom-oms-provider-openai");
    fs::create_dir_all(fork_dir.join("src")).unwrap();
    fs::write(
        fork_dir.join("Cargo.toml"),
        "[package]\nname = \"oms-provider-openai\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        fork_dir.join("src/lib.rs"),
        "#![forbid(unsafe_code)]\npub const CUSTOM_FORK: bool = true;\n",
    )
    .unwrap();
    let fork_sha = compute_crate_tcb_digest(&fork_dir).unwrap();

    let mut fork_profile = operational_profile("ops_custom_fork", "oms_ops_custom_fork");
    fork_profile.providers.push(ProfileModuleSpec {
        module_id: "oms/provider-openai-fork".to_owned(),
        crate_name: Some("oms-provider-openai".to_owned()),
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::CrateLink,
        source_path: fork_dir,
        transport: ProfileTransport::TrustedStatic,
        expected_tree_sha256: fork_sha.clone(),
    });
    let fork_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ops_custom_fork".to_owned(),
        approved_by: "release-operator".to_owned(),
        approved_modules: vec![TcbApprovalEntry {
            profile_name: Some("ops_custom_fork".to_owned()),
            module_id: "oms/provider-openai-fork".to_owned(),
            crate_name: "oms-provider-openai".to_owned(),
            approved_tree_sha256: fork_sha,
            allow_build_script: false,
            build_script_sha256: None,
            allow_proc_macro: false,
            allow_unsafe_in_tcb: false,
            approved_constructor_expr: None,
            justification: Some("approved custom openai fork".to_owned()),
        }],
    };
    let out_fork = TempDir::new().unwrap();
    let fork_report = assemble_operational_runtime_profile(
        &fork_profile,
        &fork_opt_in,
        out_fork.path(),
        &AssembleOptions::default(),
    )
    .unwrap();
    assert!(
        !fork_report
            .manifest
            .core_tcb_crates
            .contains_key("oms-model-catalog"),
        "workspace oms-model-catalog must NOT be linked when oms-provider-openai is a custom fork"
    );
    let fork_cargo = fs::read_to_string(&fork_report.assembled.cargo_toml_path).unwrap();
    assert!(!fork_cargo.contains("oms-model-catalog"));

    // Explicit custom-path `oms-model-catalog` alongside workspace `oms-provider-openai` must
    // fail closed on conflicting dependency paths instead of silently overwriting.
    let custom_catalog_dir = tmp.path().join("custom-oms-model-catalog");
    fs::create_dir_all(custom_catalog_dir.join("src")).unwrap();
    fs::write(
        custom_catalog_dir.join("Cargo.toml"),
        "[package]\nname = \"oms-model-catalog\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        custom_catalog_dir.join("src/lib.rs"),
        "#![forbid(unsafe_code)]\npub const CUSTOM_CATALOG: bool = true;\n",
    )
    .unwrap();
    let custom_catalog_sha = compute_crate_tcb_digest(&custom_catalog_dir).unwrap();
    let ws_provider_dir = root.join("oms-provider-openai");
    let ws_provider_sha = compute_crate_tcb_digest(&ws_provider_dir).unwrap();

    let mut conflict_profile = operational_profile("ops_cat_conflict", "oms_ops_cat_conflict");
    conflict_profile.providers.push(ProfileModuleSpec {
        module_id: "oms/provider-openai".to_owned(),
        crate_name: Some("oms-provider-openai".to_owned()),
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::ProviderTrait,
        source_path: ws_provider_dir,
        transport: ProfileTransport::TrustedStatic,
        expected_tree_sha256: ws_provider_sha.clone(),
    });
    conflict_profile.middlewares.push(ProfileModuleSpec {
        module_id: "oms/custom-catalog".to_owned(),
        crate_name: Some("oms-model-catalog".to_owned()),
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::CrateLink,
        source_path: custom_catalog_dir,
        transport: ProfileTransport::TrustedStatic,
        expected_tree_sha256: custom_catalog_sha.clone(),
    });
    let conflict_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ops_cat_conflict".to_owned(),
        approved_by: "release-operator".to_owned(),
        approved_modules: vec![
            TcbApprovalEntry {
                profile_name: Some("ops_cat_conflict".to_owned()),
                module_id: "oms/provider-openai".to_owned(),
                crate_name: "oms-provider-openai".to_owned(),
                approved_tree_sha256: ws_provider_sha,
                allow_build_script: false,
                build_script_sha256: None,
                allow_proc_macro: false,
                allow_unsafe_in_tcb: false,
                approved_constructor_expr: None,
                justification: None,
            },
            TcbApprovalEntry {
                profile_name: Some("ops_cat_conflict".to_owned()),
                module_id: "oms/custom-catalog".to_owned(),
                crate_name: "oms-model-catalog".to_owned(),
                approved_tree_sha256: custom_catalog_sha,
                allow_build_script: false,
                build_script_sha256: None,
                allow_proc_macro: false,
                allow_unsafe_in_tcb: false,
                approved_constructor_expr: None,
                justification: None,
            },
        ],
    };
    let out_conflict = TempDir::new().unwrap();
    let conflict_err = assemble_operational_runtime_profile(
        &conflict_profile,
        &conflict_opt_in,
        out_conflict.path(),
        &AssembleOptions::default(),
    )
    .expect_err("conflicting custom oms-model-catalog path must fail closed");
    assert!(matches!(
        conflict_err,
        ProfileBuildError::InvalidProfileSpec(_)
    ));
}

#[test]
fn runtime_linkage_probe_compiles_binary_and_verifies_print_runtime_manifest_end_to_end() {
    let profile = operational_profile("ops_e2e_compile", "oms_ops_e2e_compile");
    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "ops_e2e_compile".to_owned(),
        approved_by: "release-operator".to_owned(),
        approved_modules: Vec::new(),
    };
    let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let isolated_target_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/e2e-profile-build");
    let out = TempDir::new().unwrap();

    let report = assemble_operational_runtime_profile(
        &profile,
        &opt_in,
        out.path(),
        &AssembleOptions {
            signing_key: Some(signing_key.clone()),
            compile_binary: true,
            release_mode: false,
            cargo_target_dir: Some(isolated_target_dir),
            cargo_bin: None,
            rustc_bin: None,
        },
    )
    .expect("RuntimeLinkageProbe compile_binary=true assembly + verification must succeed");

    let binary_path = report
        .assembled
        .compiled_binary_path
        .as_ref()
        .expect("compiled binary path populated");
    assert!(binary_path.is_file());

    let manifest_out = std::process::Command::new(binary_path)
        .arg("--print-runtime-manifest")
        .output()
        .expect("execute --print-runtime-manifest");
    assert!(manifest_out.status.success());
    let manifest_stdout = std::str::from_utf8(&manifest_out.stdout).unwrap();
    assert!(!manifest_stdout.contains("interactive_agent_loop"));
    let printed_manifest = OperationalRuntimeBuildManifest::from_json_str(manifest_stdout).unwrap();
    printed_manifest
        .verify(&report.assembled.attestation)
        .unwrap();
    assert_eq!(printed_manifest, report.manifest);
    assert_eq!(
        printed_manifest.build_kind,
        ProfileKind::RuntimeLinkageProbe
    );
}

#[test]
fn mutating_single_byte_in_transitive_path_dependency_changes_workspace_tcb_digest() {
    let scratch = TempDir::new().unwrap();
    let contracts_ws = scratch.path().join("oms-contracts");
    let engine_ws = scratch.path().join("oms-engine");
    let platform_ws = scratch.path().join("oms-platform");

    // 1. Minimal workspace `oms-contracts` with workspace-inherited transitive crate `oms-wire`.
    fs::create_dir_all(contracts_ws.join("crates")).unwrap();
    fs::write(
        contracts_ws.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/oms-contracts", "crates/oms-sdk", "crates/oms-wire"]

[workspace.dependencies]
oms-contracts = { path = "crates/oms-contracts" }
oms-wire = { path = "crates/oms-wire" }
"#,
    )
    .unwrap();
    for (name, extra_deps) in [
        ("oms-contracts", ""),
        (
            "oms-sdk",
            "[dependencies]\noms-contracts.workspace = true\noms-wire.workspace = true\n",
        ),
        (
            "oms-wire",
            "[dependencies]\noms-contracts.workspace = true\n",
        ),
    ] {
        let dir = contracts_ws.join("crates").join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{extra_deps}"),
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "#![forbid(unsafe_code)]\npub const MARKER: u8 = 1;\n",
        )
        .unwrap();
    }

    // 2. Minimal workspace `oms-platform` with transitive crate `oms-confinement` (plus a dev-only
    //    crate that must NOT be hashed into `core_tcb_crates`).
    let confinement_dir = platform_ws.join("crates/oms-confinement");
    fs::create_dir_all(confinement_dir.join("src")).unwrap();
    fs::write(
        confinement_dir.join("Cargo.toml"),
        "[package]\nname = \"oms-confinement\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        confinement_dir.join("src/lib.rs"),
        "#![deny(unsafe_code)]\npub const CONFINEMENT_VER: u8 = 1;\n",
    )
    .unwrap();

    let dev_only_dir = engine_ws.join("crates/oms-dev-fixture");
    fs::create_dir_all(dev_only_dir.join("src")).unwrap();
    fs::write(
        dev_only_dir.join("Cargo.toml"),
        "[package]\nname = \"oms-dev-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        dev_only_dir.join("src/lib.rs"),
        "#![forbid(unsafe_code)]\npub const DEV_ONLY: u8 = 1;\n",
    )
    .unwrap();

    // 3. Minimal workspace `oms-engine` linking `oms-confinement` transitively from `oms-runtime`
    //    and `oms-dev-fixture` only in `[dev-dependencies]`.
    fs::create_dir_all(engine_ws.join("crates")).unwrap();
    for (name, extra_deps) in [
        ("oms-kernel", ""),
        (
            "oms-runtime",
            "[dependencies]\noms-confinement = { path = \"../../../oms-platform/crates/oms-confinement\" }\n[dev-dependencies]\noms-dev-fixture = { path = \"../oms-dev-fixture\" }\n",
        ),
        ("oms-storage-sqlite", ""),
        ("oms-memory-local", ""),
        ("oms-security-runtime", ""),
        ("oms-daemon", ""),
    ] {
        let dir = engine_ws.join("crates").join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{extra_deps}"),
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "#![forbid(unsafe_code)]\npub const CORE_OK: bool = true;\n",
        )
        .unwrap();
    }

    let profile = ProfileSpec {
        profile_schema_version: PROFILE_SCHEMA_VERSION.to_owned(),
        profile_name: "transitive_probe".to_owned(),
        binary_name: "oms_transitive_probe".to_owned(),
        engine_workspace_path: engine_ws.clone(),
        contracts_workspace_path: contracts_ws.clone(),
        link_oms_runtime: true,
        providers: Vec::new(),
        memory: None,
        observers: Vec::new(),
        tools: Vec::new(),
        middlewares: Vec::new(),
        frontends: Vec::new(),
    };
    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "transitive_probe".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: Vec::new(),
    };

    let out_initial = TempDir::new().unwrap();
    let initial = assemble_operational_runtime_profile(
        &profile,
        &opt_in,
        out_initial.path(),
        &AssembleOptions::default(),
    )
    .unwrap();
    assert!(
        initial
            .manifest
            .core_tcb_crates
            .contains_key("oms-confinement")
    );
    assert!(initial.manifest.core_tcb_crates.contains_key("oms-wire"));
    assert!(
        !initial
            .manifest
            .core_tcb_crates
            .contains_key("oms-dev-fixture"),
        "[dev-dependencies] crates must not enter core_tcb_crates"
    );

    // Mutate 1 byte in direct-path transitive crate (`oms-confinement`): digest MUST change!
    fs::write(
        confinement_dir.join("src/lib.rs"),
        "#![deny(unsafe_code)]\npub const CONFINEMENT_VER: u8 = 2;\n",
    )
    .unwrap();
    let out_after_confinement = TempDir::new().unwrap();
    let after_confinement = assemble_operational_runtime_profile(
        &profile,
        &opt_in,
        out_after_confinement.path(),
        &AssembleOptions::default(),
    )
    .unwrap();
    assert_ne!(
        initial.manifest.workspace_tcb_digest, after_confinement.manifest.workspace_tcb_digest,
        "1-byte mutation in transitive path dependency must change workspace_tcb_digest"
    );
    assert_ne!(
        initial.assembled.attestation.attestation_sha256,
        after_confinement.assembled.attestation.attestation_sha256,
    );

    // Mutate 1 byte in workspace-inherited transitive crate (`oms-wire`): digest MUST change!
    fs::write(
        contracts_ws.join("crates/oms-wire/src/lib.rs"),
        "#![forbid(unsafe_code)]\npub const MARKER: u8 = 2;\n",
    )
    .unwrap();
    let out_after_wire = TempDir::new().unwrap();
    let after_wire = assemble_operational_runtime_profile(
        &profile,
        &opt_in,
        out_after_wire.path(),
        &AssembleOptions::default(),
    )
    .unwrap();
    assert_ne!(
        after_confinement.manifest.workspace_tcb_digest, after_wire.manifest.workspace_tcb_digest,
        "1-byte mutation in workspace-inherited transitive crate must change workspace_tcb_digest"
    );

    // Mutate 1 byte in `[dev-dependencies]` crate: digest MUST stay unchanged!
    fs::write(
        dev_only_dir.join("src/lib.rs"),
        "#![forbid(unsafe_code)]\npub const DEV_ONLY: u8 = 9;\n",
    )
    .unwrap();
    let out_after_dev = TempDir::new().unwrap();
    let after_dev = assemble_operational_runtime_profile(
        &profile,
        &opt_in,
        out_after_dev.path(),
        &AssembleOptions::default(),
    )
    .unwrap();
    assert_eq!(
        after_wire.manifest.workspace_tcb_digest, after_dev.manifest.workspace_tcb_digest,
        "[dev-dependencies] mutation must not alter workspace_tcb_digest"
    );
}

#[cfg(unix)]
#[test]
fn trailing_slash_symlink_paths_are_rejected_for_output_dir_and_source_crates() {
    use std::os::unix::fs::symlink;

    use oms_profile_builder::{assemble_profile_bundle, audit_crate_tcb};

    let scratch = TempDir::new().unwrap();
    let real_out = scratch.path().join("real_out");
    fs::create_dir_all(&real_out).unwrap();
    let symlink_out = scratch.path().join("symlink_out");
    symlink(&real_out, &symlink_out).unwrap();

    let profile = operational_profile("symlink_guard", "oms_symlink_guard");
    let opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "symlink_guard".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: Vec::new(),
    };

    for trailing in [
        PathBuf::from(format!("{}/", symlink_out.display())),
        PathBuf::from(format!("{}/.", symlink_out.display())),
    ] {
        let bundle_err =
            assemble_profile_bundle(&profile, &opt_in, &trailing, &AssembleOptions::default())
                .expect_err(
                    "assemble_profile_bundle must reject trailing-slash symlink output_dir",
                );
        assert!(
            matches!(bundle_err, ProfileBuildError::SymlinkRejected { .. }),
            "expected SymlinkRejected for {}, got {bundle_err:?}",
            trailing.display()
        );

        let ops_err = assemble_operational_runtime_profile(
            &profile,
            &opt_in,
            &trailing,
            &AssembleOptions::default(),
        )
        .expect_err(
            "assemble_operational_runtime_profile must reject trailing-slash symlink output_dir",
        );
        assert!(
            matches!(ops_err, ProfileBuildError::SymlinkRejected { .. }),
            "expected SymlinkRejected for {}, got {ops_err:?}",
            trailing.display()
        );
        assert!(
            fs::read_dir(&real_out).unwrap().next().is_none(),
            "symlink target directory must remain completely empty"
        );
    }

    // Symlinked `source_path` with trailing `/` must fail closed in both `audit_crate_tcb` and
    // profile assembly.
    let real_crate = scratch.path().join("real_crate");
    fs::create_dir_all(real_crate.join("src")).unwrap();
    fs::write(
        real_crate.join("Cargo.toml"),
        "[package]\nname = \"real_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(real_crate.join("src/lib.rs"), "#![forbid(unsafe_code)]\n").unwrap();
    let digest = compute_crate_tcb_digest(&real_crate).unwrap();

    let symlink_crate = scratch.path().join("symlink_crate");
    symlink(&real_crate, &symlink_crate).unwrap();
    let symlink_crate_trailing = PathBuf::from(format!("{}/", symlink_crate.display()));

    let audit_err = audit_crate_tcb(&symlink_crate_trailing)
        .expect_err("audit_crate_tcb must reject trailing-slash symlink crate");
    assert!(matches!(
        audit_err,
        ProfileBuildError::SymlinkRejected { .. }
    ));

    let mut static_profile = operational_profile("symlink_crate_prof", "oms_symlink_crate_prof");
    static_profile.tools.push(ProfileModuleSpec {
        module_id: "oms/symlink-tool".to_owned(),
        crate_name: Some("real_crate".to_owned()),
        source_path: symlink_crate_trailing,
        transport: ProfileTransport::TrustedStatic,
        expected_tree_sha256: digest.clone(),
        rust_constructor_expr: None,
        registration_adapter: RegistrationAdapterKind::CrateLink,
    });
    let static_opt_in = TcbOptInManifest {
        opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
        profile_name: "symlink_crate_prof".to_owned(),
        approved_by: "secops@oms.local".to_owned(),
        approved_modules: vec![TcbApprovalEntry {
            profile_name: None,
            module_id: "oms/symlink-tool".to_owned(),
            crate_name: "real_crate".to_owned(),
            approved_tree_sha256: digest,
            allow_build_script: false,
            build_script_sha256: None,
            allow_proc_macro: false,
            allow_unsafe_in_tcb: false,
            approved_constructor_expr: None,
            justification: None,
        }],
    };
    let good_out = scratch.path().join("good_out");
    let asm_err = assemble_profile_bundle(
        &static_profile,
        &static_opt_in,
        &good_out,
        &AssembleOptions::default(),
    )
    .expect_err("profile assembly must reject trailing-slash symlink source_path");
    assert!(matches!(asm_err, ProfileBuildError::SymlinkRejected { .. }));
}
