//! Integration tests for [`ProfileBuildKind::OperationalRuntime`] workspace Cargo profile
//! generation, operational build manifest verification, and deterministic workspace TCB digests.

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
    PROFILE_KIND_OPERATIONAL_RUNTIME, PROFILE_SCHEMA_VERSION, ProfileBuildError, ProfileBuildKind,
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
fn operational_runtime_profile_emits_validated_cargo_spec_manifest_and_signed_tcb_digest() {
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

    assert_eq!(report_a.build_kind, ProfileBuildKind::OperationalRuntime);
    assert_eq!(
        report_a.assembled.attestation.profile_kind,
        PROFILE_KIND_OPERATIONAL_RUNTIME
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
    // Honest capability flag: linkage-probe operational bundle is not an interactive agent loop.
    assert!(!report_a.manifest.interactive_agent_loop);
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
    ] {
        assert!(
            report_a.manifest.core_tcb_crates.contains_key(core_crate),
            "expected operational runtime TCB to include `{core_crate}`"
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
    assert!(main_rs.contains("INTERACTIVE_AGENT_LOOP: bool = false"));
    assert!(main_rs.contains("use oms_storage_sqlite as _;"));
    assert!(main_rs.contains("use oms_memory_local as _;"));
    assert!(main_rs.contains("use oms_security_runtime as _;"));
    assert!(main_rs.contains("use oms_daemon as _;"));
    assert!(main_rs.contains("use oms_model_catalog as _;"));
    assert!(main_rs.contains("--print-runtime-manifest"));
    assert!(out_a.path().join(OPERATIONAL_MANIFEST_FILENAME).is_file());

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
fn operational_runtime_without_openai_opt_in_does_not_transitively_link_oms_model_catalog() {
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
fn operational_runtime_profile_rejects_disabled_oms_runtime_fail_closed() {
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
        ProfileBuildKind::OperationalRuntime,
        &AssembleOptions::default(),
    );
    assert!(matches!(
        result,
        Err(ProfileBuildError::InvalidProfileSpec(_))
    ));
}
