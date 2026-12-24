//! The assembly steps, from the opt-in checks to the written profile bundle.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use ed25519_dalek::SigningKey;

use super::{
    binary_check::compile_and_verify_profile_binary,
    codegen::{CodegenModuleEntry, render_cargo_toml, render_main_rs},
    confined_artifact::validate_confined_artifact,
    operational::{
        OPERATIONAL_MANIFEST_FILENAME, OPERATIONAL_MANIFEST_SCHEMA_VERSION,
        OperationalRuntimeBuildManifest, OperationalSlotRecord, WorkspaceCargoProfileSpec,
    },
    output_files::{
        canonicalize_rejecting_symlink, ensure_dir_not_symlink, write_file_rejecting_symlink,
        write_readonly_artifact_rejecting_symlink,
    },
    toolchain::query_rustc_version,
};
use crate::{
    attestation::{
        ATTESTATION_SCHEMA_VERSION, BundledConfinedArtifactRecord, StaticTcbCrateRecord,
        TcbBuildAttestation, TcbBuildAttestationPayload,
    },
    error::ProfileBuildError,
    opt_in::{TcbOptInManifest, verify_static_module_against_opt_in},
    spec::{
        PROFILE_SCHEMA_VERSION, ProfileBuildKind, ProfileSpec, ProfileTransport,
        RegistrationAdapterKind,
    },
    tcb_audit::compute_crate_tcb_digest,
};

/// Configuration options for [`assemble_profile_bundle`].
#[derive(Debug, Clone, Default)]
pub struct AssembleOptions {
    /// Optional Ed25519 signing key to sign `TCB_BUILD_ATTESTATION.json`.
    pub signing_key: Option<SigningKey>,
    /// When `true`, invokes `cargo build` on the generated crate and verifies
    /// `<binary> --print-attestation` and `<binary> --list-modules`.
    pub compile_binary: bool,
    /// Compile with `--release` when `compile_binary` is `true` (defaults to `false`).
    pub release_mode: bool,
    /// Optional explicit `CARGO_TARGET_DIR` for profile compilation (defaults to `<output_dir>/target`,
    /// never touching `oms-engine/target`).
    pub cargo_target_dir: Option<PathBuf>,
    /// Optional explicit `cargo` executable path.
    pub cargo_bin: Option<PathBuf>,
    /// Optional explicit `rustc` executable path.
    pub rustc_bin: Option<PathBuf>,
}

/// Summary report returned upon successful profile bundle assembly (and optional compilation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledProfileReport {
    pub output_dir: PathBuf,
    pub cargo_toml_path: PathBuf,
    pub main_rs_path: PathBuf,
    pub attestation_path: PathBuf,
    pub attestation: TcbBuildAttestation,
    pub bundled_artifact_paths: Vec<PathBuf>,
    pub compiled_binary_path: Option<PathBuf>,
}

#[derive(Debug)]
struct StagedConfinedArtifact {
    rel_path: String,
    transport: ProfileTransport,
    bytes: Vec<u8>,
}

/// Verify TCB opt-ins, audit all static source trees and confined artifacts, emit a deterministic
/// single-binary Rust crate + `TCB_BUILD_ATTESTATION.json` into `output_dir`, and optionally
/// compile and smoke-test the resulting binary.
pub fn assemble_profile_bundle(
    profile: &ProfileSpec,
    opt_in: &TcbOptInManifest,
    output_dir: &Path,
    options: &AssembleOptions,
) -> Result<AssembledProfileReport, ProfileBuildError> {
    assemble_profile_bundle_with_kind(
        profile,
        opt_in,
        output_dir,
        ProfileBuildKind::LinkageProbeAttestation,
        options,
    )
}

/// Assemble either a [`ProfileBuildKind::LinkageProbeAttestation`] or
/// [`ProfileBuildKind::OperationalRuntime`] profile bundle into `output_dir`.
pub fn assemble_profile_bundle_with_kind(
    profile: &ProfileSpec,
    opt_in: &TcbOptInManifest,
    output_dir: &Path,
    build_kind: ProfileBuildKind,
    options: &AssembleOptions,
) -> Result<AssembledProfileReport, ProfileBuildError> {
    profile.validate()?;
    opt_in.validate()?;

    if build_kind.is_operational_runtime() && !profile.link_oms_runtime {
        return Err(ProfileBuildError::InvalidProfileSpec(
            "OperationalRuntime profile builds require `link_oms_runtime = true`".to_owned(),
        ));
    }

    // If the profile has zero TrustedStatic modules, still enforce opt-in profile_name consistency.
    let has_static_modules = profile
        .all_modules()
        .iter()
        .any(|(_, module)| module.transport == ProfileTransport::TrustedStatic);
    if !has_static_modules && opt_in.profile_name != profile.profile_name {
        return Err(ProfileBuildError::InvalidOptInManifest(format!(
            "tcb-opt-in.toml profile_name `{}` does not match oms-profile.toml profile_name `{}`",
            opt_in.profile_name, profile.profile_name
        )));
    }

    // 1. Resolve and audit core OMS workspace paths & TCB crates (including Verus `oms-kernel`).
    let contracts_ws = canonicalize_rejecting_symlink(&profile.contracts_workspace_path)?;
    let engine_ws = canonicalize_rejecting_symlink(&profile.engine_workspace_path)?;

    let oms_contracts_dir = contracts_ws.join("crates/oms-contracts");
    let oms_sdk_dir = contracts_ws.join("crates/oms-sdk");
    let oms_kernel_dir = engine_ws.join("crates/oms-kernel");
    let oms_runtime_dir = engine_ws.join("crates/oms-runtime");

    let oms_contracts_sha = compute_crate_tcb_digest(&oms_contracts_dir)?;
    let oms_sdk_sha = compute_crate_tcb_digest(&oms_sdk_dir)?;
    let verus_kernel_tree_sha256 = compute_crate_tcb_digest(&oms_kernel_dir)?;

    let mut core_tcb_crates = BTreeMap::new();
    core_tcb_crates.insert("oms-contracts".to_owned(), oms_contracts_sha);
    core_tcb_crates.insert("oms-kernel".to_owned(), verus_kernel_tree_sha256.clone());
    core_tcb_crates.insert("oms-sdk".to_owned(), oms_sdk_sha);

    let mut cargo_path_deps: BTreeMap<String, PathBuf> = BTreeMap::new();
    cargo_path_deps.insert("oms-contracts".to_owned(), oms_contracts_dir);
    cargo_path_deps.insert("oms-sdk".to_owned(), oms_sdk_dir);

    if profile.link_oms_runtime {
        let oms_runtime_sha = compute_crate_tcb_digest(&oms_runtime_dir)?;
        core_tcb_crates.insert("oms-runtime".to_owned(), oms_runtime_sha);
        cargo_path_deps.insert("oms-runtime".to_owned(), oms_runtime_dir);
    }

    if build_kind.is_operational_runtime() {
        for crate_name in [
            "oms-storage-sqlite",
            "oms-memory-local",
            "oms-security-runtime",
            "oms-daemon",
            "oms-model-catalog",
        ] {
            let crate_dir = engine_ws.join("crates").join(crate_name);
            let crate_sha = compute_crate_tcb_digest(&crate_dir)?;
            core_tcb_crates.insert(crate_name.to_owned(), crate_sha);
            cargo_path_deps.insert(crate_name.to_owned(), crate_dir);
        }
    }

    // 2. Query rustc version string deterministically.
    let rustc_version = query_rustc_version(options.rustc_bin.as_deref())?;

    // 3. Verify all declared modules in memory BEFORE writing anything to `output_dir` (fail-closed!).
    let mut static_tcb_crates = Vec::new();
    let mut bundled_confined_artifacts = Vec::new();
    let mut staged_artifacts: Vec<StagedConfinedArtifact> = Vec::new();
    let mut codegen_entries: Vec<CodegenModuleEntry> = Vec::new();
    let mut linked_static_crate_idents: BTreeMap<String, String> = BTreeMap::new();

    for (slot_kind, module) in profile.all_modules() {
        match module.transport {
            ProfileTransport::TrustedStatic => {
                let verified =
                    verify_static_module_against_opt_in(&profile.profile_name, module, opt_in)?;
                let crate_ident = module.rust_crate_ident()?;
                let canonical_crate_dir = canonicalize_rejecting_symlink(&module.source_path)?;

                if let Some(existing_dir) = cargo_path_deps.get(&verified.audit.crate_name) {
                    if existing_dir != &canonical_crate_dir {
                        return Err(ProfileBuildError::InvalidProfileSpec(format!(
                            "static crate `{}` resolves to conflicting paths `{}` and `{}`",
                            verified.audit.crate_name,
                            existing_dir.display(),
                            canonical_crate_dir.display()
                        )));
                    }
                } else {
                    cargo_path_deps.insert(verified.audit.crate_name.clone(), canonical_crate_dir);
                }
                linked_static_crate_idents
                    .insert(verified.audit.crate_name.clone(), crate_ident.clone());

                static_tcb_crates.push(StaticTcbCrateRecord {
                    module_id: module.module_id.clone(),
                    slot: slot_kind.as_str().to_owned(),
                    crate_name: verified.audit.crate_name.clone(),
                    crate_version: verified.audit.crate_version.clone(),
                    tree_sha256: verified.audit.tree_sha256.clone(),
                    forbids_unsafe: verified.audit.forbids_unsafe,
                    allow_unsafe_in_tcb: verified.approval.allow_unsafe_in_tcb,
                    has_build_rs: verified.audit.has_build_rs,
                    build_script_sha256: verified.audit.build_script_sha256.clone(),
                    is_proc_macro: verified.audit.is_proc_macro,
                    rust_constructor_expr: module.rust_constructor_expr.clone(),
                });

                codegen_entries.push(CodegenModuleEntry {
                    module_id: module.module_id.clone(),
                    slot_kind,
                    transport: module.transport,
                    crate_name: Some(verified.audit.crate_name),
                    crate_ident: Some(crate_ident),
                    rust_constructor_expr: module.rust_constructor_expr.clone(),
                    registration_adapter: module.registration_adapter,
                    verified_sha256: verified.audit.tree_sha256,
                    bundled_rel_path: None,
                });
            }
            ProfileTransport::ConfinedComponent | ProfileTransport::ConfinedNative => {
                let (actual_sha256, bytes, file_name) = validate_confined_artifact(module)?;
                let bundled_rel_path = format!("bundled_artifacts/{actual_sha256}/{file_name}");

                bundled_confined_artifacts.push(BundledConfinedArtifactRecord {
                    module_id: module.module_id.clone(),
                    slot: slot_kind.as_str().to_owned(),
                    trust_class: module.transport.trust_class(),
                    transport: module.transport.module_transport(),
                    sha256: actual_sha256.clone(),
                    byte_len: bytes.len() as u64,
                    bundled_rel_path: bundled_rel_path.clone(),
                });

                staged_artifacts.push(StagedConfinedArtifact {
                    rel_path: bundled_rel_path.clone(),
                    transport: module.transport,
                    bytes,
                });

                let default_adapter =
                    if module.registration_adapter == RegistrationAdapterKind::CrateLink {
                        match module.transport {
                            ProfileTransport::ConfinedComponent => {
                                RegistrationAdapterKind::ConfinedComponentBundle
                            }
                            ProfileTransport::ConfinedNative => {
                                RegistrationAdapterKind::ConfinedNativeBundle
                            }
                            ProfileTransport::TrustedStatic => RegistrationAdapterKind::CrateLink,
                        }
                    } else {
                        module.registration_adapter
                    };

                codegen_entries.push(CodegenModuleEntry {
                    module_id: module.module_id.clone(),
                    slot_kind,
                    transport: module.transport,
                    crate_name: None,
                    crate_ident: None,
                    rust_constructor_expr: None,
                    registration_adapter: default_adapter,
                    verified_sha256: actual_sha256,
                    bundled_rel_path: Some(bundled_rel_path),
                });
            }
        }
    }

    if cargo_path_deps.contains_key(&profile.binary_name) {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "binary_name `{}` collides with linked dependency crate name `{}`",
            profile.binary_name, profile.binary_name
        )));
    }

    // 4. Build and optionally sign `TCB_BUILD_ATTESTATION.json`.
    let attestation = TcbBuildAttestation::build_and_sign(
        TcbBuildAttestationPayload {
            attestation_schema_version: ATTESTATION_SCHEMA_VERSION.to_owned(),
            profile_schema_version: PROFILE_SCHEMA_VERSION.to_owned(),
            profile_kind: build_kind.as_str().to_owned(),
            profile_name: profile.profile_name.clone(),
            binary_name: profile.binary_name.clone(),
            rustc_version,
            verus_kernel_tree_sha256,
            core_tcb_crates,
            static_tcb_crates,
            bundled_confined_artifacts,
        },
        options.signing_key.as_ref(),
    )?;
    let attestation_json = attestation.to_deterministic_json_string()?;

    // 4b. When building `OperationalRuntime`, build the validated workspace Cargo profile spec +
    //     build manifest + workspace TCB digest.
    let operational_manifest_json = if build_kind.is_operational_runtime() {
        let mut dep_paths = BTreeMap::new();
        for (crate_name, dep_path) in &cargo_path_deps {
            let path_str = dep_path.to_str().ok_or_else(|| {
                ProfileBuildError::InvalidProfileSpec(format!(
                    "non-UTF-8 dependency path `{}`",
                    dep_path.display()
                ))
            })?;
            dep_paths.insert(crate_name.clone(), path_str.to_owned());
        }
        let slots: Vec<OperationalSlotRecord> = codegen_entries
            .iter()
            .map(|entry| OperationalSlotRecord {
                module_id: entry.module_id.clone(),
                slot: entry.slot_kind.as_str().to_owned(),
                transport: entry.transport.as_str().to_owned(),
                crate_name: entry.crate_name.clone(),
                sha256: entry.verified_sha256.clone(),
                bundled_rel_path: entry.bundled_rel_path.clone(),
            })
            .collect();
        let mut manifest = OperationalRuntimeBuildManifest {
            manifest_schema_version: OPERATIONAL_MANIFEST_SCHEMA_VERSION.to_owned(),
            build_kind,
            profile_name: profile.profile_name.clone(),
            binary_name: profile.binary_name.clone(),
            interactive_agent_loop: true,
            attestation_sha256: attestation.attestation_sha256.clone(),
            verus_kernel_tree_sha256: attestation.verus_kernel_tree_sha256.clone(),
            workspace_tcb_digest: String::new(),
            core_tcb_crates: attestation.core_tcb_crates.clone(),
            cargo_profile_spec: WorkspaceCargoProfileSpec {
                package_name: profile.binary_name.clone(),
                binary_name: profile.binary_name.clone(),
                edition: "2021".to_owned(),
                rust_version: "1.100.1".to_owned(),
                workspace_path_dependencies: dep_paths,
                release_opt_level: "3".to_owned(),
                release_lto: "thin".to_owned(),
                release_panic: "abort".to_owned(),
            },
            slots,
        };
        manifest.workspace_tcb_digest = manifest.compute_workspace_tcb_digest()?;
        manifest.verify(&attestation)?;
        Some(manifest.to_deterministic_json_string()?)
    } else {
        None
    };

    // 5. Render deterministic `Cargo.toml` and `src/main.rs` in memory.
    let cargo_toml_text = render_cargo_toml(profile, &cargo_path_deps, build_kind)?;
    let main_rs_text = render_main_rs(
        profile,
        build_kind,
        &linked_static_crate_idents,
        &codegen_entries,
        &attestation.attestation_sha256,
    )?;

    // 6. Emit files cleanly into `output_dir` (rejecting symlinked output directories/files).
    ensure_dir_not_symlink(output_dir)?;
    let src_dir = output_dir.join("src");
    ensure_dir_not_symlink(&src_dir)?;

    let cargo_toml_path = output_dir.join("Cargo.toml");
    let main_rs_path = src_dir.join("main.rs");
    let attestation_path = output_dir.join("TCB_BUILD_ATTESTATION.json");

    write_file_rejecting_symlink(&attestation_path, attestation_json.as_bytes())?;
    if let Some(manifest_json) = operational_manifest_json {
        let manifest_path = output_dir.join(OPERATIONAL_MANIFEST_FILENAME);
        write_file_rejecting_symlink(&manifest_path, manifest_json.as_bytes())?;
    }
    write_file_rejecting_symlink(&cargo_toml_path, cargo_toml_text.as_bytes())?;
    write_file_rejecting_symlink(&main_rs_path, main_rs_text.as_bytes())?;

    let mut bundled_artifact_paths = Vec::with_capacity(staged_artifacts.len());
    if !staged_artifacts.is_empty() {
        let base_bundle_dir = output_dir.join("bundled_artifacts");
        ensure_dir_not_symlink(&base_bundle_dir)?;
        for artifact in &staged_artifacts {
            let dest_path = output_dir.join(&artifact.rel_path);
            if let Some(parent) = dest_path.parent() {
                ensure_dir_not_symlink(parent)?;
            }
            write_readonly_artifact_rejecting_symlink(
                &dest_path,
                &artifact.bytes,
                artifact.transport,
            )?;
            bundled_artifact_paths.push(dest_path);
        }
    }

    // 7. Optionally compile the generated binary crate and verify `--print-attestation` & `--list-modules`.
    let compiled_binary_path = if options.compile_binary {
        let bin_path = compile_and_verify_profile_binary(
            profile,
            build_kind,
            &cargo_toml_path,
            output_dir,
            &attestation,
            &codegen_entries,
            options,
        )?;
        Some(bin_path)
    } else {
        None
    };

    Ok(AssembledProfileReport {
        output_dir: output_dir.to_path_buf(),
        cargo_toml_path,
        main_rs_path,
        attestation_path,
        attestation,
        bundled_artifact_paths,
        compiled_binary_path,
    })
}
