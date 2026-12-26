//! The assembly steps, from the opt-in checks to the written profile bundle.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use ed25519_dalek::SigningKey;

use super::{
    binary_check::{
        AuditedCrateExpectation, BinaryVerifyContext, GeneratedFileExpectation,
        compile_and_verify_profile_binary,
    },
    codegen::{CodegenModuleEntry, render_cargo_toml, render_main_rs},
    confined_artifact::validate_confined_artifact,
    operational::{
        OPERATIONAL_MANIFEST_FILENAME, OPERATIONAL_MANIFEST_SCHEMA_VERSION,
        OperationalRuntimeBuildManifest, OperationalSlotRecord, REQUIRED_RELEASE_PANIC_STRATEGY,
        WorkspaceCargoProfileSpec,
    },
    output_files::{
        canonicalize_rejecting_symlink, ensure_dir_not_symlink, strip_trailing_separators,
        write_file_rejecting_symlink, write_readonly_artifact_rejecting_symlink,
    },
    toolchain::query_rustc_version,
    transitive_tcb::discover_and_audit_transitive_tcb_crates,
};
use crate::{
    attestation::{
        ATTESTATION_SCHEMA_VERSION, BundledConfinedArtifactRecord, StaticTcbCrateRecord,
        TcbBuildAttestation, TcbBuildAttestationPayload,
    },
    error::ProfileBuildError,
    opt_in::{TcbOptInManifest, verify_static_module_against_opt_in},
    spec::{
        PROFILE_SCHEMA_VERSION, ProfileKind, ProfileSpec, ProfileTransport, RegistrationAdapterKind,
    },
    tcb_audit::{audit_crate_tcb, sha256_hex},
};

/// Configuration options for [`assemble_profile_bundle`].
#[derive(Debug, Clone, Default)]
pub struct AssembleOptions {
    /// Optional Ed25519 signing key to sign `TCB_BUILD_ATTESTATION.json`.
    pub signing_key: Option<SigningKey>,
    /// When `true`, invokes `cargo build` on the generated crate and verifies
    /// `<binary> --print-attestation`, `--list-modules`, `--describe`, and (for
    /// `RuntimeLinkageProbe`) `--print-runtime-manifest`.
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

/// Audit a core or operational workspace crate fail-closed:
/// - Rejects symlinks on the crate directory (caller already verified parent `crates/`).
/// - Runs full `audit_crate_tcb` (not merely `compute_crate_tcb_digest`).
/// - Enforces exact `crate_name`, zero `build.rs`, zero `proc-macro`, and strict safe Rust
///   (`#![forbid(unsafe_code)]`, zero `allow(unsafe_code)`, zero `unsafe` tokens).
fn audit_core_tcb_crate(
    parent_crates_dir: &Path,
    expected_crate_name: &str,
) -> Result<(PathBuf, String), ProfileBuildError> {
    let crate_dir = canonicalize_rejecting_symlink(&parent_crates_dir.join(expected_crate_name))?;
    let audit = audit_crate_tcb(&crate_dir)?;
    if audit.crate_name != expected_crate_name {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "core crate directory `{}` declares `[package].name = `{}` (expected `{expected_crate_name}`)",
            crate_dir.display(),
            audit.crate_name
        )));
    }
    if audit.has_build_rs {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "core TCB crate `{expected_crate_name}` must not contain a build script"
        )));
    }
    if audit.is_proc_macro {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "core TCB crate `{expected_crate_name}` must not be a proc-macro crate"
        )));
    }
    if !audit.is_strictly_safe_rust() {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "core TCB crate `{expected_crate_name}` failed strict safe-Rust audit (forbids_unsafe={}, allows_unsafe_attr={}, has_unsafe_token={})",
            audit.forbids_unsafe, audit.allows_unsafe_attr, audit.has_unsafe_token
        )));
    }
    Ok((crate_dir, audit.tree_sha256))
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
        ProfileKind::LinkageProbeAttestation,
        options,
    )
}

/// Assemble either a [`ProfileKind::LinkageProbeAttestation`] or
/// [`ProfileKind::RuntimeLinkageProbe`] profile bundle into `output_dir`.
pub fn assemble_profile_bundle_with_kind(
    profile: &ProfileSpec,
    opt_in: &TcbOptInManifest,
    output_dir: &Path,
    build_kind: ProfileKind,
    options: &AssembleOptions,
) -> Result<AssembledProfileReport, ProfileBuildError> {
    profile.validate()?;
    opt_in.validate()?;

    if build_kind.is_runtime_linkage_probe() && !profile.link_oms_runtime {
        return Err(ProfileBuildError::InvalidProfileSpec(
            "RuntimeLinkageProbe profile builds require `link_oms_runtime = true`".to_owned(),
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

    // 1. Resolve and audit core OMS workspace paths & intermediate `crates/` directories against
    //    symlinks, then fully audit core TCB crates (including Verus `oms-kernel`).
    let contracts_ws = canonicalize_rejecting_symlink(&profile.contracts_workspace_path)?;
    let engine_ws = canonicalize_rejecting_symlink(&profile.engine_workspace_path)?;
    let contracts_crates_dir = canonicalize_rejecting_symlink(&contracts_ws.join("crates"))?;
    let engine_crates_dir = canonicalize_rejecting_symlink(&engine_ws.join("crates"))?;

    let (oms_contracts_dir, oms_contracts_sha) =
        audit_core_tcb_crate(&contracts_crates_dir, "oms-contracts")?;
    let (oms_sdk_dir, oms_sdk_sha) = audit_core_tcb_crate(&contracts_crates_dir, "oms-sdk")?;
    let (oms_kernel_dir, verus_kernel_tree_sha256) =
        audit_core_tcb_crate(&engine_crates_dir, "oms-kernel")?;

    let mut audited_crates: Vec<AuditedCrateExpectation> = vec![
        AuditedCrateExpectation {
            module_id: "core/oms-contracts".to_owned(),
            crate_name: "oms-contracts".to_owned(),
            source_dir: oms_contracts_dir.clone(),
            expected_tree_sha256: oms_contracts_sha.clone(),
            strict_tcb_audit: true,
        },
        AuditedCrateExpectation {
            module_id: "core/oms-sdk".to_owned(),
            crate_name: "oms-sdk".to_owned(),
            source_dir: oms_sdk_dir.clone(),
            expected_tree_sha256: oms_sdk_sha.clone(),
            strict_tcb_audit: true,
        },
        AuditedCrateExpectation {
            module_id: "core/oms-kernel".to_owned(),
            crate_name: "oms-kernel".to_owned(),
            source_dir: oms_kernel_dir,
            expected_tree_sha256: verus_kernel_tree_sha256.clone(),
            strict_tcb_audit: true,
        },
    ];

    let mut core_tcb_crates = BTreeMap::new();
    core_tcb_crates.insert("oms-contracts".to_owned(), oms_contracts_sha);
    core_tcb_crates.insert("oms-kernel".to_owned(), verus_kernel_tree_sha256.clone());
    core_tcb_crates.insert("oms-sdk".to_owned(), oms_sdk_sha);

    let mut cargo_path_deps: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut logical_dep_coords: BTreeMap<String, String> = BTreeMap::new();
    cargo_path_deps.insert("oms-contracts".to_owned(), oms_contracts_dir);
    logical_dep_coords.insert(
        "oms-contracts".to_owned(),
        "oms-contracts/crates/oms-contracts".to_owned(),
    );
    cargo_path_deps.insert("oms-sdk".to_owned(), oms_sdk_dir);
    logical_dep_coords.insert(
        "oms-sdk".to_owned(),
        "oms-contracts/crates/oms-sdk".to_owned(),
    );

    if profile.link_oms_runtime {
        let (oms_runtime_dir, oms_runtime_sha) =
            audit_core_tcb_crate(&engine_crates_dir, "oms-runtime")?;
        audited_crates.push(AuditedCrateExpectation {
            module_id: "core/oms-runtime".to_owned(),
            crate_name: "oms-runtime".to_owned(),
            source_dir: oms_runtime_dir.clone(),
            expected_tree_sha256: oms_runtime_sha.clone(),
            strict_tcb_audit: true,
        });
        core_tcb_crates.insert("oms-runtime".to_owned(), oms_runtime_sha);
        cargo_path_deps.insert("oms-runtime".to_owned(), oms_runtime_dir);
        logical_dep_coords.insert(
            "oms-runtime".to_owned(),
            "oms-engine/crates/oms-runtime".to_owned(),
        );
    }

    let mut linked_operational_crate_idents: Vec<String> = Vec::new();
    if build_kind.is_runtime_linkage_probe() {
        for crate_name in [
            "oms-storage-sqlite",
            "oms-memory-local",
            "oms-security-runtime",
            "oms-daemon",
        ] {
            let (crate_dir, crate_sha) = audit_core_tcb_crate(&engine_crates_dir, crate_name)?;
            audited_crates.push(AuditedCrateExpectation {
                module_id: format!("core/{crate_name}"),
                crate_name: crate_name.to_owned(),
                source_dir: crate_dir.clone(),
                expected_tree_sha256: crate_sha.clone(),
                strict_tcb_audit: true,
            });
            core_tcb_crates.insert(crate_name.to_owned(), crate_sha);
            cargo_path_deps.insert(crate_name.to_owned(), crate_dir);
            logical_dep_coords.insert(
                crate_name.to_owned(),
                format!("oms-engine/crates/{crate_name}"),
            );
            linked_operational_crate_idents.push(crate_name.replace('-', "_"));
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
                    cargo_path_deps.insert(
                        verified.audit.crate_name.clone(),
                        canonical_crate_dir.clone(),
                    );
                    logical_dep_coords.insert(
                        verified.audit.crate_name.clone(),
                        format!("static-module/{}", verified.audit.crate_name),
                    );
                }
                audited_crates.push(AuditedCrateExpectation {
                    module_id: module.module_id.clone(),
                    crate_name: verified.audit.crate_name.clone(),
                    source_dir: canonical_crate_dir,
                    expected_tree_sha256: verified.audit.tree_sha256.clone(),
                    strict_tcb_audit: true,
                });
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

    // `oms-model-catalog` unconditionally depends on `../../../oms-provider-openai` relative to
    // `oms-engine/crates/oms-model-catalog`. Only link workspace `oms-model-catalog` into
    // `RuntimeLinkageProbe` when the operator explicitly declared and approved that exact
    // workspace `oms-provider-openai` crate as `TrustedStatic` (never pulling in the workspace
    // provider when a custom-path fork was approved, and never silently overwriting an explicit
    // custom `oms-model-catalog` dependency path).
    if build_kind.is_runtime_linkage_probe()
        && static_tcb_crates
            .iter()
            .any(|rec| rec.crate_name == "oms-provider-openai")
    {
        let workspace_catalog_candidate = engine_crates_dir.join("oms-model-catalog");
        let expected_workspace_openai = canonicalize_rejecting_symlink(
            &workspace_catalog_candidate.join("../../../oms-provider-openai"),
        )
        .ok();
        let approved_openai_matches_workspace =
            expected_workspace_openai
                .as_ref()
                .is_some_and(|expected_dir| {
                    cargo_path_deps.get("oms-provider-openai") == Some(expected_dir)
                });

        if approved_openai_matches_workspace {
            let (catalog_dir, catalog_sha) =
                audit_core_tcb_crate(&engine_crates_dir, "oms-model-catalog")?;
            if let Some(existing_dir) = cargo_path_deps.get("oms-model-catalog") {
                if existing_dir != &catalog_dir {
                    return Err(ProfileBuildError::InvalidProfileSpec(format!(
                        "static crate `oms-model-catalog` resolves to conflicting paths `{}` and `{}`",
                        existing_dir.display(),
                        catalog_dir.display()
                    )));
                }
            } else {
                cargo_path_deps.insert("oms-model-catalog".to_owned(), catalog_dir.clone());
                logical_dep_coords.insert(
                    "oms-model-catalog".to_owned(),
                    "oms-engine/crates/oms-model-catalog".to_owned(),
                );
            }
            audited_crates.push(AuditedCrateExpectation {
                module_id: "core/oms-model-catalog".to_owned(),
                crate_name: "oms-model-catalog".to_owned(),
                source_dir: catalog_dir,
                expected_tree_sha256: catalog_sha.clone(),
                strict_tcb_audit: true,
            });
            core_tcb_crates.insert("oms-model-catalog".to_owned(), catalog_sha);
            linked_operational_crate_idents.push("oms_model_catalog".to_owned());
        }
    }

    if cargo_path_deps.contains_key(&profile.binary_name) {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "binary_name `{}` collides with linked dependency crate name `{}`",
            profile.binary_name, profile.binary_name
        )));
    }

    // 3b. Transitively discover and Merkle-audit EVERY local path-dependency crate reachable from
    //     all direct core and `TrustedStatic` crates so `core_tcb_crates`, pre/post-build TOCTOU
    //     checks, and `workspace_tcb_digest` cover all linked workspace dependencies (such as
    //     `oms-confinement`, `oms-store`, `oms-wasm-host`, `oms-redaction-kernel`, `oms-wire`,
    //     `oms-platform-*`, and `oms-*-kernel`).
    let seed_crates: Vec<(String, PathBuf)> = audited_crates
        .iter()
        .map(|rec| (rec.crate_name.clone(), rec.source_dir.clone()))
        .collect();
    for transitive in discover_and_audit_transitive_tcb_crates(&seed_crates)? {
        core_tcb_crates
            .entry(transitive.crate_name.clone())
            .or_insert_with(|| transitive.tree_sha256.clone());
        audited_crates.push(AuditedCrateExpectation {
            module_id: format!("transitive/{}", transitive.crate_name),
            crate_name: transitive.crate_name,
            source_dir: transitive.source_dir,
            expected_tree_sha256: transitive.tree_sha256,
            strict_tcb_audit: false,
        });
    }

    // 4a. When building `RuntimeLinkageProbe`, construct the manifest and compute its
    //     domain-separated `workspace_tcb_digest` BEFORE signing `TCB_BUILD_ATTESTATION.json` so
    //     the Ed25519 signature binds `workspace_tcb_digest` and the full linkage-probe manifest.
    let mut operational_manifest = if build_kind.is_runtime_linkage_probe() {
        let mut slots: Vec<OperationalSlotRecord> = codegen_entries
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
        slots.sort();
        let mut manifest = OperationalRuntimeBuildManifest {
            manifest_schema_version: OPERATIONAL_MANIFEST_SCHEMA_VERSION.to_owned(),
            build_kind,
            profile_name: profile.profile_name.clone(),
            binary_name: profile.binary_name.clone(),
            attestation_sha256: String::new(),
            verus_kernel_tree_sha256: verus_kernel_tree_sha256.clone(),
            workspace_tcb_digest: String::new(),
            core_tcb_crates: core_tcb_crates.clone(),
            cargo_profile_spec: WorkspaceCargoProfileSpec {
                package_name: profile.binary_name.clone(),
                binary_name: profile.binary_name.clone(),
                edition: "2021".to_owned(),
                rust_version: "1.100.1".to_owned(),
                workspace_path_dependencies: logical_dep_coords,
                release_opt_level: "3".to_owned(),
                release_lto: "thin".to_owned(),
                release_panic: REQUIRED_RELEASE_PANIC_STRATEGY.to_owned(),
            },
            slots,
        };
        manifest.workspace_tcb_digest = manifest.compute_workspace_tcb_digest()?;
        Some(manifest)
    } else {
        None
    };

    // 4b. Build and optionally sign `TCB_BUILD_ATTESTATION.json` binding `workspace_tcb_digest`.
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
            workspace_tcb_digest: operational_manifest
                .as_ref()
                .map(|manifest| manifest.workspace_tcb_digest.clone()),
        },
        options.signing_key.as_ref(),
    )?;
    let attestation_json = attestation.to_deterministic_json_string()?;

    let operational_manifest_json = if let Some(ref mut manifest) = operational_manifest {
        manifest
            .attestation_sha256
            .clone_from(&attestation.attestation_sha256);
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
        &linked_operational_crate_idents,
        &linked_static_crate_idents,
        &codegen_entries,
        &attestation.attestation_sha256,
    )?;

    // 6. Emit files cleanly into `output_dir` (rejecting symlinked output directories/files,
    //    including POSIX trailing-slash paths such as `<symlink>/`).
    ensure_dir_not_symlink(output_dir)?;
    let clean_output_dir = strip_trailing_separators(output_dir);
    let src_dir = clean_output_dir.join("src");
    ensure_dir_not_symlink(&src_dir)?;

    let cargo_toml_path = clean_output_dir.join("Cargo.toml");
    let main_rs_path = src_dir.join("main.rs");
    let attestation_path = clean_output_dir.join("TCB_BUILD_ATTESTATION.json");

    let mut generated_files = vec![
        GeneratedFileExpectation {
            label: "TCB_BUILD_ATTESTATION.json".to_owned(),
            path: attestation_path.clone(),
            expected_sha256: sha256_hex(attestation_json.as_bytes()),
        },
        GeneratedFileExpectation {
            label: "Cargo.toml".to_owned(),
            path: cargo_toml_path.clone(),
            expected_sha256: sha256_hex(cargo_toml_text.as_bytes()),
        },
        GeneratedFileExpectation {
            label: "src/main.rs".to_owned(),
            path: main_rs_path.clone(),
            expected_sha256: sha256_hex(main_rs_text.as_bytes()),
        },
    ];

    write_file_rejecting_symlink(&attestation_path, attestation_json.as_bytes())?;
    if let Some(manifest_json) = operational_manifest_json {
        let manifest_path = clean_output_dir.join(OPERATIONAL_MANIFEST_FILENAME);
        generated_files.push(GeneratedFileExpectation {
            label: OPERATIONAL_MANIFEST_FILENAME.to_owned(),
            path: manifest_path.clone(),
            expected_sha256: sha256_hex(manifest_json.as_bytes()),
        });
        write_file_rejecting_symlink(&manifest_path, manifest_json.as_bytes())?;
    }
    write_file_rejecting_symlink(&cargo_toml_path, cargo_toml_text.as_bytes())?;
    write_file_rejecting_symlink(&main_rs_path, main_rs_text.as_bytes())?;

    let mut bundled_artifact_paths = Vec::with_capacity(staged_artifacts.len());
    if !staged_artifacts.is_empty() {
        let base_bundle_dir = clean_output_dir.join("bundled_artifacts");
        ensure_dir_not_symlink(&base_bundle_dir)?;
        for artifact in &staged_artifacts {
            let dest_path = clean_output_dir.join(&artifact.rel_path);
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

    // 7. Optionally compile the generated binary crate, re-verify all audited TCB source trees
    //    and generated files against TOCTOU mutation before and after `cargo build`, and verify
    //    `--print-attestation`, `--list-modules`, `--describe`, and `--print-runtime-manifest`.
    let compiled_binary_path = if options.compile_binary {
        let bin_path = compile_and_verify_profile_binary(&BinaryVerifyContext {
            profile,
            build_kind,
            cargo_toml_path: &cargo_toml_path,
            output_dir: &clean_output_dir,
            expected_attestation: &attestation,
            expected_operational_manifest: operational_manifest.as_ref(),
            expected_entries: &codegen_entries,
            audited_crates: &audited_crates,
            generated_files: &generated_files,
            options,
        })?;
        Some(bin_path)
    } else {
        None
    };

    Ok(AssembledProfileReport {
        output_dir: clean_output_dir,
        cargo_toml_path,
        main_rs_path,
        attestation_path,
        attestation,
        bundled_artifact_paths,
        compiled_binary_path,
    })
}
