//! Deterministic single-binary static profile bundle codegen, confined artifact staging,
//! `TCB_BUILD_ATTESTATION.json` emission, and optional `cargo build` + runtime attestation
//! verification (`oms build --profile`, RFC-0001 v5 §4.3, §5.2, §7 Phase 3).

use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Command,
};

use ed25519_dalek::SigningKey;
use oms_contracts::{ContractSlot, ModuleTransport, TrustClass};
use serde::Serialize;

use crate::{
    attestation::{
        ATTESTATION_SCHEMA_VERSION, BundledConfinedArtifactRecord, StaticTcbCrateRecord,
        TcbBuildAttestation, TcbBuildAttestationPayload,
    },
    error::ProfileBuildError,
    opt_in::{TcbOptInManifest, verify_static_module_against_opt_in},
    spec::{
        PROFILE_SCHEMA_VERSION, ProfileModuleSpec, ProfileSlotKind, ProfileSpec, ProfileTransport,
        RegistrationAdapterKind, validate_rust_constructor_expr,
    },
    tcb_audit::{compute_crate_tcb_digest, sha256_hex},
};

/// WebAssembly binary magic prefix (`\0asm`).
const WASM_MAGIC: &[u8; 4] = b"\0asm";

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

#[derive(Debug)]
struct CodegenModuleEntry {
    module_id: String,
    slot_kind: ProfileSlotKind,
    transport: ProfileTransport,
    crate_name: Option<String>,
    crate_ident: Option<String>,
    rust_constructor_expr: Option<String>,
    registration_adapter: RegistrationAdapterKind,
    verified_sha256: String,
    bundled_rel_path: Option<String>,
}

#[derive(Debug, Serialize)]
struct BakedProfileManifest<'a> {
    profile_schema_version: &'a str,
    profile_kind: &'a str,
    profile_name: &'a str,
    binary_name: &'a str,
    link_oms_runtime: bool,
    interactive_agent_loop: bool,
    modules: Vec<BakedModuleSummary<'a>>,
}

#[derive(Debug, Serialize)]
struct BakedModuleSummary<'a> {
    module_id: &'a str,
    slot: &'a str,
    slot_kind: &'a str,
    trust_class: TrustClass,
    transport: ModuleTransport,
    crate_name: Option<&'a str>,
    registration_adapter: RegistrationAdapterKind,
    sha256: &'a str,
    bundled_artifact_rel_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    constructor_probe_expr: Option<&'a str>,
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
    profile.validate()?;
    opt_in.validate()?;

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
            profile_kind: profile.profile_kind_str().to_owned(),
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

    // 5. Render deterministic `Cargo.toml` and `src/main.rs` in memory.
    let cargo_toml_text = render_cargo_toml(profile, &cargo_path_deps)?;
    let main_rs_text = render_main_rs(
        profile,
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

fn validate_confined_artifact(
    module: &ProfileModuleSpec,
) -> Result<(String, Vec<u8>, String), ProfileBuildError> {
    let meta = match fs::symlink_metadata(&module.source_path) {
        Ok(meta) => meta,
        Err(error) => return Err(ProfileBuildError::io(&module.source_path, error)),
    };
    if meta.file_type().is_symlink() {
        return Err(ProfileBuildError::SymlinkRejected {
            path: module.source_path.clone(),
        });
    }
    if !meta.is_file() {
        return Err(ProfileBuildError::InvalidConfinedArtifact {
            module_id: module.module_id.clone(),
            reason: format!(
                "`{}` must be a regular artifact file, not a directory",
                module.source_path.display()
            ),
        });
    }

    let file_name = module
        .source_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ProfileBuildError::InvalidConfinedArtifact {
            module_id: module.module_id.clone(),
            reason: "artifact path lacks a valid UTF-8 filename".to_owned(),
        })?
        .to_owned();

    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.bytes().any(|byte| byte == 0)
    {
        return Err(ProfileBuildError::InvalidConfinedArtifact {
            module_id: module.module_id.clone(),
            reason: format!("unsafe artifact filename `{file_name}`"),
        });
    }

    let bytes = fs::read(&module.source_path)
        .map_err(|error| ProfileBuildError::io(&module.source_path, error))?;
    if bytes.is_empty() {
        return Err(ProfileBuildError::InvalidConfinedArtifact {
            module_id: module.module_id.clone(),
            reason: "confined artifact file must not be empty".to_owned(),
        });
    }

    let actual_sha256 = sha256_hex(&bytes);
    if actual_sha256 != module.expected_tree_sha256 {
        return Err(ProfileBuildError::ConfinedArtifactDigestMismatch {
            module_id: module.module_id.clone(),
            expected_sha256: module.expected_tree_sha256.clone(),
            actual_sha256,
        });
    }

    if module.transport == ProfileTransport::ConfinedComponent {
        #[expect(
            clippy::case_sensitive_file_extension_comparisons,
            reason = "component artifacts must use the exact lowercase `.wasm` suffix"
        )]
        if !file_name.ends_with(".wasm") {
            return Err(ProfileBuildError::InvalidConfinedArtifact {
                module_id: module.module_id.clone(),
                reason: format!(
                    "ConfinedComponent artifact `{file_name}` must have a `.wasm` extension"
                ),
            });
        }
        if bytes.len() < 8 || !bytes.starts_with(WASM_MAGIC) {
            return Err(ProfileBuildError::InvalidConfinedArtifact {
                module_id: module.module_id.clone(),
                reason: format!(
                    "ConfinedComponent artifact `{file_name}` lacks valid WebAssembly `\\0asm` binary header"
                ),
            });
        }
    }

    Ok((actual_sha256, bytes, file_name))
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "formatting strings into a `String` cannot fail"
)]
fn render_cargo_toml(
    profile: &ProfileSpec,
    cargo_path_deps: &BTreeMap<String, PathBuf>,
) -> Result<String, ProfileBuildError> {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Auto-generated by oms-profile-builder (`oms build --profile`). DO NOT EDIT."
    );
    let _ = writeln!(out, "[package]");
    let _ = writeln!(out, "name = {}", toml_quote(&profile.binary_name)?);
    let _ = writeln!(out, "version = \"0.1.0\"");
    let _ = writeln!(out, "edition = \"2021\"");
    let _ = writeln!(out, "publish = false");
    let _ = writeln!(out);
    let _ = writeln!(out, "[[bin]]");
    let _ = writeln!(out, "name = {}", toml_quote(&profile.binary_name)?);
    let _ = writeln!(out, "path = \"src/main.rs\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[dependencies]");
    for (crate_name, dep_path) in cargo_path_deps {
        let path_str = dep_path.to_str().ok_or_else(|| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "non-UTF-8 dependency path `{}`",
                dep_path.display()
            ))
        })?;
        let _ = writeln!(out, "{crate_name} = {{ path = {} }}", toml_quote(path_str)?);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[workspace]");
    let _ = writeln!(out, "resolver = \"2\"");
    Ok(out)
}

fn toml_quote(text: &str) -> Result<String, ProfileBuildError> {
    // JSON string escaping is valid TOML basic string syntax for all UTF-8 text.
    serde_json::to_string(text).map_err(|error| ProfileBuildError::JsonError(error.to_string()))
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "formatting strings, integers and bools into a `String` cannot fail"
)]
fn render_main_rs(
    profile: &ProfileSpec,
    linked_static_crate_idents: &BTreeMap<String, String>,
    entries: &[CodegenModuleEntry],
    attestation_sha256: &str,
) -> Result<String, ProfileBuildError> {
    let profile_kind_str = profile.profile_kind_str();
    let interactive_agent_loop = profile.profile_kind().is_operational_runtime();
    let baked_manifest = BakedProfileManifest {
        profile_schema_version: &profile.profile_schema_version,
        profile_kind: profile_kind_str,
        profile_name: &profile.profile_name,
        binary_name: &profile.binary_name,
        link_oms_runtime: profile.link_oms_runtime,
        interactive_agent_loop,
        modules: entries
            .iter()
            .map(|entry| BakedModuleSummary {
                module_id: &entry.module_id,
                slot: entry.slot_kind.contract_slot().slot_name(),
                slot_kind: entry.slot_kind.as_str(),
                trust_class: entry.transport.trust_class(),
                transport: entry.transport.module_transport(),
                crate_name: entry.crate_name.as_deref(),
                registration_adapter: entry.registration_adapter,
                sha256: &entry.verified_sha256,
                bundled_artifact_rel_path: entry.bundled_rel_path.as_deref(),
                constructor_probe_expr: entry.rust_constructor_expr.as_deref(),
            })
            .collect(),
    };
    let profile_manifest_json = serde_json::to_string_pretty(&baked_manifest)
        .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
    let profile_manifest_literal = serde_json::to_string(&profile_manifest_json)
        .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "//! Auto-generated OMS v2 static profile linkage-probe & attestation binary (`{}`).",
        profile.profile_name
    );
    let _ = writeln!(
        out,
        "//! Profile kind: `{profile_kind_str}` — verifies static crate linkage, instantiates the"
    );
    let _ = writeln!(
        out,
        "//! declared `RuntimeModuleInventory`, and serves embedded `TCB_BUILD_ATTESTATION.json`."
    );
    let _ = writeln!(
        out,
        "//! NOTE: This linkage-probe binary is NOT a full interactive operational agent loop."
    );
    let _ = writeln!(out, "#![forbid(unsafe_code)]");
    let _ = writeln!(out, "#![deny(warnings)]");
    let _ = writeln!(out);
    let _ = writeln!(out, "use oms_contracts as _;");
    let _ = writeln!(out, "use oms_sdk as _;");
    if profile.link_oms_runtime {
        let _ = writeln!(out, "use oms_runtime as _;");
    }
    for crate_ident in linked_static_crate_idents.values() {
        if crate_ident != "oms_contracts"
            && crate_ident != "oms_sdk"
            && (!profile.link_oms_runtime || crate_ident != "oms_runtime")
        {
            let _ = writeln!(out, "use {crate_ident} as _;");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "pub const PROFILE_KIND: &str = {};",
        rust_str_lit(profile_kind_str)?
    );
    let _ = writeln!(
        out,
        "pub const PROFILE_NAME: &str = {};",
        rust_str_lit(&profile.profile_name)?
    );
    let _ = writeln!(
        out,
        "pub const BINARY_NAME: &str = {};",
        rust_str_lit(&profile.binary_name)?
    );
    let _ = writeln!(
        out,
        "pub const LINK_OMS_RUNTIME: bool = {};",
        profile.link_oms_runtime
    );
    let _ = writeln!(
        out,
        "pub const INTERACTIVE_AGENT_LOOP: bool = {interactive_agent_loop};"
    );
    let _ = writeln!(
        out,
        "pub const ATTESTATION_SHA256: &str = {};",
        rust_str_lit(attestation_sha256)?
    );
    let _ = writeln!(
        out,
        "pub const PROFILE_MANIFEST_JSON: &str = {profile_manifest_literal};"
    );
    let _ = writeln!(
        out,
        "pub const TCB_ATTESTATION_JSON: &str = include_str!(\"../TCB_BUILD_ATTESTATION.json\");"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Debug, Clone, Copy)]");
    let _ = writeln!(out, "pub struct StaticModuleDescriptor {{");
    let _ = writeln!(out, "    pub module_id: &'static str,");
    let _ = writeln!(out, "    pub slot: oms_contracts::ContractSlot,");
    let _ = writeln!(out, "    pub slot_kind: &'static str,");
    let _ = writeln!(out, "    pub trust_class: oms_contracts::TrustClass,");
    let _ = writeln!(out, "    pub transport: oms_contracts::ModuleTransport,");
    let _ = writeln!(out, "    pub crate_name: Option<&'static str>,");
    let _ = writeln!(out, "    pub registration_adapter: &'static str,");
    let _ = writeln!(out, "    pub sha256: &'static str,");
    let _ = writeln!(
        out,
        "    pub bundled_artifact_rel_path: Option<&'static str>,"
    );
    let _ = writeln!(out, "    pub constructor_probe_expr: Option<&'static str>,");
    let _ = writeln!(out, "    pub link_probe: fn(),");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    for (idx, entry) in entries.iter().enumerate() {
        let _ = writeln!(out, "fn link_probe_{idx}() {{");
        if let Some(crate_ident) = &entry.crate_ident {
            let _ = writeln!(out, "    use {crate_ident} as _;");
        }
        if let Some(expr) = &entry.rust_constructor_expr {
            validate_rust_constructor_expr(expr)?;
            let _ = writeln!(out, "    if std::hint::black_box(false) {{");
            let _ = writeln!(out, "        let _ = {expr};");
            let _ = writeln!(out, "    }}");
        } else {
            let _ = writeln!(
                out,
                "    let _ = std::hint::black_box({});",
                rust_str_lit(&entry.module_id)?
            );
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "pub static STATIC_MODULE_REGISTRY: &[StaticModuleDescriptor] = &["
    );
    for (idx, entry) in entries.iter().enumerate() {
        let slot_expr = contract_slot_rust_path(entry.slot_kind.contract_slot());
        let trust_expr = trust_class_rust_path(entry.transport.trust_class());
        let transport_expr = module_transport_rust_path(entry.transport.module_transport());
        let crate_opt = match &entry.crate_name {
            Some(crate_name) => format!("Some({})", rust_str_lit(crate_name)?),
            None => "None".to_owned(),
        };
        let bundled_opt = match &entry.bundled_rel_path {
            Some(rel_path) => format!("Some({})", rust_str_lit(rel_path)?),
            None => "None".to_owned(),
        };
        let ctor_opt = match &entry.rust_constructor_expr {
            Some(expr) => format!("Some({})", rust_str_lit(expr)?),
            None => "None".to_owned(),
        };
        let adapter_json = serde_json::to_value(entry.registration_adapter)
            .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
        let adapter_str = adapter_json.as_str().unwrap_or("crate_link");

        let _ = writeln!(out, "    StaticModuleDescriptor {{");
        let _ = writeln!(
            out,
            "        module_id: {},",
            rust_str_lit(&entry.module_id)?
        );
        let _ = writeln!(out, "        slot: {slot_expr},");
        let _ = writeln!(
            out,
            "        slot_kind: {},",
            rust_str_lit(entry.slot_kind.as_str())?
        );
        let _ = writeln!(out, "        trust_class: {trust_expr},");
        let _ = writeln!(out, "        transport: {transport_expr},");
        let _ = writeln!(out, "        crate_name: {crate_opt},");
        let _ = writeln!(
            out,
            "        registration_adapter: {},",
            rust_str_lit(adapter_str)?
        );
        let _ = writeln!(
            out,
            "        sha256: {},",
            rust_str_lit(&entry.verified_sha256)?
        );
        let _ = writeln!(out, "        bundled_artifact_rel_path: {bundled_opt},");
        let _ = writeln!(out, "        constructor_probe_expr: {ctor_opt},");
        let _ = writeln!(out, "        link_probe: link_probe_{idx},");
        let _ = writeln!(out, "    }},");
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);

    out.push_str(
        r#"#[derive(Debug, Clone)]
pub struct RuntimeModuleEntry {
    pub module_id: oms_contracts::ModuleId,
    pub slot: oms_contracts::ContractSlot,
    pub slot_kind: &'static str,
    pub trust_class: oms_contracts::TrustClass,
    pub transport: oms_contracts::ModuleTransport,
    pub crate_name: Option<&'static str>,
    pub registration_adapter: &'static str,
    pub sha256: &'static str,
    pub bundled_artifact_rel_path: Option<&'static str>,
    pub constructor_probe_expr: Option<&'static str>,
    pub linkage_verified: bool,
}

/// Instantiated runtime module inventory for this linkage-probe & attestation binary.
#[derive(Debug, Clone)]
pub struct RuntimeModuleInventory {
    pub profile_kind: &'static str,
    pub profile_name: &'static str,
    pub binary_name: &'static str,
    pub attestation_sha256: &'static str,
    pub link_oms_runtime: bool,
    pub interactive_agent_loop: bool,
    pub entries: Vec<RuntimeModuleEntry>,
}

impl RuntimeModuleInventory {
    /// Instantiate validated `oms_contracts::ModuleId` descriptors and execute every
    /// static linkage probe declared in `STATIC_MODULE_REGISTRY`.
    pub fn build() -> Self {
        let mut entries = Vec::with_capacity(STATIC_MODULE_REGISTRY.len());
        for desc in STATIC_MODULE_REGISTRY {
            (desc.link_probe)();
            let module_id = oms_contracts::ModuleId::new(desc.module_id)
                .expect("profile builder validated module_id");
            entries.push(RuntimeModuleEntry {
                module_id,
                slot: desc.slot,
                slot_kind: desc.slot_kind,
                trust_class: desc.trust_class,
                transport: desc.transport,
                crate_name: desc.crate_name,
                registration_adapter: desc.registration_adapter,
                sha256: desc.sha256,
                bundled_artifact_rel_path: desc.bundled_artifact_rel_path,
                constructor_probe_expr: desc.constructor_probe_expr,
                linkage_verified: true,
            });
        }
        Self {
            profile_kind: PROFILE_KIND,
            profile_name: PROFILE_NAME,
            binary_name: BINARY_NAME,
            attestation_sha256: ATTESTATION_SHA256,
            link_oms_runtime: LINK_OMS_RUNTIME,
            interactive_agent_loop: INTERACTIVE_AGENT_LOOP,
            entries,
        }
    }

    /// Render the instantiated module descriptors as a JSON array (`--list-modules`).
    pub fn render_modules_json(&self) -> String {
        let mut out = String::from("[\n");
        for (idx, entry) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("  ");
            out.push_str(&render_module_entry_json(entry));
        }
        if !self.entries.is_empty() {
            out.push('\n');
        }
        out.push(']');
        out
    }

    /// Render a complete honest profile description + module inventory (`--describe`).
    pub fn render_describe_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!(
            "  \"profile_kind\": {},\n",
            json_escape(self.profile_kind)
        ));
        out.push_str(&format!(
            "  \"profile_name\": {},\n",
            json_escape(self.profile_name)
        ));
        out.push_str(&format!(
            "  \"binary_name\": {},\n",
            json_escape(self.binary_name)
        ));
        out.push_str(&format!(
            "  \"attestation_sha256\": {},\n",
            json_escape(self.attestation_sha256)
        ));
        out.push_str(&format!(
            "  \"link_oms_runtime\": {},\n",
            self.link_oms_runtime
        ));
        out.push_str(&format!(
            "  \"interactive_agent_loop\": {},\n",
            self.interactive_agent_loop
        ));
        out.push_str(&format!("  \"module_count\": {},\n", self.entries.len()));
        out.push_str("  \"modules\": [\n");
        for (idx, entry) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("    ");
            out.push_str(&render_module_entry_json(entry));
        }
        if !self.entries.is_empty() {
            out.push('\n');
        }
        out.push_str("  ]\n}");
        out
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn trust_class_str(tc: oms_contracts::TrustClass) -> &'static str {
    match tc {
        oms_contracts::TrustClass::TrustedStatic => "trusted_static",
        oms_contracts::TrustClass::ConfinedNative => "confined_native",
        oms_contracts::TrustClass::ConfinedComponent => "confined_component",
        oms_contracts::TrustClass::PrivilegedService => "privileged_service",
    }
}

fn transport_str(mt: oms_contracts::ModuleTransport) -> &'static str {
    match mt {
        oms_contracts::ModuleTransport::StaticRust => "static_rust",
        oms_contracts::ModuleTransport::NativeRpcStdio => "native_rpc_stdio",
        oms_contracts::ModuleTransport::NativeRpcSocket => "native_rpc_socket",
        oms_contracts::ModuleTransport::WasmComponent => "wasm_component",
        oms_contracts::ModuleTransport::ServiceEndpoint => "service_endpoint",
    }
}

fn render_module_entry_json(entry: &RuntimeModuleEntry) -> String {
    let crate_json = match entry.crate_name {
        Some(c) => json_escape(c),
        None => "null".to_owned(),
    };
    let bundled_json = match entry.bundled_artifact_rel_path {
        Some(p) => json_escape(p),
        None => "null".to_owned(),
    };
    let ctor_json = match entry.constructor_probe_expr {
        Some(expr) => json_escape(expr),
        None => "null".to_owned(),
    };
    format!(
        "{{\"module_id\":{},\"slot\":{},\"slot_kind\":{},\"trust_class\":{},\"transport\":{},\"crate_name\":{},\"registration_adapter\":{},\"sha256\":{},\"bundled_artifact_rel_path\":{},\"constructor_probe_expr\":{},\"linkage_verified\":{}}}",
        json_escape(entry.module_id.as_str()),
        json_escape(entry.slot.slot_name()),
        json_escape(entry.slot_kind),
        json_escape(trust_class_str(entry.trust_class)),
        json_escape(transport_str(entry.transport)),
        crate_json,
        json_escape(entry.registration_adapter),
        json_escape(entry.sha256),
        bundled_json,
        ctor_json,
        entry.linkage_verified,
    )
}

fn main() {
    let inventory = RuntimeModuleInventory::build();
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--print-attestation") => {
            print!("{TCB_ATTESTATION_JSON}");
        }
        Some("--list-modules") => {
            println!("{}", inventory.render_modules_json());
        }
        Some("--describe") => {
            println!("{}", inventory.render_describe_json());
        }
        Some("--print-profile") => {
            println!("{PROFILE_MANIFEST_JSON}");
        }
        None | Some("--help") | Some("-h") => {
            println!(
                "OMS Linkage-Probe & Attestation Binary `{}` (profile=`{}`, profile_kind=`{}`, interactive_agent_loop={}, modules={}, attestation_sha256={})",
                inventory.binary_name,
                inventory.profile_name,
                inventory.profile_kind,
                inventory.interactive_agent_loop,
                inventory.entries.len(),
                inventory.attestation_sha256,
            );
            println!("Note: Verifies static linkage, reports declared runtime module inventory, and serves TCB attestation (not an interactive agent loop).");
            println!("Flags: --describe | --list-modules | --print-profile | --print-attestation");
        }
        Some(other) => {
            eprintln!("unknown flag `{other}` (supported: --describe, --list-modules, --print-profile, --print-attestation)");
            std::process::exit(2);
        }
    }
}
"#,
    );

    Ok(out)
}

fn rust_str_lit(text: &str) -> Result<String, ProfileBuildError> {
    serde_json::to_string(text).map_err(|error| ProfileBuildError::JsonError(error.to_string()))
}

const fn contract_slot_rust_path(slot: ContractSlot) -> &'static str {
    match slot {
        ContractSlot::Provider => "oms_contracts::ContractSlot::Provider",
        ContractSlot::Memory => "oms_contracts::ContractSlot::Memory",
        ContractSlot::Tool => "oms_contracts::ContractSlot::Tool",
        ContractSlot::Storage => "oms_contracts::ContractSlot::Storage",
        ContractSlot::Middleware => "oms_contracts::ContractSlot::Middleware",
        ContractSlot::Frontend => "oms_contracts::ContractSlot::Frontend",
    }
}

const fn trust_class_rust_path(tc: TrustClass) -> &'static str {
    match tc {
        TrustClass::TrustedStatic => "oms_contracts::TrustClass::TrustedStatic",
        TrustClass::ConfinedNative => "oms_contracts::TrustClass::ConfinedNative",
        TrustClass::ConfinedComponent => "oms_contracts::TrustClass::ConfinedComponent",
        TrustClass::PrivilegedService => "oms_contracts::TrustClass::PrivilegedService",
    }
}

const fn module_transport_rust_path(mt: ModuleTransport) -> &'static str {
    match mt {
        ModuleTransport::StaticRust => "oms_contracts::ModuleTransport::StaticRust",
        ModuleTransport::NativeRpcStdio => "oms_contracts::ModuleTransport::NativeRpcStdio",
        ModuleTransport::NativeRpcSocket => "oms_contracts::ModuleTransport::NativeRpcSocket",
        ModuleTransport::WasmComponent => "oms_contracts::ModuleTransport::WasmComponent",
        ModuleTransport::ServiceEndpoint => "oms_contracts::ModuleTransport::ServiceEndpoint",
    }
}

fn compile_and_verify_profile_binary(
    profile: &ProfileSpec,
    cargo_toml_path: &Path,
    output_dir: &Path,
    expected_attestation: &TcbBuildAttestation,
    expected_entries: &[CodegenModuleEntry],
    options: &AssembleOptions,
) -> Result<PathBuf, ProfileBuildError> {
    let cargo_bin = resolve_tool_binary(options.cargo_bin.as_deref(), "cargo");
    let target_dir = options
        .cargo_target_dir
        .clone()
        .unwrap_or_else(|| output_dir.join("target"));

    // Prefer `--offline` when local cargo registry cache exists; fall back cleanly if needed.
    let has_local_cache = cargo_registry_cache_dir().is_some_and(|dir| dir.is_dir());
    if has_local_cache {
        let offline_res = run_cargo_build(
            &cargo_bin,
            cargo_toml_path,
            &target_dir,
            options.release_mode,
            true,
        );
        if let Err(offline_err) = offline_res {
            // Only fall back to non-offline if `--offline` failed due to dependency resolution/download,
            // NOT if rustc rejected the generated Rust code!
            let is_resolution_issue = match &offline_err {
                ProfileBuildError::CompilationFailed { stderr, .. } => {
                    stderr.contains("--offline")
                        || stderr.contains("failed to select a version")
                        || stderr.contains("no matching package named")
                }
                _ => false,
            };
            if is_resolution_issue {
                run_cargo_build(
                    &cargo_bin,
                    cargo_toml_path,
                    &target_dir,
                    options.release_mode,
                    false,
                )?;
            } else {
                return Err(offline_err);
            }
        }
    } else {
        run_cargo_build(
            &cargo_bin,
            cargo_toml_path,
            &target_dir,
            options.release_mode,
            false,
        )?;
    }

    let profile_subdir = if options.release_mode {
        "release"
    } else {
        "debug"
    };
    let exe_name = format!("{}{}", profile.binary_name, env::consts::EXE_SUFFIX);
    let binary_path = target_dir.join(profile_subdir).join(exe_name);
    if !binary_path.is_file() {
        return Err(ProfileBuildError::BinaryVerificationFailed {
            flag: "cargo build".to_owned(),
            reason: format!(
                "expected compiled binary at `{}` was not produced",
                binary_path.display()
            ),
        });
    }

    // 1. Verify `<binary> --print-attestation`.
    let att_out = Command::new(&binary_path)
        .arg("--print-attestation")
        .output()
        .map_err(|error| ProfileBuildError::BinaryVerificationFailed {
            flag: "--print-attestation".to_owned(),
            reason: error.to_string(),
        })?;
    if !att_out.status.success() {
        return Err(ProfileBuildError::BinaryVerificationFailed {
            flag: "--print-attestation".to_owned(),
            reason: format!(
                "exit={:?}, stderr={}",
                att_out.status.code(),
                String::from_utf8_lossy(&att_out.stderr)
            ),
        });
    }
    let att_stdout = String::from_utf8(att_out.stdout).map_err(|error| {
        ProfileBuildError::BinaryVerificationFailed {
            flag: "--print-attestation".to_owned(),
            reason: format!("invalid UTF-8 output: {error}"),
        }
    })?;
    let parsed_att = TcbBuildAttestation::from_json_str(&att_stdout)?;
    let expected_vk = options.signing_key.as_ref().map(SigningKey::verifying_key);
    parsed_att.verify(expected_vk.as_ref())?;
    if &parsed_att != expected_attestation {
        return Err(ProfileBuildError::BinaryVerificationFailed {
            flag: "--print-attestation".to_owned(),
            reason: "printed attestation did not match assembled TCB_BUILD_ATTESTATION.json"
                .to_owned(),
        });
    }

    // 2. Verify `<binary> --list-modules`.
    let list_out = Command::new(&binary_path)
        .arg("--list-modules")
        .output()
        .map_err(|error| ProfileBuildError::BinaryVerificationFailed {
            flag: "--list-modules".to_owned(),
            reason: error.to_string(),
        })?;
    if !list_out.status.success() {
        return Err(ProfileBuildError::BinaryVerificationFailed {
            flag: "--list-modules".to_owned(),
            reason: format!(
                "exit={:?}, stderr={}",
                list_out.status.code(),
                String::from_utf8_lossy(&list_out.stderr)
            ),
        });
    }
    let list_json: Vec<serde_json::Value> =
        serde_json::from_slice(&list_out.stdout).map_err(|error| {
            ProfileBuildError::BinaryVerificationFailed {
                flag: "--list-modules".to_owned(),
                reason: format!("invalid JSON module list: {error}"),
            }
        })?;
    if list_json.len() != expected_entries.len() {
        return Err(ProfileBuildError::BinaryVerificationFailed {
            flag: "--list-modules".to_owned(),
            reason: format!(
                "expected {} registered modules, binary reported {}",
                expected_entries.len(),
                list_json.len()
            ),
        });
    }
    for (item, expected) in list_json.iter().zip(expected_entries.iter()) {
        let reported_id = item.get("module_id").and_then(serde_json::Value::as_str);
        let reported_sha = item.get("sha256").and_then(serde_json::Value::as_str);
        let linkage_verified = item
            .get("linkage_verified")
            .and_then(serde_json::Value::as_bool);
        if reported_id != Some(expected.module_id.as_str())
            || reported_sha != Some(expected.verified_sha256.as_str())
            || linkage_verified != Some(true)
        {
            return Err(ProfileBuildError::BinaryVerificationFailed {
                flag: "--list-modules".to_owned(),
                reason: format!(
                    "module descriptor mismatch for `{}`: got {item}",
                    expected.module_id
                ),
            });
        }
    }

    // 3. Verify `<binary> --describe` reports honest `profile_kind` & inventory metadata.
    let desc_out = Command::new(&binary_path)
        .arg("--describe")
        .output()
        .map_err(|error| ProfileBuildError::BinaryVerificationFailed {
            flag: "--describe".to_owned(),
            reason: error.to_string(),
        })?;
    if !desc_out.status.success() {
        return Err(ProfileBuildError::BinaryVerificationFailed {
            flag: "--describe".to_owned(),
            reason: format!(
                "exit={:?}, stderr={}",
                desc_out.status.code(),
                String::from_utf8_lossy(&desc_out.stderr)
            ),
        });
    }
    let desc_json: serde_json::Value =
        serde_json::from_slice(&desc_out.stdout).map_err(|error| {
            ProfileBuildError::BinaryVerificationFailed {
                flag: "--describe".to_owned(),
                reason: format!("invalid JSON describe payload: {error}"),
            }
        })?;
    if desc_json
        .get("profile_kind")
        .and_then(serde_json::Value::as_str)
        != Some(profile.profile_kind_str())
        || desc_json
            .get("interactive_agent_loop")
            .and_then(serde_json::Value::as_bool)
            != Some(profile.profile_kind().is_operational_runtime())
        || desc_json
            .get("profile_name")
            .and_then(serde_json::Value::as_str)
            != Some(profile.profile_name.as_str())
        || desc_json
            .get("module_count")
            .and_then(serde_json::Value::as_u64)
            != Some(expected_entries.len() as u64)
    {
        return Err(ProfileBuildError::BinaryVerificationFailed {
            flag: "--describe".to_owned(),
            reason: format!("unexpected --describe payload: {desc_json}"),
        });
    }

    Ok(binary_path)
}

fn run_cargo_build(
    cargo_bin: &Path,
    cargo_toml_path: &Path,
    target_dir: &Path,
    release_mode: bool,
    offline: bool,
) -> Result<(), ProfileBuildError> {
    let mut cmd = Command::new(cargo_bin);
    cmd.env("PATH", augmented_toolchain_path());
    cmd.env("CARGO_TARGET_DIR", target_dir);
    // Generated `src/main.rs` enforces `#![forbid(unsafe_code)]` and `#![deny(warnings)]`
    // directly at crate root without coupling to transient lints in sibling path crates.
    cmd.env_remove("RUSTFLAGS");
    cmd.env_remove("CARGO_ENCODED_RUSTFLAGS");
    cmd.arg("build").arg("--manifest-path").arg(cargo_toml_path);
    if release_mode {
        cmd.arg("--release");
    }
    if offline {
        cmd.arg("--offline");
    }

    let cmd_desc = format!(
        "{} build --manifest-path {}{}{}",
        cargo_bin.display(),
        cargo_toml_path.display(),
        if release_mode { " --release" } else { "" },
        if offline { " --offline" } else { "" },
    );

    let output = cmd
        .output()
        .map_err(|error| ProfileBuildError::CompilationFailed {
            command: cmd_desc.clone(),
            exit_code: None,
            stderr: error.to_string(),
        })?;
    if !output.status.success() {
        return Err(ProfileBuildError::CompilationFailed {
            command: cmd_desc,
            exit_code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(())
}

fn query_rustc_version(rustc_override: Option<&Path>) -> Result<String, ProfileBuildError> {
    let rustc_bin = resolve_tool_binary(rustc_override, "rustc");
    let output = Command::new(&rustc_bin)
        .env("PATH", augmented_toolchain_path())
        .arg("--version")
        .output()
        .map_err(|error| ProfileBuildError::CompilationFailed {
            command: format!("{} --version", rustc_bin.display()),
            exit_code: None,
            stderr: error.to_string(),
        })?;
    if !output.status.success() {
        return Err(ProfileBuildError::CompilationFailed {
            command: format!("{} --version", rustc_bin.display()),
            exit_code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn resolve_cargo_home_from_values(
    cargo_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(ch) = cargo_home.filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(ch));
    }
    home.filter(|value| !value.is_empty())
        .map(|dir| PathBuf::from(dir).join(".cargo"))
}

fn current_user_home_os() -> Option<OsString> {
    #[cfg(windows)]
    {
        env::var_os("USERPROFILE")
            .filter(|value| !value.is_empty())
            .or_else(|| env::var_os("HOME").filter(|value| !value.is_empty()))
    }
    #[cfg(not(windows))]
    {
        env::var_os("HOME").filter(|value| !value.is_empty())
    }
}

fn cargo_registry_cache_dir_from_values(
    cargo_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    resolve_cargo_home_from_values(cargo_home, home).map(|dir| dir.join("registry").join("cache"))
}

fn cargo_registry_cache_dir() -> Option<PathBuf> {
    let cargo_home = env::var_os("CARGO_HOME");
    let home = current_user_home_os();
    cargo_registry_cache_dir_from_values(cargo_home.as_deref(), home.as_deref())
}

fn candidate_cargo_bin_dirs_from_values(
    cargo_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(ch) = cargo_home.filter(|value| !value.is_empty()) {
        dirs.push(PathBuf::from(ch).join("bin"));
    }
    if let Some(home_dir) = home.filter(|value| !value.is_empty()) {
        let home_cargo_bin = PathBuf::from(home_dir).join(".cargo").join("bin");
        if !dirs.contains(&home_cargo_bin) {
            dirs.push(home_cargo_bin);
        }
    }
    dirs
}

fn resolve_tool_binary_from_values(
    override_path: Option<&Path>,
    tool_name: &str,
    cargo_home: Option<&OsStr>,
    home: Option<&OsStr>,
    path_env: Option<&OsStr>,
) -> PathBuf {
    if let Some(path) = override_path {
        return path.to_path_buf();
    }
    let exe_name = format!("{tool_name}{}", env::consts::EXE_SUFFIX);

    // 1. Check CARGO_HOME/bin -> HOME/.cargo/bin dynamically (never hardcoded user paths).
    for bin_dir in candidate_cargo_bin_dirs_from_values(cargo_home, home) {
        let candidate = bin_dir.join(&exe_name);
        if candidate.is_file() {
            return candidate;
        }
    }

    // 2. Search PATH entries dynamically.
    if let Some(path_val) = path_env {
        for dir in env::split_paths(path_val) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(&exe_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    PathBuf::from(tool_name)
}

fn resolve_tool_binary(override_path: Option<&Path>, tool_name: &str) -> PathBuf {
    let cargo_home = env::var_os("CARGO_HOME");
    let home = current_user_home_os();
    let path_env = env::var_os("PATH");
    resolve_tool_binary_from_values(
        override_path,
        tool_name,
        cargo_home.as_deref(),
        home.as_deref(),
        path_env.as_deref(),
    )
}

fn augmented_toolchain_path_from_values(
    cargo_home: Option<&OsStr>,
    home: Option<&OsStr>,
    path_env: Option<&OsStr>,
) -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for bin_dir in candidate_cargo_bin_dirs_from_values(cargo_home, home) {
        if bin_dir.is_dir() && !dirs.contains(&bin_dir) {
            dirs.push(bin_dir);
        }
    }
    if let Some(cur) = path_env {
        for dir in env::split_paths(cur) {
            if !dir.as_os_str().is_empty() && !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    env::join_paths(dirs).unwrap_or_else(|_| path_env.map_or_default(OsStr::to_os_string))
}

fn augmented_toolchain_path() -> OsString {
    let cargo_home = env::var_os("CARGO_HOME");
    let home = current_user_home_os();
    let path_env = env::var_os("PATH");
    augmented_toolchain_path_from_values(
        cargo_home.as_deref(),
        home.as_deref(),
        path_env.as_deref(),
    )
}

fn canonicalize_rejecting_symlink(path: &Path) -> Result<PathBuf, ProfileBuildError> {
    let meta = fs::symlink_metadata(path).map_err(|error| ProfileBuildError::io(path, error))?;
    if meta.file_type().is_symlink() {
        return Err(ProfileBuildError::SymlinkRejected {
            path: path.to_path_buf(),
        });
    }
    fs::canonicalize(path).map_err(|error| ProfileBuildError::io(path, error))
}

fn ensure_dir_not_symlink(dir: &Path) -> Result<(), ProfileBuildError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ProfileBuildError::SymlinkRejected {
                    path: dir.to_path_buf(),
                });
            }
            if !meta.is_dir() {
                return Err(ProfileBuildError::Io {
                    path: dir.to_path_buf(),
                    reason: "destination path exists and is not a directory".to_owned(),
                });
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|err| ProfileBuildError::io(dir, err))
        }
        Err(error) => Err(ProfileBuildError::io(dir, error)),
    }
}

fn write_file_rejecting_symlink(path: &Path, bytes: &[u8]) -> Result<(), ProfileBuildError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ProfileBuildError::SymlinkRejected {
                    path: path.to_path_buf(),
                });
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(ProfileBuildError::io(path, error)),
    }
    fs::write(path, bytes).map_err(|error| ProfileBuildError::io(path, error))
}

fn write_readonly_artifact_rejecting_symlink(
    path: &Path,
    bytes: &[u8],
    transport: ProfileTransport,
) -> Result<(), ProfileBuildError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ProfileBuildError::SymlinkRejected {
                    path: path.to_path_buf(),
                });
            }
            // Unlink existing read-only file so re-assembling into the same `output_dir` is idempotent.
            fs::remove_file(path).map_err(|error| ProfileBuildError::io(path, error))?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(ProfileBuildError::io(path, error)),
    }

    fs::write(path, bytes).map_err(|error| ProfileBuildError::io(path, error))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match transport {
            ProfileTransport::ConfinedNative => 0o555,
            ProfileTransport::ConfinedComponent | ProfileTransport::TrustedStatic => 0o444,
        };
        let perms = fs::Permissions::from_mode(mode);
        fs::set_permissions(path, perms).map_err(|error| ProfileBuildError::io(path, error))?;
    }

    #[cfg(not(unix))]
    {
        let _ = transport;
        let mut perms = fs::metadata(path)
            .map_err(|error| ProfileBuildError::io(path, error))?
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).map_err(|error| ProfileBuildError::io(path, error))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l6_dynamic_toolchain_and_registry_cache_resolution_follows_cargo_home_home_path_order() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let custom_cargo_home = tmp.path().join("custom-cargo");
        let fake_home = tmp.path().join("fake-home");
        let path_dir = tmp.path().join("system-bin");

        fs::create_dir_all(custom_cargo_home.join("bin")).unwrap();
        fs::create_dir_all(custom_cargo_home.join("registry/cache")).unwrap();
        fs::create_dir_all(fake_home.join(".cargo/bin")).unwrap();
        fs::create_dir_all(fake_home.join(".cargo/registry/cache")).unwrap();
        fs::create_dir_all(&path_dir).unwrap();

        let exe_name = format!("cargo{}", env::consts::EXE_SUFFIX);
        let cargo_in_cargo_home = custom_cargo_home.join("bin").join(&exe_name);
        let cargo_in_home = fake_home.join(".cargo/bin").join(&exe_name);
        let cargo_in_path = path_dir.join(&exe_name);

        fs::write(&cargo_in_cargo_home, b"#!/bin/sh\n").unwrap();
        fs::write(&cargo_in_home, b"#!/bin/sh\n").unwrap();
        fs::write(&cargo_in_path, b"#!/bin/sh\n").unwrap();

        // 1. Registry cache prefers CARGO_HOME, then HOME/.cargo, else None.
        assert_eq!(
            cargo_registry_cache_dir_from_values(
                Some(custom_cargo_home.as_os_str()),
                Some(fake_home.as_os_str()),
            ),
            Some(custom_cargo_home.join("registry/cache"))
        );
        assert_eq!(
            cargo_registry_cache_dir_from_values(None, Some(fake_home.as_os_str())),
            Some(fake_home.join(".cargo/registry/cache"))
        );
        assert_eq!(cargo_registry_cache_dir_from_values(None, None), None);

        // 2. Binary lookup prefers explicit override -> CARGO_HOME/bin -> HOME/.cargo/bin -> PATH.
        let override_bin = tmp.path().join("override-cargo");
        assert_eq!(
            resolve_tool_binary_from_values(
                Some(&override_bin),
                "cargo",
                Some(custom_cargo_home.as_os_str()),
                Some(fake_home.as_os_str()),
                Some(path_dir.as_os_str()),
            ),
            override_bin
        );
        assert_eq!(
            resolve_tool_binary_from_values(
                None,
                "cargo",
                Some(custom_cargo_home.as_os_str()),
                Some(fake_home.as_os_str()),
                Some(path_dir.as_os_str()),
            ),
            cargo_in_cargo_home
        );
        assert_eq!(
            resolve_tool_binary_from_values(
                None,
                "cargo",
                None,
                Some(fake_home.as_os_str()),
                Some(path_dir.as_os_str()),
            ),
            cargo_in_home
        );
        assert_eq!(
            resolve_tool_binary_from_values(None, "cargo", None, None, Some(path_dir.as_os_str())),
            cargo_in_path
        );
        assert_eq!(
            resolve_tool_binary_from_values(None, "cargo", None, None, None),
            PathBuf::from("cargo")
        );

        // 3. Augmented PATH includes existing CARGO_HOME/bin, HOME/.cargo/bin, and PATH without duplicates.
        let aug = augmented_toolchain_path_from_values(
            Some(custom_cargo_home.as_os_str()),
            Some(fake_home.as_os_str()),
            Some(path_dir.as_os_str()),
        );
        let parsed_dirs: Vec<PathBuf> = env::split_paths(&aug).collect();
        assert_eq!(
            parsed_dirs,
            vec![
                custom_cargo_home.join("bin"),
                fake_home.join(".cargo/bin"),
                path_dir,
            ]
        );
    }
}
