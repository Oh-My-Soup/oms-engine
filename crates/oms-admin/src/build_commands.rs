//! `build`: assembles static profile crates and audits crate sources.

use std::path::{Path, PathBuf};

use oms_profile_builder::{
    AssembleOptions, AssembledProfileReport, OperationalProfileReport,
    OperationalRuntimeBuildManifest, ProfileSpec, TCB_OPT_IN_SCHEMA_VERSION, TcbOptInManifest,
    assemble_operational_runtime_profile, assemble_profile_bundle, audit_crate_tcb,
};
use serde::Serialize;

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
    signing_keys::load_ed25519_signing_key_file,
};

/// Options of `build`.
#[derive(Debug)]
pub struct BuildProfileRequest<'a> {
    pub profile: &'a Path,
    pub output_dir: &'a Path,
    pub tcb_opt_in: Option<&'a Path>,
    /// Compile the generated crate and check the binary.
    pub compile: bool,
    pub release: bool,
    pub cargo_target_dir: Option<PathBuf>,
    pub signing_key_file: Option<&'a Path>,
}

#[derive(Debug, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "serialized JSON report; each flag is a distinct audit fact"
)]
struct ComputeTcbDigestOutput {
    crate_name: String,
    crate_version: String,
    source_dir: PathBuf,
    tree_sha256: String,
    audited_files: Vec<String>,
    has_build_rs: bool,
    build_script_rel_path: Option<String>,
    build_script_sha256: Option<String>,
    is_proc_macro: bool,
    forbids_unsafe: bool,
    allows_unsafe_attr: bool,
    has_unsafe_token: bool,
    is_strictly_safe_rust: bool,
}

#[derive(Debug, Serialize)]
struct BuildProfileOutput {
    profile_name: String,
    binary_name: String,
    output_dir: PathBuf,
    cargo_toml_path: PathBuf,
    main_rs_path: PathBuf,
    attestation_path: PathBuf,
    attestation_sha256: String,
    verus_kernel_tree_sha256: String,
    signed: bool,
    signer_public_key_hex: Option<String>,
    signature_hex: Option<String>,
    static_tcb_crates_count: usize,
    bundled_confined_artifacts_count: usize,
    bundled_artifact_paths: Vec<PathBuf>,
    compiled_binary_path: Option<PathBuf>,
}

/// Audit the source of a crate and print its TCB digest.
pub fn compute_tcb_digest(crate_dir: &Path, json_output: bool) -> AdminResult<()> {
    let audit = audit_crate_tcb(crate_dir).map_err(|error| {
        format!(
            "TCB source-tree audit failed for `{}`: {error}",
            crate_dir.display()
        )
    })?;
    let strictly_safe = audit.is_strictly_safe_rust();
    let out = ComputeTcbDigestOutput {
        crate_name: audit.crate_name,
        crate_version: audit.crate_version,
        source_dir: audit.source_dir,
        tree_sha256: audit.tree_sha256,
        audited_files: audit.audited_files,
        has_build_rs: audit.has_build_rs,
        build_script_rel_path: audit.build_script_rel_path,
        build_script_sha256: audit.build_script_sha256,
        is_proc_macro: audit.is_proc_macro,
        forbids_unsafe: audit.forbids_unsafe,
        allows_unsafe_attr: audit.allows_unsafe_attr,
        has_unsafe_token: audit.has_unsafe_token,
        is_strictly_safe_rust: strictly_safe,
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_line(format_args!("Crate TCB Merkle SHA-256 Audit:"))?;
        print_line(format_args!(
            "  crate            : {}@{}",
            out.crate_name, out.crate_version
        ))?;
        print_line(format_args!(
            "  source_dir       : {}",
            out.source_dir.display()
        ))?;
        print_line(format_args!("  tree_sha256      : {}", out.tree_sha256))?;
        print_line(format_args!(
            "  audited_files    : {}",
            out.audited_files.len()
        ))?;
        print_line(format_args!("  forbids_unsafe   : {}", out.forbids_unsafe))?;
        print_line(format_args!(
            "  strictly_safe    : {}",
            out.is_strictly_safe_rust
        ))?;
        print_line(format_args!("  has_build_rs     : {}", out.has_build_rs))?;
        if let Some(ref bs_sha) = out.build_script_sha256 {
            print_line(format_args!("  build_rs_sha256  : {bs_sha}"))?;
        }
        print_line(format_args!("  is_proc_macro    : {}", out.is_proc_macro))?;
    }
    Ok(())
}

/// Assemble a static profile crate, and compile it if requested.
pub fn build_profile(request: BuildProfileRequest<'_>, json_output: bool) -> AdminResult<()> {
    let profile_spec = ProfileSpec::from_toml_file(request.profile).map_err(|error| {
        format!(
            "invalid profile specification `{}`: {error}",
            request.profile.display()
        )
    })?;
    let opt_in_manifest = load_opt_in_manifest(request.tcb_opt_in, &profile_spec.profile_name)?;
    let signing_key = request
        .signing_key_file
        .map(load_ed25519_signing_key_file)
        .transpose()?;

    let options = AssembleOptions {
        signing_key,
        compile_binary: request.compile,
        release_mode: request.release,
        cargo_target_dir: request.cargo_target_dir,
        cargo_bin: None,
        rustc_bin: None,
    };
    let report = assemble_profile_bundle(
        &profile_spec,
        &opt_in_manifest,
        request.output_dir,
        &options,
    )
    .map_err(|error| format!("profile assembly failed: {error}"))?;
    let out = BuildProfileOutput::from(report);

    if json_output {
        print_json(&out)?;
    } else {
        print_build_summary(&out)?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct BuildOperationalProfileOutput {
    pub profile_name: String,
    pub binary_name: String,
    pub output_dir: PathBuf,
    pub cargo_toml_path: PathBuf,
    pub main_rs_path: PathBuf,
    pub attestation_path: PathBuf,
    pub attestation_sha256: String,
    pub verus_kernel_tree_sha256: String,
    pub signed: bool,
    pub signer_public_key_hex: Option<String>,
    pub signature_hex: Option<String>,
    pub static_tcb_crates_count: usize,
    pub bundled_confined_artifacts_count: usize,
    pub bundled_artifact_paths: Vec<PathBuf>,
    pub compiled_binary_path: Option<PathBuf>,
    pub manifest_path: PathBuf,
    pub workspace_tcb_digest: String,
    pub manifest: OperationalRuntimeBuildManifest,
}

impl From<&OperationalProfileReport> for BuildOperationalProfileOutput {
    fn from(report: &OperationalProfileReport) -> Self {
        let base = BuildProfileOutput::from(report.assembled.clone());
        Self {
            profile_name: base.profile_name,
            binary_name: base.binary_name,
            output_dir: base.output_dir,
            cargo_toml_path: base.cargo_toml_path,
            main_rs_path: base.main_rs_path,
            attestation_path: base.attestation_path,
            attestation_sha256: base.attestation_sha256,
            verus_kernel_tree_sha256: base.verus_kernel_tree_sha256,
            signed: base.signed,
            signer_public_key_hex: base.signer_public_key_hex,
            signature_hex: base.signature_hex,
            static_tcb_crates_count: base.static_tcb_crates_count,
            bundled_confined_artifacts_count: base.bundled_confined_artifacts_count,
            bundled_artifact_paths: base.bundled_artifact_paths,
            compiled_binary_path: base.compiled_binary_path,
            manifest_path: report.manifest_path.clone(),
            workspace_tcb_digest: report.manifest.workspace_tcb_digest.clone(),
            manifest: report.manifest.clone(),
        }
    }
}

/// Assemble a runtime linkage-probe static profile crate
/// (`ProfileBuildKind::RuntimeLinkageProbe`) emitting `OPERATIONAL_RUNTIME_MANIFEST.json`
/// alongside `TCB_BUILD_ATTESTATION.json`.
pub fn build_operational_profile(
    request: BuildProfileRequest<'_>,
    json_output: bool,
) -> AdminResult<OperationalProfileReport> {
    let profile_spec = ProfileSpec::from_toml_file(request.profile).map_err(|error| {
        format!(
            "invalid profile specification `{}`: {error}",
            request.profile.display()
        )
    })?;
    let opt_in_manifest = load_opt_in_manifest(request.tcb_opt_in, &profile_spec.profile_name)?;
    let signing_key = request
        .signing_key_file
        .map(load_ed25519_signing_key_file)
        .transpose()?;

    let options = AssembleOptions {
        signing_key,
        compile_binary: request.compile,
        release_mode: request.release,
        cargo_target_dir: request.cargo_target_dir,
        cargo_bin: None,
        rustc_bin: None,
    };
    let report = assemble_operational_runtime_profile(
        &profile_spec,
        &opt_in_manifest,
        request.output_dir,
        &options,
    )
    .map_err(|error| format!("operational profile assembly failed: {error}"))?;
    let out = BuildProfileOutput::from(report.assembled.clone());

    if json_output {
        let json_payload = BuildOperationalProfileOutput::from(&report);
        print_json(&json_payload)?;
    } else {
        print_build_summary(&out)?;
        print_line(format_args!(
            "  runtime_manifest   : {}",
            report.manifest_path.display()
        ))?;
        print_line(format_args!(
            "  workspace_tcb_sha  : {}",
            report.manifest.workspace_tcb_digest
        ))?;
    }
    Ok(report)
}

/// Load the TCB approvals, or approve nothing if the operator gave no file.
fn load_opt_in_manifest(path: Option<&Path>, profile_name: &str) -> AdminResult<TcbOptInManifest> {
    match path {
        Some(opt_in_path) => TcbOptInManifest::from_toml_file(opt_in_path).map_err(|error| {
            format!(
                "invalid TCB opt-in manifest `{}`: {error}",
                opt_in_path.display()
            )
        }),
        None => Ok(TcbOptInManifest {
            opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
            profile_name: profile_name.to_owned(),
            approved_by: String::new(),
            approved_modules: Vec::new(),
        }),
    }
}

impl From<AssembledProfileReport> for BuildProfileOutput {
    fn from(report: AssembledProfileReport) -> Self {
        let (signed, signer_public_key_hex, signature_hex) = match report.attestation.signature {
            Some(sig) => (true, Some(sig.public_key_hex), Some(sig.signature_hex)),
            None => (false, None, None),
        };
        Self {
            profile_name: report.attestation.profile_name,
            binary_name: report.attestation.binary_name,
            output_dir: report.output_dir,
            cargo_toml_path: report.cargo_toml_path,
            main_rs_path: report.main_rs_path,
            attestation_path: report.attestation_path,
            attestation_sha256: report.attestation.attestation_sha256,
            verus_kernel_tree_sha256: report.attestation.verus_kernel_tree_sha256,
            signed,
            signer_public_key_hex,
            signature_hex,
            static_tcb_crates_count: report.attestation.static_tcb_crates.len(),
            bundled_confined_artifacts_count: report.attestation.bundled_confined_artifacts.len(),
            bundled_artifact_paths: report.bundled_artifact_paths,
            compiled_binary_path: report.compiled_binary_path,
        }
    }
}

fn print_build_summary(out: &BuildProfileOutput) -> AdminResult<()> {
    print_line(format_args!("Assembled OMS static profile bundle:"))?;
    print_line(format_args!("  profile_name       : {}", out.profile_name))?;
    print_line(format_args!("  binary_name        : {}", out.binary_name))?;
    print_line(format_args!(
        "  output_dir         : {}",
        out.output_dir.display()
    ))?;
    print_line(format_args!(
        "  cargo_toml         : {}",
        out.cargo_toml_path.display()
    ))?;
    print_line(format_args!(
        "  main_rs            : {}",
        out.main_rs_path.display()
    ))?;
    print_line(format_args!(
        "  attestation        : {}",
        out.attestation_path.display()
    ))?;
    print_line(format_args!(
        "  attestation_sha256 : {}",
        out.attestation_sha256
    ))?;
    print_line(format_args!(
        "  verus_kernel_sha   : {}",
        out.verus_kernel_tree_sha256
    ))?;
    print_line(format_args!("  ed25519_signed     : {}", out.signed))?;
    print_line(format_args!(
        "  static_tcb_crates  : {}",
        out.static_tcb_crates_count
    ))?;
    print_line(format_args!(
        "  bundled_confined   : {}",
        out.bundled_confined_artifacts_count
    ))?;
    if let Some(ref bin) = out.compiled_binary_path {
        print_line(format_args!("  compiled_binary    : {}", bin.display()))?;
    }
    Ok(())
}
