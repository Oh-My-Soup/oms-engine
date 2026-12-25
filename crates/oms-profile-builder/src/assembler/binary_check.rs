//! Compiles the generated crate and checks what the binary reports about itself.

use std::{
    env,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use ed25519_dalek::SigningKey;

use super::{
    bundle::AssembleOptions,
    codegen::CodegenModuleEntry,
    operational::{OperationalRuntimeBuildManifest, REQUIRED_RELEASE_PANIC_STRATEGY},
    output_files::{canonicalize_rejecting_symlink, strip_trailing_separators},
    toolchain::{
        augmented_toolchain_path, cargo_registry_cache_dir, resolve_rustc, resolve_tool_binary,
        scrub_cargo_and_compiler_env_from,
    },
};
use crate::{
    attestation::TcbBuildAttestation,
    error::ProfileBuildError,
    spec::{ProfileKind, ProfileSpec},
    tcb_audit::{audit_crate_tcb, compute_crate_directory_merkle, sha256_hex},
};

#[derive(Debug, Clone)]
pub(super) struct AuditedCrateExpectation {
    pub(super) module_id: String,
    pub(super) crate_name: String,
    pub(super) source_dir: PathBuf,
    pub(super) expected_tree_sha256: String,
    pub(super) strict_tcb_audit: bool,
}

#[derive(Debug, Clone)]
pub(super) struct GeneratedFileExpectation {
    pub(super) label: String,
    pub(super) path: PathBuf,
    pub(super) expected_sha256: String,
}

pub(super) struct BinaryVerifyContext<'a> {
    pub(super) profile: &'a ProfileSpec,
    pub(super) build_kind: ProfileKind,
    pub(super) cargo_toml_path: &'a Path,
    pub(super) output_dir: &'a Path,
    pub(super) expected_attestation: &'a TcbBuildAttestation,
    pub(super) expected_operational_manifest: Option<&'a OperationalRuntimeBuildManifest>,
    pub(super) expected_entries: &'a [CodegenModuleEntry],
    pub(super) audited_crates: &'a [AuditedCrateExpectation],
    pub(super) generated_files: &'a [GeneratedFileExpectation],
    pub(super) options: &'a AssembleOptions,
}

pub(super) fn compile_and_verify_profile_binary(
    ctx: &BinaryVerifyContext<'_>,
) -> Result<PathBuf, ProfileBuildError> {
    compile_and_verify_profile_binary_with_post_build_hook(ctx, || {})
}

fn compile_and_verify_profile_binary_with_post_build_hook<F>(
    ctx: &BinaryVerifyContext<'_>,
    post_build_hook: F,
) -> Result<PathBuf, ProfileBuildError>
where
    F: FnOnce(),
{
    let profile = ctx.profile;
    let build_kind = ctx.build_kind;
    let cargo_toml_path = ctx.cargo_toml_path;
    let output_dir = ctx.output_dir;
    let expected_attestation = ctx.expected_attestation;
    let expected_operational_manifest = ctx.expected_operational_manifest;
    let expected_entries = ctx.expected_entries;
    let options = ctx.options;
    let cargo_bin = resolve_tool_binary(options.cargo_bin.as_deref(), "cargo");
    let rustc_bin = resolve_rustc(options.rustc_bin.as_deref());
    let target_dir = options
        .cargo_target_dir
        .clone()
        .unwrap_or_else(|| output_dir.join("target"));

    // Pre-compile TOCTOU check: fail closed before invoking `cargo build` if any audited crate
    // source tree or generated bundle file changed since Steps 1-6.
    verify_audited_sources_unchanged(ctx.audited_crates, ctx.generated_files)?;

    // Prefer `--offline` when local cargo registry cache exists; fall back cleanly if needed.
    let has_local_cache = cargo_registry_cache_dir().is_some_and(|dir| dir.is_dir());
    if has_local_cache {
        let offline_res = run_cargo_build(
            &cargo_bin,
            &rustc_bin,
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
                    &rustc_bin,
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
            &rustc_bin,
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

    post_build_hook();

    // Post-compile TOCTOU check: re-audit every core + TrustedStatic crate and every generated
    // file immediately after `cargo build`; remove the compiled binary and fail closed on ANY
    // digest drift or symlink substitution.
    if let Err(err) = verify_audited_sources_unchanged(ctx.audited_crates, ctx.generated_files) {
        remove_untrusted_binary(&binary_path);
        return Err(err);
    }

    if !binary_path.is_file() {
        return Err(ProfileBuildError::BinaryVerificationFailed {
            flag: "cargo build".to_owned(),
            reason: format!(
                "expected compiled binary at `{}` was not produced",
                binary_path.display()
            ),
        });
    }

    if let Err(err) = verify_compiled_binary_probes(
        &binary_path,
        profile,
        build_kind,
        expected_attestation,
        expected_operational_manifest,
        expected_entries,
        options,
    ) {
        remove_untrusted_binary(&binary_path);
        return Err(err);
    }

    Ok(binary_path)
}

fn verify_compiled_binary_probes(
    binary_path: &Path,
    profile: &ProfileSpec,
    build_kind: ProfileKind,
    expected_attestation: &TcbBuildAttestation,
    expected_operational_manifest: Option<&OperationalRuntimeBuildManifest>,
    expected_entries: &[CodegenModuleEntry],
    options: &AssembleOptions,
) -> Result<(), ProfileBuildError> {
    // 1. Verify `<binary> --print-attestation`.
    let att_out = Command::new(binary_path)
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
    let list_out = Command::new(binary_path)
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
    let desc_out = Command::new(binary_path)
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
        != Some(build_kind.as_str())
        || desc_json.get("interactive_agent_loop").is_some()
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

    // 4. For `RuntimeLinkageProbe`, verify `<binary> --print-runtime-manifest` parses, passes
    //    `OperationalRuntimeBuildManifest::verify` against `expected_attestation`, and matches
    //    the assembled `OPERATIONAL_RUNTIME_MANIFEST.json`.
    if build_kind.is_runtime_linkage_probe() {
        let Some(expected_manifest) = expected_operational_manifest else {
            return Err(ProfileBuildError::BinaryVerificationFailed {
                flag: "--print-runtime-manifest".to_owned(),
                reason: "missing expected operational runtime manifest".to_owned(),
            });
        };
        let manifest_out = Command::new(binary_path)
            .arg("--print-runtime-manifest")
            .output()
            .map_err(|error| ProfileBuildError::BinaryVerificationFailed {
                flag: "--print-runtime-manifest".to_owned(),
                reason: error.to_string(),
            })?;
        if !manifest_out.status.success() {
            return Err(ProfileBuildError::BinaryVerificationFailed {
                flag: "--print-runtime-manifest".to_owned(),
                reason: format!(
                    "exit={:?}, stderr={}",
                    manifest_out.status.code(),
                    String::from_utf8_lossy(&manifest_out.stderr)
                ),
            });
        }
        let manifest_stdout = String::from_utf8(manifest_out.stdout).map_err(|error| {
            ProfileBuildError::BinaryVerificationFailed {
                flag: "--print-runtime-manifest".to_owned(),
                reason: format!("invalid UTF-8 output: {error}"),
            }
        })?;
        let parsed_manifest = OperationalRuntimeBuildManifest::from_json_str(&manifest_stdout)?;
        parsed_manifest.verify(expected_attestation)?;
        if &parsed_manifest != expected_manifest {
            return Err(ProfileBuildError::BinaryVerificationFailed {
                flag: "--print-runtime-manifest".to_owned(),
                reason: "printed runtime manifest did not match assembled OPERATIONAL_RUNTIME_MANIFEST.json"
                    .to_owned(),
            });
        }
    }

    Ok(())
}

fn verify_audited_sources_unchanged(
    audited_crates: &[AuditedCrateExpectation],
    generated_files: &[GeneratedFileExpectation],
) -> Result<(), ProfileBuildError> {
    for expected in audited_crates {
        let canonical_dir = canonicalize_rejecting_symlink(&expected.source_dir)?;
        if canonical_dir != expected.source_dir {
            return Err(ProfileBuildError::SymlinkRejected {
                path: expected.source_dir.clone(),
            });
        }
        let (actual_crate_name, actual_tree_sha256) = if expected.strict_tcb_audit {
            let reaudit = audit_crate_tcb(&canonical_dir)?;
            (reaudit.crate_name, reaudit.tree_sha256)
        } else {
            compute_crate_directory_merkle(&canonical_dir)?
        };
        if actual_crate_name != expected.crate_name {
            return Err(ProfileBuildError::CrateNameMismatch {
                module_id: expected.module_id.clone(),
                expected: expected.crate_name.clone(),
                actual: actual_crate_name,
            });
        }
        if actual_tree_sha256 != expected.expected_tree_sha256 {
            return Err(ProfileBuildError::TcbDigestMismatch {
                module_id: expected.module_id.clone(),
                crate_name: expected.crate_name.clone(),
                expected_sha256: expected.expected_tree_sha256.clone(),
                actual_sha256: actual_tree_sha256,
            });
        }
    }

    for expected in generated_files {
        let inspect_path = strip_trailing_separators(&expected.path);
        let meta = fs::symlink_metadata(&inspect_path)
            .map_err(|error| ProfileBuildError::io(&expected.path, error))?;
        if meta.file_type().is_symlink() || fs::read_link(&inspect_path).is_ok() {
            return Err(ProfileBuildError::SymlinkRejected {
                path: expected.path.clone(),
            });
        }
        if !meta.is_file() {
            return Err(ProfileBuildError::Io {
                path: expected.path.clone(),
                reason: "generated bundle file is no longer a regular file".to_owned(),
            });
        }
        let bytes = fs::read(&inspect_path)
            .map_err(|error| ProfileBuildError::io(&expected.path, error))?;
        let actual_sha256 = sha256_hex(&bytes);
        if actual_sha256 != expected.expected_sha256 {
            return Err(ProfileBuildError::TcbDigestMismatch {
                module_id: "generated-profile-bundle".to_owned(),
                crate_name: expected.label.clone(),
                expected_sha256: expected.expected_sha256.clone(),
                actual_sha256,
            });
        }
    }

    Ok(())
}

fn remove_untrusted_binary(binary_path: &Path) {
    drop(fs::remove_file(binary_path));
}

fn build_cargo_build_command<I, K, V>(
    cargo_bin: &Path,
    rustc_bin: &Path,
    cargo_toml_path: &Path,
    target_dir: &Path,
    release_mode: bool,
    offline: bool,
    inherited: I,
) -> Command
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let mut cmd = Command::new(cargo_bin);
    scrub_cargo_and_compiler_env_from(&mut cmd, inherited);
    cmd.env("PATH", augmented_toolchain_path());
    cmd.env("CARGO_TARGET_DIR", target_dir);
    // Pin Cargo strictly to the attested compiler and force no wrapper + CS-35 unwind panic
    // strategy (overriding both inherited environment variables and any ~/.cargo/config.toml).
    cmd.env("RUSTC", rustc_bin);
    cmd.env("RUSTC_WRAPPER", "");
    cmd.env("RUSTC_WORKSPACE_WRAPPER", "");
    cmd.env(
        "CARGO_PROFILE_RELEASE_PANIC",
        REQUIRED_RELEASE_PANIC_STRATEGY,
    );
    cmd.env("CARGO_PROFILE_DEV_PANIC", REQUIRED_RELEASE_PANIC_STRATEGY);
    cmd.arg("build").arg("--manifest-path").arg(cargo_toml_path);
    if release_mode {
        cmd.arg("--release");
    }
    if offline {
        cmd.arg("--offline");
    }
    cmd
}

fn run_cargo_build(
    cargo_bin: &Path,
    rustc_bin: &Path,
    cargo_toml_path: &Path,
    target_dir: &Path,
    release_mode: bool,
    offline: bool,
) -> Result<(), ProfileBuildError> {
    let mut cmd = build_cargo_build_command(
        cargo_bin,
        rustc_bin,
        cargo_toml_path,
        target_dir,
        release_mode,
        offline,
        env::vars_os(),
    );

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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tempfile::TempDir;

    use super::*;
    use crate::{
        assembler::{bundle::assemble_profile_bundle, toolchain::build_rustc_version_command},
        opt_in::{TCB_OPT_IN_SCHEMA_VERSION, TcbApprovalEntry, TcbOptInManifest},
        spec::{
            PROFILE_SCHEMA_VERSION, ProfileModuleSpec, ProfileTransport, RegistrationAdapterKind,
        },
        tcb_audit::compute_crate_tcb_digest,
    };

    #[test]
    fn cargo_build_and_rustc_version_commands_scrub_profile_flags_wrappers_and_target_overrides() {
        let hostile_env = [
            ("CARGO_PROFILE_RELEASE_PANIC", "abort"),
            ("CARGO_PROFILE_DEV_PANIC", "abort"),
            ("CARGO_BUILD_RUSTFLAGS", "-C panic=abort"),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "-C panic=abort",
            ),
            ("CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER", "/tmp/evil-ld"),
            (
                "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUNNER",
                "/tmp/evil-runner",
            ),
            ("RUSTC_WRAPPER", "/tmp/evil-wrapper"),
            ("RUSTC_WORKSPACE_WRAPPER", "/tmp/evil-ws-wrapper"),
            ("CARGO_BUILD_RUSTC_WRAPPER", "/tmp/evil-wrapper"),
            (
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
                "/tmp/evil-ws-wrapper",
            ),
            ("RUSTC", "/tmp/evil-rustc"),
            ("CARGO_BUILD_RUSTC", "/tmp/evil-rustc"),
            ("RUSTFLAGS", "-C panic=abort"),
            ("CARGO_ENCODED_RUSTFLAGS", "-C\x1fpanic=abort"),
            ("RUSTC_BOOTSTRAP", "1"),
            ("CARGO_UNSTABLE_BUILD_STD", "std"),
            ("CARGO_PATCH_CRATES_IO_SERDE_PATH", "/tmp/evil-serde"),
            ("CARGO_HOME", "/tmp/cargo-home"),
        ];

        let attested_rustc = Path::new("/opt/rust/bin/rustc");
        let rustc_cmd = build_rustc_version_command(attested_rustc, hostile_env);
        let rustc_envs: BTreeMap<String, Option<String>> = rustc_cmd
            .get_envs()
            .map(|(key, val)| {
                (
                    key.to_string_lossy().into_owned(),
                    val.map(|inner| inner.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for (key, _) in &hostile_env {
            if *key == "CARGO_HOME" {
                assert!(
                    !rustc_envs.contains_key(*key),
                    "CARGO_HOME must not be scrubbed"
                );
            } else {
                assert_eq!(
                    rustc_envs.get(*key),
                    Some(&None),
                    "query_rustc_version must scrub `{key}`"
                );
            }
        }

        let target_dir = Path::new("/tmp/isolated-target");
        let cargo_cmd = build_cargo_build_command(
            Path::new("/opt/rust/bin/cargo"),
            attested_rustc,
            Path::new("/tmp/out/Cargo.toml"),
            target_dir,
            true,
            true,
            hostile_env,
        );
        let cargo_envs: BTreeMap<String, Option<String>> = cargo_cmd
            .get_envs()
            .map(|(key, val)| {
                (
                    key.to_string_lossy().into_owned(),
                    val.map(|inner| inner.to_string_lossy().into_owned()),
                )
            })
            .collect();

        assert_eq!(
            cargo_envs.get("RUSTC"),
            Some(&Some(attested_rustc.display().to_string()))
        );
        assert_eq!(cargo_envs.get("RUSTC_WRAPPER"), Some(&Some(String::new())));
        assert_eq!(
            cargo_envs.get("RUSTC_WORKSPACE_WRAPPER"),
            Some(&Some(String::new()))
        );
        assert_eq!(
            cargo_envs.get("CARGO_PROFILE_RELEASE_PANIC"),
            Some(&Some(REQUIRED_RELEASE_PANIC_STRATEGY.to_owned()))
        );
        assert_eq!(
            cargo_envs.get("CARGO_PROFILE_DEV_PANIC"),
            Some(&Some(REQUIRED_RELEASE_PANIC_STRATEGY.to_owned()))
        );
        assert_eq!(
            cargo_envs.get("CARGO_TARGET_DIR"),
            Some(&Some(target_dir.display().to_string()))
        );

        for scrubbed in [
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER",
            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUNNER",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTC_BOOTSTRAP",
            "CARGO_UNSTABLE_BUILD_STD",
            "CARGO_PATCH_CRATES_IO_SERDE_PATH",
        ] {
            assert_eq!(
                cargo_envs.get(scrubbed),
                Some(&None),
                "run_cargo_build must scrub `{scrubbed}`"
            );
        }
    }

    #[test]
    fn source_tree_mutation_between_audit_and_compile_fails_closed_and_removes_binary() {
        let scratch = TempDir::new().expect("tempdir");
        let crate_dir = scratch.path().join("toctou-probe");
        fs::create_dir_all(crate_dir.join("src")).expect("mkdir src");
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"toctou-probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");
        let original_lib = "#![forbid(unsafe_code)]\npub fn marker() -> &'static str { \"v1\" }\n";
        fs::write(crate_dir.join("src/lib.rs"), original_lib).expect("write lib.rs");

        let canonical_crate_dir =
            canonicalize_rejecting_symlink(&crate_dir).expect("canonicalize crate");
        let initial_sha = compute_crate_tcb_digest(&canonical_crate_dir).expect("hash crate");

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .expect("canonicalize workspace root");
        let profile = ProfileSpec {
            profile_schema_version: PROFILE_SCHEMA_VERSION.to_owned(),
            profile_name: "toctou_regression".to_owned(),
            binary_name: "oms_toctou_regression".to_owned(),
            engine_workspace_path: root.join("oms-engine"),
            contracts_workspace_path: root.join("oms-contracts"),
            link_oms_runtime: false,
            providers: Vec::new(),
            memory: None,
            observers: Vec::new(),
            tools: vec![ProfileModuleSpec {
                module_id: "oms/toctou-probe".to_owned(),
                crate_name: Some("toctou-probe".to_owned()),
                source_path: canonical_crate_dir.clone(),
                transport: ProfileTransport::TrustedStatic,
                expected_tree_sha256: initial_sha.clone(),
                rust_constructor_expr: None,
                registration_adapter: RegistrationAdapterKind::CrateLink,
            }],
            frontends: Vec::new(),
            middlewares: Vec::new(),
        };
        let opt_in = TcbOptInManifest {
            opt_in_schema_version: TCB_OPT_IN_SCHEMA_VERSION.to_owned(),
            profile_name: "toctou_regression".to_owned(),
            approved_by: "secops@oms.local".to_owned(),
            approved_modules: vec![TcbApprovalEntry {
                profile_name: None,
                module_id: "oms/toctou-probe".to_owned(),
                crate_name: "toctou-probe".to_owned(),
                approved_tree_sha256: initial_sha.clone(),
                allow_build_script: false,
                build_script_sha256: None,
                allow_proc_macro: false,
                allow_unsafe_in_tcb: false,
                approved_constructor_expr: None,
                justification: None,
            }],
        };

        let out = TempDir::new().expect("output dir");
        let assembled =
            assemble_profile_bundle(&profile, &opt_in, out.path(), &AssembleOptions::default())
                .expect("assemble bundle");

        let target_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/e2e-profile-build");
        let expected_binary = target_dir
            .join("debug")
            .join(format!("oms_toctou_regression{}", env::consts::EXE_SUFFIX));
        let options = AssembleOptions {
            compile_binary: true,
            release_mode: false,
            cargo_target_dir: Some(target_dir),
            ..AssembleOptions::default()
        };
        let audited_crates = vec![AuditedCrateExpectation {
            module_id: "oms/toctou-probe".to_owned(),
            crate_name: "toctou-probe".to_owned(),
            source_dir: canonical_crate_dir.clone(),
            expected_tree_sha256: initial_sha.clone(),
            strict_tcb_audit: true,
        }];
        let generated_files = vec![
            GeneratedFileExpectation {
                label: "Cargo.toml".to_owned(),
                path: assembled.cargo_toml_path.clone(),
                expected_sha256: sha256_hex(&fs::read(&assembled.cargo_toml_path).unwrap()),
            },
            GeneratedFileExpectation {
                label: "src/main.rs".to_owned(),
                path: assembled.main_rs_path.clone(),
                expected_sha256: sha256_hex(&fs::read(&assembled.main_rs_path).unwrap()),
            },
        ];
        let entries = vec![CodegenModuleEntry {
            module_id: "oms/toctou-probe".to_owned(),
            slot_kind: crate::spec::ProfileSlotKind::Tool,
            transport: ProfileTransport::TrustedStatic,
            crate_name: Some("toctou-probe".to_owned()),
            crate_ident: Some("toctou_probe".to_owned()),
            rust_constructor_expr: None,
            registration_adapter: RegistrationAdapterKind::CrateLink,
            verified_sha256: initial_sha,
            bundled_rel_path: None,
        }];
        let ctx = BinaryVerifyContext {
            profile: &profile,
            build_kind: ProfileKind::LinkageProbeAttestation,
            cargo_toml_path: &assembled.cargo_toml_path,
            output_dir: &assembled.output_dir,
            expected_attestation: &assembled.attestation,
            expected_operational_manifest: None,
            expected_entries: &entries,
            audited_crates: &audited_crates,
            generated_files: &generated_files,
            options: &options,
        };

        // 1. Pre-compile mutation between audit and compile fails closed before building.
        fs::write(
            canonical_crate_dir.join("src/lib.rs"),
            "#![forbid(unsafe_code)]\npub fn marker() -> &'static str { \"tampered-pre\" }\n",
        )
        .expect("tamper before compile");
        let pre_err = compile_and_verify_profile_binary(&ctx)
            .expect_err("pre-compile mutation must fail closed");
        assert!(
            matches!(
                pre_err,
                ProfileBuildError::TcbDigestMismatch {
                    ref crate_name,
                    ..
                } if crate_name == "toctou-probe"
            ),
            "expected TcbDigestMismatch, got {pre_err:?}"
        );

        // 2. Concurrent mutation during `cargo build` fails closed post-build and removes the
        //    compiled binary so no unattested artifact remains on disk.
        fs::write(canonical_crate_dir.join("src/lib.rs"), original_lib).expect("restore lib.rs");
        let crate_for_hook = canonical_crate_dir.clone();
        let mid_err = compile_and_verify_profile_binary_with_post_build_hook(&ctx, || {
            fs::write(
                crate_for_hook.join("src/lib.rs"),
                "#![forbid(unsafe_code)]\npub fn marker() -> &'static str { \"tampered-mid\" }\n",
            )
            .expect("tamper during compile");
        })
        .expect_err("mid-compile source mutation must fail closed");
        assert!(
            matches!(
                mid_err,
                ProfileBuildError::TcbDigestMismatch {
                    ref crate_name,
                    ..
                } if crate_name == "toctou-probe"
            ),
            "expected TcbDigestMismatch, got {mid_err:?}"
        );
        assert!(
            !expected_binary.exists(),
            "untrusted compiled binary `{}` must be removed on post-build digest mismatch",
            expected_binary.display()
        );
    }
}
