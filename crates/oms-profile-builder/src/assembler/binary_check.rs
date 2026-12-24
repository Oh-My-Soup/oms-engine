//! Compiles the generated crate and checks what the binary reports about itself.

use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

use ed25519_dalek::SigningKey;

use super::{
    bundle::AssembleOptions,
    codegen::CodegenModuleEntry,
    operational::OperationalRuntimeBuildManifest,
    toolchain::{
        augmented_toolchain_path, cargo_registry_cache_dir, resolve_rustc, resolve_tool_binary,
    },
};
use crate::{
    attestation::TcbBuildAttestation,
    error::ProfileBuildError,
    spec::{ProfileBuildKind, ProfileSpec},
};

pub(super) struct BinaryVerifyContext<'a> {
    pub(super) profile: &'a ProfileSpec,
    pub(super) build_kind: ProfileBuildKind,
    pub(super) cargo_toml_path: &'a Path,
    pub(super) output_dir: &'a Path,
    pub(super) expected_attestation: &'a TcbBuildAttestation,
    pub(super) expected_operational_manifest: Option<&'a OperationalRuntimeBuildManifest>,
    pub(super) expected_entries: &'a [CodegenModuleEntry],
    pub(super) options: &'a AssembleOptions,
}

pub(super) fn compile_and_verify_profile_binary(
    ctx: &BinaryVerifyContext<'_>,
) -> Result<PathBuf, ProfileBuildError> {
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
        != Some(build_kind.as_str())
        || desc_json
            .get("interactive_agent_loop")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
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

    // 4. For `OperationalRuntime`, verify `<binary> --print-runtime-manifest` parses, passes
    //    `OperationalRuntimeBuildManifest::verify` against `expected_attestation`, and matches
    //    the assembled `OPERATIONAL_RUNTIME_MANIFEST.json`.
    if build_kind.is_operational_runtime() {
        let Some(expected_manifest) = expected_operational_manifest else {
            return Err(ProfileBuildError::BinaryVerificationFailed {
                flag: "--print-runtime-manifest".to_owned(),
                reason: "missing expected operational runtime manifest".to_owned(),
            });
        };
        let manifest_out = Command::new(&binary_path)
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

    Ok(binary_path)
}

fn run_cargo_build(
    cargo_bin: &Path,
    rustc_bin: &Path,
    cargo_toml_path: &Path,
    target_dir: &Path,
    release_mode: bool,
    offline: bool,
) -> Result<(), ProfileBuildError> {
    let mut cmd = Command::new(cargo_bin);
    cmd.env("PATH", augmented_toolchain_path());
    cmd.env("CARGO_TARGET_DIR", target_dir);
    // The attestation names the version of this compiler.
    cmd.env("RUSTC", rustc_bin);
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
