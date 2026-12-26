//! Finds `cargo`, `rustc` and the local cargo registry cache.

use std::{
    env,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::Command,
};

use oms_platform_user::home_dir;

use crate::error::ProfileBuildError;

const STATIC_SCRUBBED_BUILD_ENV_KEYS: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_BOOTSTRAP",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_TARGET",
];

/// Returns `true` for any environment variable that can alter `rustc`, compiler wrappers,
/// Cargo profile flags (such as `CARGO_PROFILE_RELEASE_PANIC`), target rustflags/linkers/runners,
/// unstable flags, or dependency patches.
pub(super) fn should_scrub_build_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    STATIC_SCRUBBED_BUILD_ENV_KEYS.contains(&upper.as_str())
        || upper.starts_with("CARGO_PROFILE_")
        || (upper.starts_with("CARGO_TARGET_") && upper != "CARGO_TARGET_DIR")
        || upper.starts_with("CARGO_UNSTABLE_")
        || upper.starts_with("CARGO_PATCH_")
}

/// Remove all static and dynamically inherited Cargo/rustc override environment variables from
/// `cmd` so profile builds and version queries cannot be subverted by caller environment state.
pub(super) fn scrub_cargo_and_compiler_env_from<I, K, V>(cmd: &mut Command, inherited: I)
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    for key in STATIC_SCRUBBED_BUILD_ENV_KEYS {
        cmd.env_remove(key);
    }
    for (key, _) in inherited {
        let key_ref = key.as_ref();
        if should_scrub_build_env_key(&key_ref.to_string_lossy()) {
            cmd.env_remove(key_ref);
        }
    }
}

/// Resolve the attested `rustc` binary without honoring untrusted `$RUSTC` environment overrides.
pub(super) fn resolve_rustc(rustc_override: Option<&Path>) -> PathBuf {
    resolve_tool_binary(rustc_override, "rustc")
}

pub(super) fn build_rustc_version_command<I, K, V>(rustc_bin: &Path, inherited: I) -> Command
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let mut cmd = Command::new(rustc_bin);
    scrub_cargo_and_compiler_env_from(&mut cmd, inherited);
    cmd.env("PATH", augmented_toolchain_path());
    cmd.arg("--version");
    cmd
}

pub(super) fn query_rustc_version(
    rustc_override: Option<&Path>,
) -> Result<String, ProfileBuildError> {
    let rustc_bin = resolve_rustc(rustc_override);
    let output = build_rustc_version_command(&rustc_bin, env::vars_os())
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

fn cargo_registry_cache_dir_from_values(
    cargo_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    resolve_cargo_home_from_values(cargo_home, home).map(|dir| dir.join("registry").join("cache"))
}

pub(super) fn cargo_registry_cache_dir() -> Option<PathBuf> {
    let cargo_home = env::var_os("CARGO_HOME");
    let home = home_dir();
    cargo_registry_cache_dir_from_values(
        cargo_home.as_deref(),
        home.as_deref().map(Path::as_os_str),
    )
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

pub(super) fn resolve_tool_binary(override_path: Option<&Path>, tool_name: &str) -> PathBuf {
    let cargo_home = env::var_os("CARGO_HOME");
    let home = home_dir();
    let path_env = env::var_os("PATH");
    resolve_tool_binary_from_values(
        override_path,
        tool_name,
        cargo_home.as_deref(),
        home.as_deref().map(Path::as_os_str),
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

pub(super) fn augmented_toolchain_path() -> OsString {
    let cargo_home = env::var_os("CARGO_HOME");
    let home = home_dir();
    let path_env = env::var_os("PATH");
    augmented_toolchain_path_from_values(
        cargo_home.as_deref(),
        home.as_deref().map(Path::as_os_str),
        path_env.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn dynamic_toolchain_and_registry_cache_resolution_follows_cargo_home_home_path_order() {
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

    #[test]
    fn should_scrub_build_env_key_matches_all_profile_compiler_and_target_overrides() {
        for forbidden in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "RUSTDOCFLAGS",
            "CARGO_ENCODED_RUSTDOCFLAGS",
            "CARGO_BUILD_RUSTDOCFLAGS",
            "RUSTC",
            "CARGO_BUILD_RUSTC",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "RUSTC_BOOTSTRAP",
            "CARGO_BUILD_TARGET",
            "CARGO_PROFILE_RELEASE_PANIC",
            "cargo_profile_dev_panic",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER",
            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUNNER",
            "CARGO_UNSTABLE_BUILD_STD",
            "CARGO_PATCH_CRATES_IO_SERDE_PATH",
        ] {
            assert!(
                should_scrub_build_env_key(forbidden),
                "expected `{forbidden}` to be scrubbed"
            );
        }

        for benign in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "CARGO_TARGET_DIR",
            "RUSTUP_TOOLCHAIN",
        ] {
            assert!(
                !should_scrub_build_env_key(benign),
                "expected benign `{benign}` to remain untouched"
            );
        }
    }
}
