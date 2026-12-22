//! Version, target paths and crate type read from `Cargo.toml`.

use std::{collections::BTreeMap, fs, path::Path};

use oms_contracts::RelativeResourcePath;

use crate::error::ProfileBuildError;

pub(super) fn resolve_workspace_version(crate_dir: &Path) -> Option<String> {
    let mut cur = crate_dir.parent();
    for _ in 0..3 {
        let dir = cur?;
        let candidate = dir.join("Cargo.toml");
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                if let Ok(raw) = fs::read_to_string(&candidate) {
                    if let Ok(doc) = toml::from_str::<toml::Value>(&raw) {
                        if let Some(ver) = doc
                            .get("workspace")
                            .and_then(|w| w.get("package"))
                            .and_then(|package| package.get("version"))
                            .and_then(toml::Value::as_str)
                        {
                            return Some(ver.to_owned());
                        }
                    }
                }
            }
        }
        cur = dir.parent();
    }
    None
}

pub(super) fn detect_proc_macro(cargo_doc: &toml::Value) -> bool {
    let Some(lib_tbl) = cargo_doc.get("lib").and_then(toml::Value::as_table) else {
        return false;
    };
    if lib_tbl.get("proc-macro").and_then(toml::Value::as_bool) == Some(true)
        || lib_tbl.get("proc_macro").and_then(toml::Value::as_bool) == Some(true)
    {
        return true;
    }
    for key in ["crate-type", "crate_type"] {
        if let Some(arr) = lib_tbl.get(key).and_then(toml::Value::as_array) {
            if arr.iter().any(|value| value.as_str() == Some("proc-macro")) {
                return true;
            }
        }
    }
    false
}

pub(super) fn extract_manifest_target_paths(
    cargo_doc: &toml::Value,
    crate_name: &str,
) -> Result<Vec<String>, ProfileBuildError> {
    let mut out = Vec::new();
    if let Some(lib_path) = cargo_doc
        .get("lib")
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
    {
        let validated = RelativeResourcePath::parse(lib_path).map_err(|error| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "invalid `[lib].path` `{lib_path}` in crate `{crate_name}`: {error}"
            ))
        })?;
        if validated.is_root() {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "empty `[lib].path` in crate `{crate_name}`"
            )));
        }
        out.push(validated.as_str().to_owned());
    }
    if let Some(bins) = cargo_doc.get("bin").and_then(toml::Value::as_array) {
        for bin in bins {
            if let Some(bin_path) = bin.get("path").and_then(toml::Value::as_str) {
                let validated = RelativeResourcePath::parse(bin_path).map_err(|error| {
                    ProfileBuildError::InvalidProfileSpec(format!(
                        "invalid `[[bin]].path` `{bin_path}` in crate `{crate_name}`: {error}"
                    ))
                })?;
                if validated.is_root() {
                    return Err(ProfileBuildError::InvalidProfileSpec(format!(
                        "empty `[[bin]].path` in crate `{crate_name}`"
                    )));
                }
                out.push(validated.as_str().to_owned());
            }
        }
    }
    Ok(out)
}

pub(super) fn resolve_crate_root_rel_path(
    cargo_doc: &toml::Value,
    files: &BTreeMap<String, Vec<u8>>,
) -> Option<String> {
    if let Some(custom) = cargo_doc
        .get("lib")
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
    {
        if files.contains_key(custom) {
            return Some(custom.to_owned());
        }
    }
    if files.contains_key("src/lib.rs") {
        return Some("src/lib.rs".to_owned());
    }
    if files.contains_key("src/main.rs") {
        return Some("src/main.rs".to_owned());
    }
    None
}
