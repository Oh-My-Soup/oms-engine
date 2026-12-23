//! Version, target paths and crate type read from `Cargo.toml`.

use std::{collections::BTreeMap, fs, path::Path};

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::names::may_be_same_name;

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

/// The crate root of the library, or of the program if the crate has no library.
///
/// `None` if a `[lib]` section leads to another file than the usual one, as Cargo permits in
/// edition 2015, or if a file such as `src/LIB.rs` is the library only on some file systems. An
/// innocent `src/main.rs` must not stand in for that file.
pub(super) fn resolve_crate_root_rel_path(
    cargo_doc: &toml::Value,
    files: &BTreeMap<String, Vec<u8>>,
) -> Option<String> {
    let lib = cargo_doc.get("lib");
    let candidates = match lib.and_then(|lib| lib.get("path")) {
        Some(path) => vec![path.as_str()?],
        None if lib.is_some() => vec!["src/lib.rs"],
        None => vec!["src/lib.rs", "src/main.rs"],
    };
    for path in candidates {
        if files.contains_key(path) {
            return Some(path.to_owned());
        }
        if files.keys().any(|found| may_be_same_path(found, path)) {
            return None;
        }
    }
    None
}

/// Whether two relative paths can lead to the same file on some supported system.
fn may_be_same_path(first: &str, second: &str) -> bool {
    first.split('/').count() == second.split('/').count()
        && first
            .split('/')
            .zip(second.split('/'))
            .all(|(first, second)| may_be_same_name(first, second))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_does_not_stand_in_for_a_library_in_another_spelling() {
        let root_of = |manifest: &str, paths: &[&str]| {
            let manifest: toml::Value = toml::from_str(manifest).expect("parse manifest");
            let files: BTreeMap<String, Vec<u8>> = paths
                .iter()
                .map(|path| ((*path).to_owned(), Vec::new()))
                .collect();
            resolve_crate_root_rel_path(&manifest, &files)
        };
        for library in ["src/LIB.rs", "src/lib.RS", "Src/lib.rs"] {
            assert_eq!(root_of("", &[library, "src/main.rs"]), None, "{library}");
        }

        let accepted: [(&[&str], &str); 4] = [
            (&["src/lib.rs", "src/main.rs"], "src/lib.rs"),
            (&["src/LIB.rs", "src/lib.rs", "src/main.rs"], "src/lib.rs"),
            (&["src/main.rs"], "src/main.rs"),
            (
                &["src/bin/lib.rs", "lib.rs", "src/library.rs", "src/main.rs"],
                "src/main.rs",
            ),
        ];
        for (paths, expected) in accepted {
            assert_eq!(root_of("", paths).as_deref(), Some(expected), "{paths:?}");
        }
        let custom = "[lib]\npath = \"code/root.rs\"";
        assert_eq!(
            root_of(custom, &["code/root.rs", "src/main.rs"]).as_deref(),
            Some("code/root.rs")
        );
    }
}
