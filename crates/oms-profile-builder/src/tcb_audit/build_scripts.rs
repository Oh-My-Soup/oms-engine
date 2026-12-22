//! Build scripts declared by `[package].build` or found as `build.rs`.

use std::{collections::BTreeMap, fs, io::ErrorKind, path::Path};

use oms_contracts::RelativeResourcePath;

use super::source_tree::{compute_merkle_root_hex, is_skipped_path, sha256_hex};
use crate::error::ProfileBuildError;

type BuildScriptInspection = (
    bool,
    Option<String>,
    Option<String>,
    BTreeMap<String, Vec<u8>>,
);

pub(super) fn inspect_build_scripts(
    crate_dir: &Path,
    package_tbl: &toml::map::Map<String, toml::Value>,
    crate_name: &str,
) -> Result<BuildScriptInspection, ProfileBuildError> {
    let mut sources = BTreeMap::new();

    match package_tbl.get("build") {
        Some(toml::Value::Boolean(false)) => Ok((false, None, None, sources)),
        None | Some(toml::Value::Boolean(true)) => {
            let explicit_true =
                matches!(package_tbl.get("build"), Some(toml::Value::Boolean(true)));
            let build_rs_path = crate_dir.join("build.rs");
            match fs::symlink_metadata(&build_rs_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(ProfileBuildError::SymlinkRejected {
                            path: build_rs_path,
                        });
                    }
                    if !meta.is_file() {
                        return Err(ProfileBuildError::UnapprovedBuildScript {
                            module_id: crate_name.to_owned(),
                            crate_name: crate_name.to_owned(),
                            reason: "`build.rs` exists and is not a regular file".to_owned(),
                        });
                    }
                    let bytes = fs::read(&build_rs_path)
                        .map_err(|error| ProfileBuildError::io(&build_rs_path, error))?;
                    let digest = sha256_hex(&bytes);
                    sources.insert("build.rs".to_owned(), bytes);
                    Ok((true, Some("build.rs".to_owned()), Some(digest), sources))
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    if explicit_true {
                        Ok((true, Some("build.rs".to_owned()), None, sources))
                    } else {
                        Ok((false, None, None, sources))
                    }
                }
                Err(error) => Err(ProfileBuildError::io(&build_rs_path, error)),
            }
        }
        Some(toml::Value::String(custom_rel)) => {
            let bytes = read_validated_rel_file(crate_dir, custom_rel, crate_name)?;
            let digest = sha256_hex(&bytes);
            sources.insert(custom_rel.clone(), bytes);
            Ok((true, Some(custom_rel.clone()), Some(digest), sources))
        }
        Some(toml::Value::Array(items)) => {
            if items.is_empty() {
                return Ok((false, None, None, sources));
            }
            let mut rels = Vec::with_capacity(items.len());
            for item in items {
                let Some(rel) = item.as_str() else {
                    return Err(ProfileBuildError::UnapprovedBuildScript {
                        module_id: crate_name.to_owned(),
                        crate_name: crate_name.to_owned(),
                        reason: "non-string entry in `[package].build` array".to_owned(),
                    });
                };
                let bytes = read_validated_rel_file(crate_dir, rel, crate_name)?;
                rels.push(rel.to_owned());
                sources.insert(rel.to_owned(), bytes);
            }
            rels.sort();
            let combined_digest = if sources.len() == 1 {
                sources.values().next().map(|script| sha256_hex(script))
            } else {
                Some(compute_merkle_root_hex(&sources))
            };
            Ok((true, Some(rels.join(",")), combined_digest, sources))
        }
        Some(_) => Err(ProfileBuildError::UnapprovedBuildScript {
            module_id: crate_name.to_owned(),
            crate_name: crate_name.to_owned(),
            reason: "unsupported `[package].build` value in Cargo.toml".to_owned(),
        }),
    }
}

fn read_validated_rel_file(
    crate_dir: &Path,
    rel_raw: &str,
    crate_name: &str,
) -> Result<Vec<u8>, ProfileBuildError> {
    let validated = RelativeResourcePath::parse(rel_raw).map_err(|error| {
        ProfileBuildError::UnapprovedBuildScript {
            module_id: crate_name.to_owned(),
            crate_name: crate_name.to_owned(),
            reason: format!("invalid `[package].build` path `{rel_raw}`: {error}"),
        }
    })?;
    if validated.is_root() {
        return Err(ProfileBuildError::UnapprovedBuildScript {
            module_id: crate_name.to_owned(),
            crate_name: crate_name.to_owned(),
            reason: "`[package].build` path must not be empty".to_owned(),
        });
    }
    if is_skipped_path(validated.as_str()) {
        return Err(ProfileBuildError::UnapprovedBuildScript {
            module_id: crate_name.to_owned(),
            crate_name: crate_name.to_owned(),
            reason: format!(
                "`[package].build` path `{rel_raw}` is in a directory that the audit skips"
            ),
        });
    }
    let mut cur = crate_dir.to_path_buf();
    for seg in validated.segments() {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|error| {
            ProfileBuildError::UnapprovedBuildScript {
                module_id: crate_name.to_owned(),
                crate_name: crate_name.to_owned(),
                reason: format!("cannot stat build script path `{}`: {error}", cur.display()),
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(ProfileBuildError::SymlinkRejected { path: cur });
        }
    }
    fs::read(&cur).map_err(|error| ProfileBuildError::io(&cur, error))
}
