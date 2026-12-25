//! Transitive local path-dependency TCB discovery and Merkle auditing.
//!
//! Walks `[dependencies]`, `[build-dependencies]`, and all `[target.<cfg>.dependencies]` /
//! `[target.<cfg>.build-dependencies]` tables across every audited crate (skipping
//! `[dev-dependencies]`), resolving both direct `{ path = "..." }` and `{ workspace = true }`
//! workspace-inherited path dependencies so `core_tcb_crates`, pre/post-build TOCTOU checks, and
//! `workspace_tcb_digest` cover every linked local workspace crate.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use super::output_files::canonicalize_rejecting_symlink;
use crate::{error::ProfileBuildError, tcb_audit::compute_crate_directory_merkle};

/// Hard upper bound on transitively discovered local path-dependency crates (`CS-37`).
pub(super) const MAX_TRANSITIVE_TCB_CRATES: usize = 256;

/// Maximum ancestor directories searched when locating an enclosing `[workspace]` `Cargo.toml`.
const MAX_WORKSPACE_SEARCH_DEPTH: usize = 16;

/// A transitively discovered local path-dependency crate and its verified source-tree Merkle hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TransitiveTcbCrate {
    pub(super) crate_name: String,
    pub(super) source_dir: PathBuf,
    pub(super) tree_sha256: String,
}

/// Recursively walk and Merkle-audit every transitive local path-dependency crate reachable from
/// `seed_crates`.
///
/// `seed_crates` contains `(crate_name, canonical_source_dir)` for every already-audited direct
/// core or `TrustedStatic` crate. Returns ONLY newly discovered transitive crates (never
/// duplicating seed crates), sorted deterministically by `crate_name`.
pub(super) fn discover_and_audit_transitive_tcb_crates(
    seed_crates: &[(String, PathBuf)],
) -> Result<Vec<TransitiveTcbCrate>, ProfileBuildError> {
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut known_crate_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut queue: VecDeque<(String, PathBuf)> = VecDeque::new();
    let mut workspace_cache: BTreeMap<PathBuf, toml::Value> = BTreeMap::new();

    for (crate_name, canonical_dir) in seed_crates {
        if let Some(existing_dir) = known_crate_paths.get(crate_name) {
            if existing_dir != canonical_dir {
                return Err(ProfileBuildError::InvalidProfileSpec(format!(
                    "audited crate `{crate_name}` resolves to conflicting paths `{}` and `{}`",
                    existing_dir.display(),
                    canonical_dir.display()
                )));
            }
        } else {
            known_crate_paths.insert(crate_name.clone(), canonical_dir.clone());
        }
        if visited_dirs.insert(canonical_dir.clone()) {
            queue.push_back((crate_name.clone(), canonical_dir.clone()));
        }
    }

    let mut discovered: Vec<TransitiveTcbCrate> = Vec::new();

    while let Some((parent_name, parent_dir)) = queue.pop_front() {
        let raw_dep_paths =
            collect_local_path_deps_for_crate(&parent_name, &parent_dir, &mut workspace_cache)?;

        for raw_dep_path in raw_dep_paths {
            let canonical_dep_dir = canonicalize_rejecting_symlink(&raw_dep_path)?;
            if !visited_dirs.insert(canonical_dep_dir.clone()) {
                continue;
            }
            if discovered.len() >= MAX_TRANSITIVE_TCB_CRATES {
                return Err(ProfileBuildError::InvalidProfileSpec(format!(
                    "transitive local path-dependency count exceeds maximum {MAX_TRANSITIVE_TCB_CRATES}"
                )));
            }

            let (dep_crate_name, tree_sha256) = compute_crate_directory_merkle(&canonical_dep_dir)?;
            if let Some(existing_dir) = known_crate_paths.get(&dep_crate_name) {
                if existing_dir != &canonical_dep_dir {
                    return Err(ProfileBuildError::InvalidProfileSpec(format!(
                        "transitive path dependency `{dep_crate_name}` resolves to conflicting paths `{}` and `{}`",
                        existing_dir.display(),
                        canonical_dep_dir.display()
                    )));
                }
            } else {
                known_crate_paths.insert(dep_crate_name.clone(), canonical_dep_dir.clone());
            }

            queue.push_back((dep_crate_name.clone(), canonical_dep_dir.clone()));
            discovered.push(TransitiveTcbCrate {
                crate_name: dep_crate_name,
                source_dir: canonical_dep_dir,
                tree_sha256,
            });
        }
    }

    discovered.sort_by(|left, right| {
        (&left.crate_name, &left.source_dir).cmp(&(&right.crate_name, &right.source_dir))
    });
    Ok(discovered)
}

fn collect_local_path_deps_for_crate(
    crate_name: &str,
    crate_dir: &Path,
    workspace_cache: &mut BTreeMap<PathBuf, toml::Value>,
) -> Result<Vec<PathBuf>, ProfileBuildError> {
    let cargo_toml_path = crate_dir.join("Cargo.toml");
    let cargo_doc = read_non_symlink_toml(&cargo_toml_path)?;

    let mut dep_paths: Vec<PathBuf> = Vec::new();
    let mut enclosing_workspace: Option<(PathBuf, toml::Value)> = None;

    for section in ["dependencies", "build-dependencies", "build_dependencies"] {
        if let Some(table) = cargo_doc.get(section).and_then(toml::Value::as_table) {
            extract_paths_from_dep_table(
                crate_name,
                crate_dir,
                &cargo_doc,
                table,
                &mut enclosing_workspace,
                workspace_cache,
                &mut dep_paths,
            )?;
        }
    }

    if let Some(targets_tbl) = cargo_doc.get("target").and_then(toml::Value::as_table) {
        for target_val in targets_tbl.values() {
            let Some(target_tbl) = target_val.as_table() else {
                continue;
            };
            for section in ["dependencies", "build-dependencies", "build_dependencies"] {
                if let Some(table) = target_tbl.get(section).and_then(toml::Value::as_table) {
                    extract_paths_from_dep_table(
                        crate_name,
                        crate_dir,
                        &cargo_doc,
                        table,
                        &mut enclosing_workspace,
                        workspace_cache,
                        &mut dep_paths,
                    )?;
                }
            }
        }
    }

    dep_paths.sort();
    dep_paths.dedup();
    Ok(dep_paths)
}

fn extract_paths_from_dep_table(
    crate_name: &str,
    crate_dir: &Path,
    cargo_doc: &toml::Value,
    dep_table: &toml::map::Map<String, toml::Value>,
    enclosing_workspace: &mut Option<(PathBuf, toml::Value)>,
    workspace_cache: &mut BTreeMap<PathBuf, toml::Value>,
    out_paths: &mut Vec<PathBuf>,
) -> Result<(), ProfileBuildError> {
    for (dep_key, dep_val) in dep_table {
        let Some(entry_tbl) = dep_val.as_table() else {
            continue;
        };

        if let Some(path_val) = entry_tbl.get("path") {
            let Some(rel_path) = path_val.as_str() else {
                return Err(ProfileBuildError::InvalidProfileSpec(format!(
                    "dependency `{dep_key}` in crate `{crate_name}` has non-string `path`"
                )));
            };
            out_paths.push(crate_dir.join(rel_path));
            continue;
        }

        if entry_tbl.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
            if enclosing_workspace.is_none() {
                let resolved_ws =
                    find_enclosing_workspace(crate_name, crate_dir, cargo_doc, workspace_cache)?;
                *enclosing_workspace = Some(resolved_ws);
            }
            let Some((ws_dir, ws_doc)) = enclosing_workspace.as_ref() else {
                return Err(ProfileBuildError::InvalidProfileSpec(format!(
                    "crate `{crate_name}` inherits workspace dependency `{dep_key}` without an enclosing `[workspace]`"
                )));
            };
            if let Some(ws_path) = resolve_workspace_dep_path(crate_name, dep_key, ws_dir, ws_doc)?
            {
                out_paths.push(ws_path);
            }
        }
    }
    Ok(())
}

fn find_enclosing_workspace(
    crate_name: &str,
    crate_dir: &Path,
    cargo_doc: &toml::Value,
    workspace_cache: &mut BTreeMap<PathBuf, toml::Value>,
) -> Result<(PathBuf, toml::Value), ProfileBuildError> {
    // 1. Explicit `[package].workspace = "..."` override.
    if let Some(ws_rel) = cargo_doc
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|pkg| pkg.get("workspace"))
        .and_then(toml::Value::as_str)
    {
        let ws_dir = canonicalize_rejecting_symlink(&crate_dir.join(ws_rel))?;
        let ws_doc = load_cached_toml(&ws_dir, workspace_cache)?;
        if ws_doc.get("workspace").is_none() {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "crate `{crate_name}` points `[package].workspace` to `{}` which lacks `[workspace]`",
                ws_dir.display()
            )));
        }
        return Ok((ws_dir, ws_doc));
    }

    // 2. Root crate whose own `Cargo.toml` defines `[workspace]`.
    if cargo_doc.get("workspace").is_some() {
        return Ok((crate_dir.to_path_buf(), cargo_doc.clone()));
    }

    // 3. Walk ancestor directories up to `MAX_WORKSPACE_SEARCH_DEPTH` for the nearest `[workspace]`.
    let mut cursor = crate_dir.parent();
    for _ in 0..MAX_WORKSPACE_SEARCH_DEPTH {
        let Some(ancestor_dir) = cursor else {
            break;
        };
        let candidate = ancestor_dir.join("Cargo.toml");
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || fs::read_link(&candidate).is_ok() {
                    return Err(ProfileBuildError::SymlinkRejected { path: candidate });
                }
                if meta.is_file() {
                    let canonical_ancestor = canonicalize_rejecting_symlink(ancestor_dir)?;
                    let doc = load_cached_toml(&canonical_ancestor, workspace_cache)?;
                    if doc.get("workspace").is_some() {
                        return Ok((canonical_ancestor, doc));
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(ProfileBuildError::io(&candidate, error)),
        }
        cursor = ancestor_dir.parent();
    }

    Err(ProfileBuildError::InvalidProfileSpec(format!(
        "crate `{crate_name}` at `{}` uses `workspace = true` dependencies but no enclosing `[workspace]` Cargo.toml was found",
        crate_dir.display()
    )))
}

fn resolve_workspace_dep_path(
    crate_name: &str,
    dep_key: &str,
    ws_dir: &Path,
    ws_doc: &toml::Value,
) -> Result<Option<PathBuf>, ProfileBuildError> {
    let ws_deps = ws_doc
        .get("workspace")
        .and_then(toml::Value::as_table)
        .and_then(|ws| ws.get("dependencies"))
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "enclosing workspace `{}` for crate `{crate_name}` is missing `[workspace.dependencies]`",
                ws_dir.display()
            ))
        })?;

    let ws_entry = ws_deps.get(dep_key).ok_or_else(|| {
        ProfileBuildError::InvalidProfileSpec(format!(
            "crate `{crate_name}` references workspace dependency `{dep_key}` missing from `{}/Cargo.toml`",
            ws_dir.display()
        ))
    })?;

    let Some(ws_entry_tbl) = ws_entry.as_table() else {
        return Ok(None);
    };
    let Some(path_val) = ws_entry_tbl.get("path") else {
        return Ok(None);
    };
    let Some(rel_path) = path_val.as_str() else {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "workspace dependency `{dep_key}` in `{}/Cargo.toml` has non-string `path`",
            ws_dir.display()
        )));
    };
    Ok(Some(ws_dir.join(rel_path)))
}

fn load_cached_toml(
    dir: &Path,
    cache: &mut BTreeMap<PathBuf, toml::Value>,
) -> Result<toml::Value, ProfileBuildError> {
    if let Some(existing) = cache.get(dir) {
        return Ok(existing.clone());
    }
    let parsed = read_non_symlink_toml(&dir.join("Cargo.toml"))?;
    cache.insert(dir.to_path_buf(), parsed.clone());
    Ok(parsed)
}

fn read_non_symlink_toml(path: &Path) -> Result<toml::Value, ProfileBuildError> {
    let meta = fs::symlink_metadata(path).map_err(|error| ProfileBuildError::io(path, error))?;
    if meta.file_type().is_symlink() || fs::read_link(path).is_ok() {
        return Err(ProfileBuildError::SymlinkRejected {
            path: path.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(ProfileBuildError::Io {
            path: path.to_path_buf(),
            reason: "expected Cargo.toml to be a regular file".to_owned(),
        });
    }
    let raw = fs::read_to_string(path).map_err(|error| ProfileBuildError::io(path, error))?;
    toml::from_str(&raw).map_err(|error| {
        ProfileBuildError::TomlError(format!("failed to parse `{}`: {error}", path.display()))
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn write_stub_crate(dir: &Path, cargo_toml: &str, lib_rs: &str) {
        fs::create_dir_all(dir.join("src")).expect("mkdir src");
        fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
        fs::write(dir.join("src/lib.rs"), lib_rs).expect("write lib.rs");
    }

    #[test]
    fn transitive_discovery_follows_path_workspace_target_and_build_deps_while_skipping_dev_deps() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("crates")).expect("mkdir crates");
        fs::write(
            ws.join("Cargo.toml"),
            r#"[workspace]
members = ["crates/root", "crates/ws-dep", "crates/target-dep", "crates/build-dep", "crates/dev-only"]

[workspace.dependencies]
ws-dep = { path = "crates/ws-dep" }
target-dep = { path = "crates/target-dep" }
serde = "1"
"#,
        )
        .expect("write workspace Cargo.toml");

        write_stub_crate(
            &ws.join("crates/root"),
            r#"[package]
name = "root"
version = "0.1.0"
edition = "2021"

[dependencies]
ws-dep.workspace = true
serde.workspace = true

[build-dependencies]
build-dep = { path = "../build-dep" }

[dev-dependencies]
dev-only = { path = "../dev-only" }
"#,
            "#![forbid(unsafe_code)]\n",
        );
        write_stub_crate(
            &ws.join("crates/ws-dep"),
            r#"[package]
name = "ws-dep"
version = "0.1.0"
edition = "2021"

[target.'cfg(windows)'.dependencies]
target-dep.workspace = true
"#,
            "#![forbid(unsafe_code)]\n",
        );
        write_stub_crate(
            &ws.join("crates/target-dep"),
            "[package]\nname = \"target-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "#![forbid(unsafe_code)]\n",
        );
        write_stub_crate(
            &ws.join("crates/build-dep"),
            "[package]\nname = \"build-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "#![forbid(unsafe_code)]\n",
        );
        write_stub_crate(
            &ws.join("crates/dev-only"),
            "[package]\nname = \"dev-only\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "#![forbid(unsafe_code)]\n",
        );

        let root_canonical =
            canonicalize_rejecting_symlink(&ws.join("crates/root")).expect("canonicalize root");
        let found =
            discover_and_audit_transitive_tcb_crates(&[("root".to_owned(), root_canonical)])
                .expect("discover transitive deps");
        let names: Vec<&str> = found.iter().map(|item| item.crate_name.as_str()).collect();
        assert_eq!(names, vec!["build-dep", "target-dep", "ws-dep"]);
    }
}
