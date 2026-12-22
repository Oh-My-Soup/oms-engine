//! Deterministic Source-Tree Merkle SHA-256 Scanner and `build.rs` / Proc-Macro / `unsafe`
//! TCB Auditor (RFC-0001 v5 §4.3, §5.2, §7 Phase 3).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use oms_contracts::{ModuleManifest, ModuleTransport, RelativeResourcePath, TrustClass};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ProfileBuildError;

/// Store archive extensions that must NEVER be accepted as `TrustedStatic` source crates.
const STORE_ARCHIVE_SUFFIXES: &[&str] = &[
    ".tar.gz", ".tgz", ".tar.zst", ".tar.xz", ".tar.bz2", ".tar", ".zip", ".crate", ".wasm",
    ".oms-pkg", ".bundle",
];

/// Store metadata markers indicating an extracted untrusted store package generation.
const UNTRUSTED_STORE_MARKERS: &[&str] = &[
    "tuf-target.json",
    "store-receipt.json",
    ".oms-store-package",
    "target-signature.json",
];

/// Comprehensive TCB audit result for a single Rust source crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrateTcbAudit {
    /// `[package].name` declared in `Cargo.toml`.
    pub crate_name: String,
    /// `[package].version` (or `"workspace"` when inherited from workspace root).
    pub crate_version: String,
    /// Audited crate root directory.
    pub source_dir: PathBuf,
    /// Canonical reproducible binary Merkle SHA-256 hex digest over sorted relative source paths.
    pub tree_sha256: String,
    /// Sorted relative paths included in the Merkle tree (all regular files under `crate_dir` excluding `target/`, `.git/`, and `.DS_Store`).
    pub audited_files: Vec<String>,
    /// `true` if a `build.rs` or `[package].build` compile-time script exists.
    pub has_build_rs: bool,
    /// Relative path(s) of detected build script(s), joined by `,` if multiple.
    pub build_script_rel_path: Option<String>,
    /// SHA-256 hex digest of the detected build script (or canonical Merkle digest across multi-build scripts).
    pub build_script_sha256: Option<String>,
    /// `true` if `Cargo.toml` declares `proc-macro = true` or `crate-type = ["proc-macro"]`.
    pub is_proc_macro: bool,
    /// `true` if the crate root explicitly declares `#![forbid(unsafe_code)]`.
    pub forbids_unsafe: bool,
    /// `true` if any source file contains `#[allow(unsafe_code)]` / `#![allow(unsafe_code)]` / `expect(unsafe_code)`.
    pub allows_unsafe_attr: bool,
    /// `true` if any source file (or build script) contains the `unsafe` keyword token outside comments/strings.
    pub has_unsafe_token: bool,
}

impl CrateTcbAudit {
    /// Returns `true` iff the crate enforces `#![forbid(unsafe_code)]` at crate root,
    /// contains zero `allow(unsafe_code)` overrides, and contains zero `unsafe` tokens.
    pub fn is_strictly_safe_rust(&self) -> bool {
        self.forbids_unsafe && !self.allows_unsafe_attr && !self.has_unsafe_token
    }
}

/// Compute the canonical, reproducible SHA-256 Merkle digest of a Rust crate source tree
/// (all regular files under `crate_dir`, excluding `target/`, `.git/`, and `.DS_Store`, rejecting symlinks).
pub fn compute_crate_tcb_digest(crate_dir: &Path) -> Result<String, ProfileBuildError> {
    audit_crate_tcb(crate_dir).map(|audit| audit.tree_sha256)
}

/// Perform a full source-tree Merkle SHA-256 & compile-time execution boundary audit on `crate_dir`.
pub fn audit_crate_tcb(crate_dir: &Path) -> Result<CrateTcbAudit, ProfileBuildError> {
    // 1. Reject store archive filenames immediately (before/regardless of extraction).
    if has_store_archive_suffix(crate_dir) {
        return Err(
            ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                path: crate_dir.to_path_buf(),
                reason: "store archive or binary package cannot claim TrustedStatic linkage"
                    .to_owned(),
            },
        );
    }

    // 2. Inspect crate_dir without following symlinks.
    let dir_meta = match fs::symlink_metadata(crate_dir) {
        Ok(m) => m,
        Err(e) => return Err(ProfileBuildError::io(crate_dir, e)),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(ProfileBuildError::SymlinkRejected {
            path: crate_dir.to_path_buf(),
        });
    }
    if !dir_meta.is_dir() {
        return Err(ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
            path: crate_dir.to_path_buf(),
            reason: "TrustedStatic source_path must be a Rust crate source directory, not a single file or archive"
                .to_owned(),
        });
    }

    // 3. Reject extracted untrusted store package directories carrying store metadata receipts.
    for marker in UNTRUSTED_STORE_MARKERS {
        let marker_path = crate_dir.join(marker);
        if let Ok(meta) = fs::symlink_metadata(&marker_path) {
            if meta.file_type().is_symlink() {
                return Err(ProfileBuildError::SymlinkRejected { path: marker_path });
            }
            return Err(
                ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                    path: crate_dir.to_path_buf(),
                    reason: format!(
                        "directory contains store package marker `{marker}` and cannot link statically"
                    ),
                },
            );
        }
    }

    // 4. Require a non-symlink Cargo.toml.
    let cargo_toml_path = crate_dir.join("Cargo.toml");
    let cargo_toml_bytes = match fs::symlink_metadata(&cargo_toml_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ProfileBuildError::SymlinkRejected {
                    path: cargo_toml_path,
                });
            }
            if !meta.is_file() {
                return Err(
                    ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                        path: crate_dir.to_path_buf(),
                        reason: "`Cargo.toml` is not a regular file".to_owned(),
                    },
                );
            }
            fs::read(&cargo_toml_path).map_err(|e| ProfileBuildError::io(&cargo_toml_path, e))?
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(
                ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                    path: crate_dir.to_path_buf(),
                    reason: "directory lacks `Cargo.toml` and is not a Rust source crate"
                        .to_owned(),
                },
            );
        }
        Err(e) => return Err(ProfileBuildError::io(&cargo_toml_path, e)),
    };

    // 5. If `oms-module.toml` exists, verify it is not a symlink and does not declare a non-static trust class.
    let oms_module_path = crate_dir.join("oms-module.toml");
    match fs::symlink_metadata(&oms_module_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ProfileBuildError::SymlinkRejected {
                    path: oms_module_path,
                });
            }
            let raw_manifest = fs::read_to_string(&oms_module_path)
                .map_err(|e| ProfileBuildError::io(&oms_module_path, e))?;
            let manifest = ModuleManifest::from_toml_str(&raw_manifest).map_err(|e| {
                ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                    path: oms_module_path.clone(),
                    reason: format!("invalid `oms-module.toml`: {e}"),
                }
            })?;
            if manifest.trust_class != TrustClass::TrustedStatic
                || manifest.transport != ModuleTransport::StaticRust
            {
                return Err(
                    ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                        path: crate_dir.to_path_buf(),
                        reason: format!(
                            "`oms-module.toml` declares trust_class={:?}, transport={:?} (TrustedStatic + StaticRust required)",
                            manifest.trust_class, manifest.transport
                        ),
                    },
                );
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(ProfileBuildError::io(&oms_module_path, e)),
    }

    // 6. Parse Cargo.toml to inspect package metadata, build scripts, and proc-macro status.
    let cargo_toml_str = std::str::from_utf8(&cargo_toml_bytes).map_err(|e| {
        ProfileBuildError::TomlError(format!(
            "`{}` is not valid UTF-8: {e}",
            cargo_toml_path.display()
        ))
    })?;
    let cargo_doc: toml::Value = toml::from_str(cargo_toml_str).map_err(|e| {
        ProfileBuildError::TomlError(format!(
            "failed to parse `{}`: {e}",
            cargo_toml_path.display()
        ))
    })?;

    let package_tbl = cargo_doc
        .get("package")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "`{}` is missing a `[package]` section",
                cargo_toml_path.display()
            ))
        })?;

    let crate_name = package_tbl
        .get("name")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "`{}` is missing `[package].name`",
                cargo_toml_path.display()
            ))
        })?
        .to_owned();

    let crate_version = match package_tbl.get("version") {
        Some(toml::Value::String(v)) => v.clone(),
        Some(toml::Value::Table(t))
            if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) =>
        {
            resolve_workspace_version(crate_dir).unwrap_or_else(|| "0.1.0".to_owned())
        }
        _ => "0.1.0".to_owned(),
    };

    let is_proc_macro = detect_proc_macro(&cargo_doc);
    let mut merkle_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    merkle_files.insert("Cargo.toml".to_owned(), cargo_toml_bytes);

    // 7. Detect `build.rs` or `[package].build = ...`.
    let (has_build_rs, build_script_rel_path, build_script_sha256, build_script_sources) =
        inspect_build_scripts(crate_dir, package_tbl, &crate_name)?;
    for (rel, bytes) in &build_script_sources {
        merkle_files.insert(rel.clone(), bytes.clone());
    }

    // 8. Recursively walk the entire `crate_dir` (excluding `target/`, `.git/`, and `.DS_Store`,
    //    rejecting all symlinks) so every regular file is bound into `tree_sha256`.
    collect_crate_files_recursive(crate_dir, crate_dir, &mut merkle_files)?;

    // Collect and validate any explicit `[lib] path = ...` and `[[bin]] path = ...` paths.
    let explicit_target_paths = extract_manifest_target_paths(&cargo_doc, &crate_name)?;

    let has_any_rs = merkle_files.keys().any(|k| k.ends_with(".rs"))
        || explicit_target_paths
            .iter()
            .any(|p| merkle_files.contains_key(p));
    if !has_any_rs {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "crate `{crate_name}` at `{}` contains no `.rs` source files",
            crate_dir.display()
        )));
    }

    // 9. Audit `#![forbid(unsafe_code)]`, `allow(unsafe_code)`, `unsafe` tokens,
    //    and `include!(...)` / `#[path = ...]` confinement across all `.rs`/`.inc` and target files.
    let crate_root_rel = resolve_crate_root_rel_path(&cargo_doc, &merkle_files);
    let forbids_unsafe = crate_root_rel
        .and_then(|rel| merkle_files.get(&rel))
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .is_some_and(|src| {
            let stripped = strip_comments_and_literals(src);
            contains_crate_forbid_unsafe(&stripped)
        });

    let mut scan_queue: VecDeque<String> = VecDeque::new();
    let mut scanned: BTreeSet<String> = BTreeSet::new();

    for rel in merkle_files.keys() {
        if rel.ends_with(".rs") || rel.ends_with(".inc") {
            if scanned.insert(rel.clone()) {
                scan_queue.push_back(rel.clone());
            }
        }
    }
    for rel in &explicit_target_paths {
        if !merkle_files.contains_key(rel) {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "Cargo.toml target path `{rel}` in crate `{crate_name}` does not exist inside crate directory"
            )));
        }
        if scanned.insert(rel.clone()) {
            scan_queue.push_back(rel.clone());
        }
    }

    let mut allows_unsafe_attr = false;
    let mut has_unsafe_token = false;

    while let Some(rel) = scan_queue.pop_front() {
        let Some(bytes) = merkle_files.get(&rel) else {
            continue;
        };
        let src = std::str::from_utf8(bytes).map_err(|e| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "Rust source/include file `{rel}` in crate `{crate_name}` is not valid UTF-8: {e}"
            ))
        })?;
        let stripped = strip_comments_and_literals(src);
        if contains_allow_or_expect_unsafe(&stripped) {
            allows_unsafe_attr = true;
        }
        if contains_unsafe_keyword_token(&stripped) {
            has_unsafe_token = true;
        }

        // Validate all `include!("...")` and `#[path = "..."]` directives against crate escape,
        // and ensure every referenced in-crate file is also scanned for `unsafe` even if non-.rs.
        let referenced = extract_include_and_path_directives(src, &rel, &crate_name)?;
        for target_raw in referenced {
            if let Some(resolved_rel) = resolve_and_validate_directive_target(
                &rel,
                &target_raw,
                &merkle_files,
                &crate_name,
            )? {
                if scanned.insert(resolved_rel.clone()) {
                    scan_queue.push_back(resolved_rel);
                }
            }
        }
    }

    // 10. Compute canonical binary Merkle SHA-256 over sorted `(rel_path, bytes)`.
    let audited_files: Vec<String> = merkle_files.keys().cloned().collect();
    let tree_sha256 = compute_merkle_root_hex(&merkle_files);

    Ok(CrateTcbAudit {
        crate_name,
        crate_version,
        source_dir: crate_dir.to_path_buf(),
        tree_sha256,
        audited_files,
        has_build_rs,
        build_script_rel_path,
        build_script_sha256,
        is_proc_macro,
        forbids_unsafe,
        allows_unsafe_attr,
        has_unsafe_token,
    })
}

/// Read a single regular file after verifying via `symlink_metadata` that it is not a symlink,
/// returning `(sha256_hex, raw_bytes)`.
pub fn read_regular_file_sha256(path: &Path) -> Result<(String, Vec<u8>), ProfileBuildError> {
    let meta = fs::symlink_metadata(path).map_err(|e| ProfileBuildError::io(path, e))?;
    if meta.file_type().is_symlink() {
        return Err(ProfileBuildError::SymlinkRejected {
            path: path.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(ProfileBuildError::Io {
            path: path.to_path_buf(),
            reason: "expected a regular file".to_owned(),
        });
    }
    let bytes = fs::read(path).map_err(|e| ProfileBuildError::io(path, e))?;
    let digest = sha256_hex(&bytes);
    Ok((digest, bytes))
}

/// Compute lowercase 64-character hex SHA-256 of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Check whether a raw Rust expression string contains an `unsafe` token or `allow(unsafe_code)`.
pub(crate) fn expr_contains_unsafe(expr: &str) -> bool {
    let stripped = strip_comments_and_literals(expr);
    contains_unsafe_keyword_token(&stripped) || contains_allow_or_expect_unsafe(&stripped)
}

fn has_store_archive_suffix(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    STORE_ARCHIVE_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn resolve_workspace_version(crate_dir: &Path) -> Option<String> {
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
                            .and_then(|p| p.get("version"))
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

fn detect_proc_macro(cargo_doc: &toml::Value) -> bool {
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
            if arr
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s == "proc-macro"))
            {
                return true;
            }
        }
    }
    false
}

type BuildScriptInspection = (
    bool,
    Option<String>,
    Option<String>,
    BTreeMap<String, Vec<u8>>,
);

fn inspect_build_scripts(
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
                        .map_err(|e| ProfileBuildError::io(&build_rs_path, e))?;
                    let digest = sha256_hex(&bytes);
                    sources.insert("build.rs".to_owned(), bytes);
                    Ok((true, Some("build.rs".to_owned()), Some(digest), sources))
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if explicit_true {
                        Ok((true, Some("build.rs".to_owned()), None, sources))
                    } else {
                        Ok((false, None, None, sources))
                    }
                }
                Err(e) => Err(ProfileBuildError::io(&build_rs_path, e)),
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
                sources.values().next().map(|b| sha256_hex(b))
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
    let validated = RelativeResourcePath::parse(rel_raw).map_err(|e| {
        ProfileBuildError::UnapprovedBuildScript {
            module_id: crate_name.to_owned(),
            crate_name: crate_name.to_owned(),
            reason: format!("invalid `[package].build` path `{rel_raw}`: {e}"),
        }
    })?;
    if validated.is_root() {
        return Err(ProfileBuildError::UnapprovedBuildScript {
            module_id: crate_name.to_owned(),
            crate_name: crate_name.to_owned(),
            reason: "`[package].build` path must not be empty".to_owned(),
        });
    }
    let mut cur = crate_dir.to_path_buf();
    for seg in validated.segments() {
        cur.push(seg);
        let meta =
            fs::symlink_metadata(&cur).map_err(|e| ProfileBuildError::UnapprovedBuildScript {
                module_id: crate_name.to_owned(),
                crate_name: crate_name.to_owned(),
                reason: format!("cannot stat build script path `{}`: {e}", cur.display()),
            })?;
        if meta.file_type().is_symlink() {
            return Err(ProfileBuildError::SymlinkRejected { path: cur });
        }
    }
    fs::read(&cur).map_err(|e| ProfileBuildError::io(&cur, e))
}

fn collect_crate_files_recursive(
    crate_root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), ProfileBuildError> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir).map_err(|e| ProfileBuildError::io(dir, e))? {
        let entry = entry_res.map_err(|e| ProfileBuildError::io(dir, e))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let file_name = path.file_name().and_then(|n| n.to_str());
        if matches!(file_name, Some("target" | ".git" | ".DS_Store")) {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|e| ProfileBuildError::io(&path, e))?;
        if meta.file_type().is_symlink() {
            return Err(ProfileBuildError::SymlinkRejected { path });
        }
        if meta.is_dir() {
            collect_crate_files_recursive(crate_root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(crate_root).map_err(|e| {
                ProfileBuildError::InvalidProfileSpec(format!(
                    "failed to relativize `{}`: {e}",
                    path.display()
                ))
            })?;
            let rel_norm = normalize_rel_path(rel)?;
            if !out.contains_key(&rel_norm) {
                let bytes = fs::read(&path).map_err(|e| ProfileBuildError::io(&path, e))?;
                out.insert(rel_norm, bytes);
            }
        }
    }
    Ok(())
}

fn extract_manifest_target_paths(
    cargo_doc: &toml::Value,
    crate_name: &str,
) -> Result<Vec<String>, ProfileBuildError> {
    let mut out = Vec::new();
    if let Some(lib_path) = cargo_doc
        .get("lib")
        .and_then(|l| l.get("path"))
        .and_then(toml::Value::as_str)
    {
        let validated = RelativeResourcePath::parse(lib_path).map_err(|e| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "invalid `[lib].path` `{lib_path}` in crate `{crate_name}`: {e}"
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
                let validated = RelativeResourcePath::parse(bin_path).map_err(|e| {
                    ProfileBuildError::InvalidProfileSpec(format!(
                        "invalid `[[bin]].path` `{bin_path}` in crate `{crate_name}`: {e}"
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

/// Parse a Rust string literal (`"..."` or `r#*"..."#*`) starting at `bytes[start]`,
/// returning `(decoded_string, next_index)`.
fn parse_rust_string_literal(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    if let Some((hashes, body_start)) = try_match_raw_string_open(bytes, start) {
        let end = skip_raw_string_body(bytes, body_start, hashes);
        if end < body_start + 1 + hashes {
            return None;
        }
        let body_end = end - 1 - hashes;
        return Some((src[body_start..body_end].to_owned(), end));
    }
    if bytes[start] == b'"' {
        let mut i = start + 1;
        let mut out = String::new();
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                if i + 1 >= bytes.len() {
                    return None;
                }
                match bytes[i + 1] {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'0' => out.push('\0'),
                    other => out.push(other as char),
                }
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                return Some((out, i + 1));
            }
            let ch = src[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

/// Scan `src` (skipping comments and unrelated literals) for `include!(...)` and
/// `#[path = "..."]` directives, returning all referenced path strings.
fn extract_include_and_path_directives(
    src: &str,
    rel: &str,
    crate_name: &str,
) -> Result<Vec<String>, ProfileBuildError> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut found = Vec::new();

    while i < len {
        let b = bytes[i];

        // Skip line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Skip nested block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Skip unrelated string/char literals so string contents don't false-positive.
        if let Some((hashes, after_open)) = try_match_raw_string_open(bytes, i) {
            i = skip_raw_string_body(bytes, after_open, hashes);
            continue;
        }
        if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"' {
            i = skip_escaped_quoted(bytes, i + 2, b'"');
            continue;
        }
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
            i = skip_escaped_quoted(bytes, i + 2, b'\'');
            continue;
        }
        if b == b'"' {
            i = skip_escaped_quoted(bytes, i + 1, b'"');
            continue;
        }
        if b == b'\'' {
            if let Some(next_idx) = try_skip_char_literal(&src[i..]) {
                i += next_idx;
                continue;
            }
        }

        // Match `#[path = "..."]` (with optional whitespace)
        if b == b'#' && i + 1 < len && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if src[j..].starts_with("path") && (j + 4 == len || !is_ident_continue(bytes[j + 4])) {
                j += 4;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && bytes[j] == b'=' {
                    j += 1;
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if let Some((path_val, next_j)) = parse_rust_string_literal(src, j) {
                        found.push(path_val);
                        i = next_j;
                        continue;
                    } else {
                        return Err(ProfileBuildError::InvalidProfileSpec(format!(
                            "unparseable `#[path = ...]` directive in `{rel}` of crate `{crate_name}`"
                        )));
                    }
                }
            }
        }

        // Match `include!(...)` / `include![...]` / `include!{...}` (not `include_str!` / `include_bytes!`)
        if src[i..].starts_with("include") {
            let left_ok = i == 0 || !is_ident_continue(bytes[i - 1]);
            let after_word = i + "include".len();
            let right_ok = after_word < len && !is_ident_continue(bytes[after_word]);
            if left_ok && right_ok {
                let mut j = after_word;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && bytes[j] == b'!' {
                    j += 1;
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < len && matches!(bytes[j], b'(' | b'[' | b'{') {
                        let close = match bytes[j] {
                            b'(' => b')',
                            b'[' => b']',
                            _ => b'}',
                        };
                        let mut k = j + 1;
                        while k < len && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if let Some((path_val, next_k)) = parse_rust_string_literal(src, k) {
                            found.push(path_val);
                            i = next_k;
                            continue;
                        }
                        // Non-literal `include!(...)` (e.g. concat!(...)): scan string args inside delimiters
                        let open = bytes[j];
                        let mut depth = 1usize;
                        let mut scan = j + 1;
                        while scan < len && depth > 0 {
                            if let Some((lit, after_lit)) = parse_rust_string_literal(src, scan) {
                                if lit.contains("..")
                                    || lit.starts_with('/')
                                    || lit.starts_with('\\')
                                {
                                    found.push(lit);
                                }
                                scan = after_lit;
                                continue;
                            }
                            if bytes[scan] == open {
                                depth += 1;
                            } else if bytes[scan] == close {
                                depth -= 1;
                            }
                            scan += 1;
                        }
                        i = scan;
                        continue;
                    }
                }
            }
        }

        let ch = src[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }

    Ok(found)
}

/// Validate a `#[path = "..."]` or `include!("...")` target against `..` / absolute escape,
/// and resolve it to a relative path inside `merkle_files` if present.
fn resolve_and_validate_directive_target(
    source_rel: &str,
    target_raw: &str,
    merkle_files: &BTreeMap<String, Vec<u8>>,
    crate_name: &str,
) -> Result<Option<String>, ProfileBuildError> {
    if target_raw.is_empty()
        || target_raw.starts_with('/')
        || target_raw.starts_with('\\')
        || target_raw.bytes().any(|b| b == 0)
        || (target_raw.len() >= 2
            && target_raw.as_bytes()[0].is_ascii_alphabetic()
            && target_raw.as_bytes()[1] == b':')
    {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "directive path `{target_raw}` in `{source_rel}` of crate `{crate_name}` escapes crate directory"
        )));
    }

    let mut clean_segments: Vec<&str> = Vec::new();
    for seg in target_raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "directive path `{target_raw}` in `{source_rel}` of crate `{crate_name}` contains forbidden `..` traversal"
            )));
        }
        clean_segments.push(seg);
    }

    let crate_rel_candidate = clean_segments.join("/");

    // Rust resolves `include!` and `#[path = ...]` relative to the declaring file's directory.
    let parent_dir = Path::new(source_rel)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    let file_rel_candidate = if parent_dir.is_empty() {
        crate_rel_candidate.clone()
    } else {
        format!("{parent_dir}/{crate_rel_candidate}")
    };

    if merkle_files.contains_key(&file_rel_candidate) {
        return Ok(Some(file_rel_candidate));
    }
    if merkle_files.contains_key(&crate_rel_candidate) {
        return Ok(Some(crate_rel_candidate));
    }
    Ok(None)
}

fn normalize_rel_path(rel: &Path) -> Result<String, ProfileBuildError> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        let std::path::Component::Normal(os) = comp else {
            return Err(ProfileBuildError::InvalidProfileSpec(format!(
                "unexpected non-normal component in source path `{}`",
                rel.display()
            )));
        };
        let s = os.to_str().ok_or_else(|| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "non-UTF-8 path inside TCB crate: `{}`",
                rel.display()
            ))
        })?;
        parts.push(s);
    }
    Ok(parts.join("/"))
}

fn resolve_crate_root_rel_path(
    cargo_doc: &toml::Value,
    files: &BTreeMap<String, Vec<u8>>,
) -> Option<String> {
    if let Some(custom) = cargo_doc
        .get("lib")
        .and_then(|l| l.get("path"))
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

/// Domain-separated RFC 6962 binary SHA-256 Merkle root over sorted `(rel_path, content_bytes)`.
pub(crate) fn compute_merkle_root_hex(files: &BTreeMap<String, Vec<u8>>) -> String {
    if files.is_empty() {
        let mut h = Sha256::new();
        h.update(b"oms-tcb-empty:v1\0");
        return hex::encode(h.finalize());
    }

    let mut level: Vec<[u8; 32]> = Vec::with_capacity(files.len());
    for (rel_path, content) in files {
        let mut leaf = Sha256::new();
        leaf.update(b"oms-tcb-leaf:v1\0");
        leaf.update((rel_path.len() as u64).to_be_bytes());
        leaf.update(rel_path.as_bytes());
        leaf.update(b"\0");
        leaf.update((content.len() as u64).to_be_bytes());
        leaf.update(content);
        level.push(leaf.finalize().into());
    }

    let leaf_count = level.len() as u64;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0;
        while idx < level.len() {
            if idx + 1 < level.len() {
                let mut node = Sha256::new();
                node.update(b"oms-tcb-node:v1\0");
                node.update(level[idx]);
                node.update(level[idx + 1]);
                next.push(node.finalize().into());
                idx += 2;
            } else {
                next.push(level[idx]);
                idx += 1;
            }
        }
        level = next;
    }

    let mut root = Sha256::new();
    root.update(b"oms-tcb-root:v1\0");
    root.update(leaf_count.to_be_bytes());
    root.update(level[0]);
    hex::encode(root.finalize())
}

// ============================================================================
// Rust Comment / Literal Stripper & Safety Token Scanner
// ============================================================================

/// Replace all Rust comments (`//`, nested `/* ... */`) and string/char/raw-string literals
/// with spaces so downstream keyword & attribute scanners never false-positive on comments
/// or literals while preserving exact identifier boundaries.
pub(crate) fn strip_comments_and_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        let b = bytes[i];

        // 1. Line comment `//...`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            out.push(' ');
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // 2. Nested block comment `/* ... /* ... */ ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            out.push(' ');
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }

        // 3. Raw strings: `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`
        if let Some((hashes, after_open_quote)) = try_match_raw_string_open(bytes, i) {
            out.push(' ');
            i = skip_raw_string_body(bytes, after_open_quote, hashes);
            continue;
        }

        // 4. Byte or C-string prefix `b"..."`, `c"..."` or byte char literal `b'...'`
        if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"' {
            out.push(' ');
            i = skip_escaped_quoted(bytes, i + 2, b'"');
            continue;
        }
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
            out.push(' ');
            i = skip_escaped_quoted(bytes, i + 2, b'\'');
            continue;
        }

        // 5. Ordinary string literal `"..."`
        if b == b'"' {
            out.push(' ');
            i = skip_escaped_quoted(bytes, i + 1, b'"');
            continue;
        }

        // 6. Character literal `'x'` or `'\...'` (carefully distinguished from lifetimes `'a`, `'static`)
        if b == b'\'' {
            if let Some(next_idx) = try_skip_char_literal(&src[i..]) {
                out.push(' ');
                i += next_idx;
                continue;
            }
        }

        // Normal code character (decode full UTF-8 scalar cleanly)
        let ch = src[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn try_match_raw_string_open(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let prev_is_ident = start > 0 && is_ident_continue(bytes[start - 1]);
    if prev_is_ident {
        return None;
    }
    let len = bytes.len();
    let mut i = start;
    if i < len && (bytes[i] == b'b' || bytes[i] == b'c') {
        if i + 1 < len && bytes[i + 1] == b'r' {
            i += 2;
        } else {
            return None;
        }
    } else if i < len && bytes[i] == b'r' {
        i += 1;
    } else {
        return None;
    }

    let mut hashes = 0usize;
    while i < len && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i < len && bytes[i] == b'"' {
        Some((hashes, i + 1))
    } else {
        None
    }
}

fn skip_raw_string_body(bytes: &[u8], mut i: usize, hashes: usize) -> usize {
    let len = bytes.len();
    while i < len {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && i + 1 + matched < len && bytes[i + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return i + 1 + hashes;
            }
        }
        i += 1;
    }
    len
}

fn skip_escaped_quoted(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    let len = bytes.len();
    while i < len {
        if bytes[i] == b'\\' {
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    len
}

fn try_skip_char_literal(tail: &str) -> Option<usize> {
    // tail starts with `'`
    let after_open = &tail[1..];
    let first = after_open.chars().next()?;
    if first == '\\' {
        // Escaped char literal `'\n'`, `'\x7f'`, `'\u{1F600}'`, `'\''`
        let bytes = tail.as_bytes();
        let mut i = 2; // skip `'\`
        if i < bytes.len() {
            i += 1; // skip escaped initial char (even if `'`)
        }
        while i < bytes.len() && i <= 16 {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            if bytes[i] == b'\n' {
                return None;
            }
            i += 1;
        }
        None
    } else if first != '\'' && first != '\n' && first != '\r' {
        let rest = &after_open[first.len_utf8()..];
        if rest.starts_with('\'') {
            Some(1 + first.len_utf8() + 1)
        } else {
            None
        }
    } else {
        None
    }
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Tokenize stripped Rust code into identifier words and single punctuation characters.
fn compact_no_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Returns `true` if crate-level `#![forbid(...unsafe_code...)]` appears in stripped source.
fn contains_crate_forbid_unsafe(stripped: &str) -> bool {
    let compact = compact_no_ws(stripped);
    let mut search_from = 0usize;
    while let Some(rel_pos) = compact[search_from..].find("#![forbid(") {
        let body_start = search_from + rel_pos + "#![forbid(".len();
        if let Some(close_rel) = compact[body_start..].find(")]") {
            let inside = &compact[body_start..body_start + close_rel];
            if inside
                .split(',')
                .any(|item| item == "unsafe_code" || item == "rust::unsafe_code")
            {
                return true;
            }
            search_from = body_start + close_rel + 2;
        } else {
            break;
        }
    }
    false
}

/// Returns `true` if `allow(...unsafe_code...)` or `expect(...unsafe_code...)` appears in stripped source.
fn contains_allow_or_expect_unsafe(stripped: &str) -> bool {
    let compact = compact_no_ws(stripped);
    for needle in ["allow(", "expect("] {
        let mut search_from = 0usize;
        while let Some(rel_pos) = compact[search_from..].find(needle) {
            let attr_pos = search_from + rel_pos;
            let body_start = attr_pos + needle.len();
            if let Some(close_rel) = compact[body_start..].find(')') {
                let inside = &compact[body_start..body_start + close_rel];
                if inside
                    .split(',')
                    .any(|item| item == "unsafe_code" || item == "rust::unsafe_code")
                {
                    return true;
                }
                search_from = body_start + close_rel + 1;
            } else {
                break;
            }
        }
    }
    false
}

/// Returns `true` if standalone identifier token `unsafe` (not `r#unsafe` or `my_unsafe_var`) appears.
fn contains_unsafe_keyword_token(stripped: &str) -> bool {
    let bytes = stripped.as_bytes();
    let target = b"unsafe";
    let mut i = 0usize;
    while i + target.len() <= bytes.len() {
        if &bytes[i..i + target.len()] == target {
            let left_ok = if i == 0 {
                true
            } else if i >= 2 && bytes[i - 2] == b'r' && bytes[i - 1] == b'#' {
                false
            } else {
                !is_ident_continue(bytes[i - 1])
            };
            let right_ok =
                i + target.len() == bytes.len() || !is_ident_continue(bytes[i + target.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn lexer_ignores_comments_lifetimes_char_quotes_and_raw_strings() {
        let sample = r###"
//! Doc comment mentioning `unsafe` and `#![allow(unsafe_code)]`
/* Outer block comment /* nested unsafe { ptr::read() } */ still comment */
#![forbid(missing_debug_implementations, unsafe_code)]

pub fn tricky<'a, 'static_like>(input: &'a str) -> &'a str {
    let quote_char = '"';
    let fake_unsafe_str = "unsafe { do_bad() }";
    let raw_str = r#"#![allow(unsafe_code)] unsafe fn nope() {}"#;
    let byte_str = br##"unsafe"##;
    let unsafe_prefixed_ident = 42usize;
    let _ = (quote_char, fake_unsafe_str, raw_str, byte_str, unsafe_prefixed_ident);
    input
}
"###;
        let stripped = strip_comments_and_literals(sample);
        assert!(contains_crate_forbid_unsafe(&stripped));
        assert!(!contains_allow_or_expect_unsafe(&stripped));
        assert!(!contains_unsafe_keyword_token(&stripped));
    }

    #[test]
    fn lexer_detects_real_unsafe_and_allow_unsafe_code() {
        let sample = r#"
#[expect(unsafe_code)]
pub unsafe fn raw_fn() {}
"#;
        let stripped = strip_comments_and_literals(sample);
        assert!(!contains_crate_forbid_unsafe(&stripped));
        assert!(contains_allow_or_expect_unsafe(&stripped));
        assert!(contains_unsafe_keyword_token(&stripped));
    }

    #[test]
    fn detects_custom_package_build_path_and_crate_type_proc_macro() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().join("custom-crate");
        fs::create_dir_all(root.join("src")).expect("mkdir src");
        fs::create_dir_all(root.join("scripts")).expect("mkdir scripts");
        fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "custom-crate"
version = "0.1.0"
edition = "2021"
build = "scripts/gen.rs"

[lib]
crate-type = ["proc-macro"]
"#,
        )
        .expect("write Cargo.toml");
        fs::write(root.join("scripts/gen.rs"), "fn main() {}\n").expect("write gen.rs");
        fs::write(root.join("src/lib.rs"), "#![forbid(unsafe_code)]\n").expect("write lib.rs");

        let audit = audit_crate_tcb(&root).expect("audit custom crate");
        assert!(audit.has_build_rs);
        assert_eq!(
            audit.build_script_rel_path.as_deref(),
            Some("scripts/gen.rs")
        );
        assert_eq!(
            audit.build_script_sha256.as_deref(),
            Some(sha256_hex(b"fn main() {}\n").as_str())
        );
        assert!(audit.is_proc_macro);
        assert!(audit.forbids_unsafe);
    }
}
