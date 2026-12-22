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
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent audit finding in the public, serialized audit record"
)]
pub struct CrateTcbAudit {
    /// `[package].name` declared in `Cargo.toml`.
    pub crate_name: String,
    /// `[package].version` (or `"workspace"` when inherited from workspace root).
    pub crate_version: String,
    /// Audited crate root directory.
    pub source_dir: PathBuf,
    /// Canonical reproducible binary Merkle SHA-256 hex digest over sorted relative source paths.
    pub tree_sha256: String,
    /// Sorted relative paths included in the Merkle tree (all regular files under `crate_dir` excluding the top-level `target/` and `.git/`, and `.DS_Store`).
    pub audited_files: Vec<String>,
    /// `true` if a `build.rs` or `[package].build` compile-time script exists.
    pub has_build_rs: bool,
    /// Relative path(s) of detected build script(s), joined by `,` if multiple.
    pub build_script_rel_path: Option<String>,
    /// SHA-256 hex digest of the detected build script (or canonical Merkle digest across multi-build scripts).
    pub build_script_sha256: Option<String>,
    /// `true` if `Cargo.toml` declares `proc-macro = true` or `crate-type = ["proc-macro"]`.
    pub is_proc_macro: bool,
    /// `true` if the crate root starts with inner attributes that include `#![forbid(unsafe_code)]`.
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
/// (all regular files under `crate_dir`, excluding the top-level `target/` and `.git/`, and `.DS_Store`,
/// rejecting symlinks).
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
        Ok(meta) => meta,
        Err(error) => return Err(ProfileBuildError::io(crate_dir, error)),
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
            fs::read(&cargo_toml_path)
                .map_err(|error| ProfileBuildError::io(&cargo_toml_path, error))?
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(
                ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                    path: crate_dir.to_path_buf(),
                    reason: "directory lacks `Cargo.toml` and is not a Rust source crate"
                        .to_owned(),
                },
            );
        }
        Err(error) => return Err(ProfileBuildError::io(&cargo_toml_path, error)),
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
                .map_err(|error| ProfileBuildError::io(&oms_module_path, error))?;
            let manifest = ModuleManifest::from_toml_str(&raw_manifest).map_err(|error| {
                ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                    path: oms_module_path.clone(),
                    reason: format!("invalid `oms-module.toml`: {error}"),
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
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(ProfileBuildError::io(&oms_module_path, error)),
    }

    // 6. Parse Cargo.toml to inspect package metadata, build scripts, and proc-macro status.
    let cargo_toml_str = std::str::from_utf8(&cargo_toml_bytes).map_err(|error| {
        ProfileBuildError::TomlError(format!(
            "`{}` is not valid UTF-8: {error}",
            cargo_toml_path.display()
        ))
    })?;
    let cargo_doc: toml::Value = toml::from_str(cargo_toml_str).map_err(|error| {
        ProfileBuildError::TomlError(format!(
            "failed to parse `{}`: {error}",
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
        Some(toml::Value::String(version)) => version.clone(),
        Some(toml::Value::Table(table))
            if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) =>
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

    // 8. Recursively walk the entire `crate_dir` (excluding the top-level `target/` and `.git/`, and
    //    `.DS_Store`, rejecting all symlinks) so every regular file is bound into `tree_sha256`.
    collect_crate_files_recursive(crate_dir, crate_dir, &mut merkle_files)?;

    // Collect and validate any explicit `[lib] path = ...` and `[[bin]] path = ...` paths.
    let explicit_target_paths = extract_manifest_target_paths(&cargo_doc, &crate_name)?;

    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "Rust module files use a lowercase `.rs` suffix; other target names come from the manifest"
    )]
    let has_any_rs = merkle_files.keys().any(|path| path.ends_with(".rs"))
        || explicit_target_paths
            .iter()
            .any(|path| merkle_files.contains_key(path));
    if !has_any_rs {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "crate `{crate_name}` at `{}` contains no `.rs` source files",
            crate_dir.display()
        )));
    }

    // 9. Audit `#![forbid(unsafe_code)]`, `allow(unsafe_code)`, `unsafe` tokens,
    //    and `include!(...)` / `#[path = ...]` confinement across all `.rs`/`.inc`, target and
    //    build script files.
    let crate_root_rel = resolve_crate_root_rel_path(&cargo_doc, &merkle_files);

    let mut scan_queue: VecDeque<String> = VecDeque::new();
    let mut scanned: BTreeSet<String> = BTreeSet::new();

    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "Rust module files use a lowercase `.rs` suffix; `[lib]` and `[[bin]]` paths, build scripts and directives are queued below"
    )]
    for rel in merkle_files.keys() {
        if (rel.ends_with(".rs") || rel.ends_with(".inc")) && scanned.insert(rel.clone()) {
            scan_queue.push_back(rel.clone());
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
    for rel in build_script_sources.into_keys() {
        if scanned.insert(rel.clone()) {
            scan_queue.push_back(rel);
        }
    }

    let mut forbids_unsafe = false;
    let mut allows_unsafe_attr = false;
    let mut has_unsafe_token = false;
    // A file next to `Cargo.toml` that loads other files can reach the skipped root directories.
    let mut root_file_loads = false;
    let mut skipped_dir_directive = false;
    let mut sources: Vec<Vec<Token<'_>>> = Vec::new();

    while let Some(rel) = scan_queue.pop_front() {
        let Some(bytes) = merkle_files.get(&rel) else {
            continue;
        };
        let src = std::str::from_utf8(bytes).map_err(|error| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "Rust source/include file `{rel}` in crate `{crate_name}` is not valid UTF-8: {error}"
            ))
        })?;
        let refuse = |reason: &str| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "cannot audit Rust source/include file `{rel}` in crate `{crate_name}`: {reason}"
            ))
        };
        let tokens = tokenize(src).map_err(refuse)?;
        if crate_root_rel.as_deref() == Some(rel.as_str()) {
            forbids_unsafe = contains_crate_forbid_unsafe(&tokens);
        }
        if contains_allow_or_expect_unsafe(&tokens) {
            allows_unsafe_attr = true;
        }
        if contains_unsafe_keyword_token(&tokens) {
            has_unsafe_token = true;
        }
        if !rel.contains('/') {
            if declares_target_module(&tokens) {
                return Err(refuse(
                    "a module next to `Cargo.toml` could load from `target/`, which is not audited",
                ));
            }
            root_file_loads |= has_word(&tokens, "mod") || has_word(&tokens, "include");
        }

        // Validate all `include!("...")` and `#[path = "..."]` directives against crate escape,
        // and ensure every referenced in-crate file is also scanned for `unsafe` even if non-.rs.
        let referenced = extract_include_and_path_directives(&tokens).map_err(refuse)?;
        for target_raw in referenced {
            skipped_dir_directive |= starts_in_skipped_dir(&target_raw);
            let resolved = resolve_and_validate_directive_target(
                &rel,
                &target_raw,
                &merkle_files,
                &crate_name,
            )?;
            for resolved_rel in resolved {
                if scanned.insert(resolved_rel.clone()) {
                    scan_queue.push_back(resolved_rel);
                }
            }
        }
        sources.push(tokens);
    }

    if root_file_loads && skipped_dir_directive {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "a directive in crate `{crate_name}` could load from `target/` or `.git/` next to `Cargo.toml`, which the audit skips"
        )));
    }
    if let Some(reason) = find_macro_built_directive(&sources, root_file_loads) {
        return Err(ProfileBuildError::InvalidProfileSpec(format!(
            "cannot audit the macros of crate `{crate_name}`: {reason}"
        )));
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
    let meta = fs::symlink_metadata(path).map_err(|error| ProfileBuildError::io(path, error))?;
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
    let bytes = fs::read(path).map_err(|error| ProfileBuildError::io(path, error))?;
    let digest = sha256_hex(&bytes);
    Ok((digest, bytes))
}

/// Compute lowercase 64-character hex SHA-256 of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Check whether a raw Rust expression string contains an `unsafe` token or `allow(unsafe_code)`,
/// or cannot be split into tokens.
pub(crate) fn expr_contains_unsafe(expr: &str) -> bool {
    let Ok(tokens) = tokenize(expr) else {
        return true;
    };
    contains_unsafe_keyword_token(&tokens) || contains_allow_or_expect_unsafe(&tokens)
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
            if arr.iter().any(|value| value.as_str() == Some("proc-macro")) {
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

fn collect_crate_files_recursive(
    crate_root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), ProfileBuildError> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir).map_err(|error| ProfileBuildError::io(dir, error))? {
        let entry = entry_res.map_err(|error| ProfileBuildError::io(dir, error))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let file_name = path.file_name().and_then(|n| n.to_str());
        // Deeper `target` and `.git` entries can hold source files, such as `src/target/mod.rs`.
        if file_name == Some(".DS_Store")
            || (dir == crate_root && matches!(file_name, Some("target" | ".git")))
        {
            continue;
        }
        let meta =
            fs::symlink_metadata(&path).map_err(|error| ProfileBuildError::io(&path, error))?;
        if meta.file_type().is_symlink() {
            return Err(ProfileBuildError::SymlinkRejected { path });
        }
        if meta.is_dir() {
            collect_crate_files_recursive(crate_root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(crate_root).map_err(|error| {
                ProfileBuildError::InvalidProfileSpec(format!(
                    "failed to relativize `{}`: {error}",
                    path.display()
                ))
            })?;
            let rel_norm = normalize_rel_path(rel)?;
            if let std::collections::btree_map::Entry::Vacant(slot) = out.entry(rel_norm) {
                let bytes = fs::read(&path).map_err(|error| ProfileBuildError::io(&path, error))?;
                slot.insert(bytes);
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

/// Collect the decoded target of every `include!("...")` and `#[path = "..."]`, including
/// `path` inside `cfg_attr`.
///
/// A target that is not one plain string literal is an error, because the audit cannot tell
/// which file rustc would open.
fn extract_include_and_path_directives(tokens: &[Token<'_>]) -> Result<Vec<String>, &'static str> {
    let mut found = Vec::new();
    let mut rest = tokens;
    while let [_, tail @ ..] = rest {
        match rest {
            [Token::Punct('#'), Token::Punct('['), attribute @ ..]
            | [
                Token::Punct('#'),
                Token::Punct('!'),
                Token::Punct('['),
                attribute @ ..,
            ] => {
                let attribute = group_body(attribute).ok_or("unclosed attribute")?;
                collect_path_attribute(attribute, &mut found)?;
            }
            [
                Token::Ident {
                    name: "include", ..
                },
                Token::Punct('!'),
                Token::Punct('(' | '[' | '{'),
                arguments @ ..,
            ] => {
                let arguments = group_body(arguments).ok_or("unclosed `include!`")?;
                let ([Token::Str(text)] | [Token::Str(text), Token::Punct(',')]) = arguments else {
                    return Err("`include!` path is not one plain string literal");
                };
                found.push(decode_target(text)?);
            }
            // `include != value` is a comparison.
            [
                Token::Ident {
                    name: "include", ..
                },
                Token::Punct('!'),
                next @ ..,
            ] if next.first() != Some(&Token::Punct('=')) => {
                return Err("`include!` without its arguments");
            }
            // Outside `use`, `include as usize` is a cast.
            [Token::Ident { name: "use", .. }, ..] => {
                let renames_include = tail
                    .split(|token| *token == Token::Punct(';'))
                    .next()
                    .is_some_and(|item| {
                        item.windows(2).any(|pair| {
                            matches!(
                                pair,
                                [
                                    Token::Ident {
                                        name: "include",
                                        ..
                                    },
                                    Token::Ident { name: "as", .. },
                                ]
                            )
                        })
                    });
                if renames_include {
                    return Err("`include` renamed with `as`");
                }
            }
            _ => {}
        }
        rest = tail;
    }
    Ok(found)
}

/// Collect the target of a `path = "..."` attribute, also from inside `cfg_attr(predicate, ...)`.
fn collect_path_attribute(
    attribute: &[Token<'_>],
    found: &mut Vec<String>,
) -> Result<(), &'static str> {
    match attribute {
        [
            Token::Ident { name: "path", .. },
            Token::Punct('='),
            value @ ..,
        ] => {
            let [Token::Str(text)] = value else {
                return Err("`path` attribute is not one plain string literal");
            };
            found.push(decode_target(text)?);
        }
        [
            Token::Ident {
                name: "cfg_attr", ..
            },
            Token::Punct('(' | '[' | '{'),
            arguments @ ..,
        ] => {
            let arguments = group_body(arguments).ok_or("unclosed `cfg_attr`")?;
            let mut depth = 0usize;
            let items = arguments.split(|token| {
                match token {
                    Token::Punct('(' | '[' | '{') => depth += 1,
                    Token::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
                    _ => {}
                }
                depth == 0 && *token == Token::Punct(',')
            });
            // The first item is the predicate.
            for item in items.skip(1) {
                collect_path_attribute(item, found)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn decode_target(text: &str) -> Result<String, &'static str> {
    decode_string_literal(text).ok_or("malformed escape in a `path` or `include!` literal")
}

/// Find a word in a macro of this crate that could become part of a file-loading directive.
///
/// A macro can join its fragments in any order, so the check does not follow the expansion.
/// `macro_rules!` cannot create a word. A directive built by a macro of this crate therefore needs
/// `include`, `path` or `target` in a macro definition or in the arguments of a macro call.
fn find_macro_built_directive(
    sources: &[Vec<Token<'_>>],
    root_file_loads: bool,
) -> Option<&'static str> {
    let mut names: BTreeSet<&str> = BTreeSet::new();
    for window in sources.iter().flat_map(|tokens| tokens.windows(3)) {
        if let [
            Token::Ident {
                name: "macro_rules",
                ..
            },
            Token::Punct('!'),
            Token::Ident { name, .. },
        ]
        | [
            _,
            Token::Ident { name: "as", .. },
            Token::Ident { name, .. },
        ] = window
        {
            names.insert(*name);
        }
    }
    let collect = |every_call: bool| -> Vec<MacroRegion<'_, '_>> {
        sources
            .iter()
            .flat_map(|tokens| macro_regions(tokens, &names, every_call))
            .collect()
    };
    let mut regions = collect(false);
    // Such a macro can define or rename a macro, so any call may reach a macro of this crate.
    if regions
        .iter()
        .any(|region| has_word(region.tokens, "macro_rules") || has_word(region.tokens, "use"))
    {
        regions = collect(true);
    }

    if regions.iter().any(MacroRegion::has_item_rule) {
        return Some("`attr` and `derive` rules in `macro_rules!` are not supported");
    }
    if root_file_loads
        && regions
            .iter()
            .any(|region| has_word(region.tokens, "target"))
    {
        return Some(
            "the word `target` in a macro could load a module from `target/`, which the audit skips",
        );
    }
    // Without macro variables a macro only repeats its own directives, which are checked above.
    if !sources
        .iter()
        .any(|tokens| tokens.contains(&Token::Punct('$')))
    {
        return None;
    }
    if regions
        .iter()
        .any(|region| has_word(region.tokens, "include"))
    {
        return Some("the word `include` in a macro could load a file that the audit cannot see");
    }
    if regions.iter().any(MacroRegion::has_path_word) {
        return Some("the word `path` in a macro could load a file that the audit cannot see");
    }
    None
}

/// Body of a `macro_rules!` definition, or the arguments of a macro call.
struct MacroRegion<'tok, 'src> {
    tokens: &'tok [Token<'src>],
    is_definition: bool,
}

impl MacroRegion<'_, '_> {
    /// Returns `true` if the word `path` appears, except as the fragment type in `$name:path`.
    fn has_path_word(&self) -> bool {
        self.tokens.iter().enumerate().any(|(index, token)| {
            let is_fragment_type = self.is_definition
                && matches!(
                    self.tokens.get(..index),
                    Some([
                        ..,
                        Token::Punct('$'),
                        Token::Ident { .. },
                        Token::Punct(':')
                    ])
                );
            matches!(token, Token::Ident { name: "path", .. }) && !is_fragment_type
        })
    }

    /// Returns `true` for an `attr(...)` or `derive(...)` rule, which reads whole items that are
    /// not in the arguments of a macro call.
    fn has_item_rule(&self) -> bool {
        self.is_definition
            && (matches!(self.tokens.first(), Some(Token::Ident { .. }))
                || self.tokens.windows(3).any(|window| {
                    matches!(
                        window,
                        [
                            Token::Punct(';'),
                            Token::Ident {
                                name: "attr" | "derive",
                                ..
                            },
                            Token::Punct('('),
                        ]
                    )
                }))
    }
}

/// Collect every `macro_rules!` body and the arguments of calls to the macros in `names`, or of
/// all macro calls.
fn macro_regions<'tok, 'src>(
    tokens: &'tok [Token<'src>],
    names: &BTreeSet<&str>,
    every_call: bool,
) -> Vec<MacroRegion<'tok, 'src>> {
    let mut regions = Vec::new();
    let mut rest = tokens;
    while let [_, tail @ ..] = rest {
        let (body, is_definition) = match rest {
            [
                Token::Ident {
                    name: "macro_rules",
                    ..
                },
                Token::Punct('!'),
                Token::Ident { .. },
                Token::Punct('(' | '[' | '{'),
                body @ ..,
            ] => (body, true),
            [
                Token::Ident { name, .. },
                Token::Punct('!'),
                Token::Punct('(' | '[' | '{'),
                body @ ..,
            ] if every_call || names.contains(name) => (body, false),
            _ => {
                rest = tail;
                continue;
            }
        };
        regions.push(MacroRegion {
            tokens: group_body(body).unwrap_or(body),
            is_definition,
        });
        rest = tail;
    }
    regions
}

/// Returns `true` if `word` appears as an identifier or keyword.
fn has_word(tokens: &[Token<'_>], word: &str) -> bool {
    tokens
        .iter()
        .any(|token| matches!(token, Token::Ident { name, .. } if *name == word))
}

/// Returns `true` if the source declares a module named `target`.
///
/// In a source file next to `Cargo.toml` such a module loads from the build output directory,
/// which the crate walk skips.
fn declares_target_module(tokens: &[Token<'_>]) -> bool {
    tokens.windows(2).any(|pair| {
        matches!(
            pair,
            [
                Token::Ident { name: "mod", .. },
                Token::Ident { name: "target", .. },
            ]
        )
    })
}

/// Returns `true` if a directive path would enter `target/` or `.git/` from the crate root.
fn starts_in_skipped_dir(target_raw: &str) -> bool {
    let first = target_raw
        .split('/')
        .find(|segment| !segment.is_empty() && *segment != ".");
    matches!(first, Some("target" | ".git"))
}

/// Returns `true` if the crate walk leaves out this path relative to the crate root.
fn is_skipped_path(rel: &str) -> bool {
    rel.split('/').any(|segment| segment == ".DS_Store")
        || matches!(rel.split('/').next(), Some("target" | ".git"))
}

/// Validate a `#[path = "..."]` or `include!("...")` target against `..` / absolute escape,
/// and return every audited file it can name.
///
/// The base directory depends on inline modules and, inside a macro, on the calling file.
/// Matching the end of each audited path covers every base directory.
fn resolve_and_validate_directive_target(
    source_rel: &str,
    target_raw: &str,
    merkle_files: &BTreeMap<String, Vec<u8>>,
    crate_name: &str,
) -> Result<Vec<String>, ProfileBuildError> {
    let refuse = |reason: &str| {
        ProfileBuildError::InvalidProfileSpec(format!(
            "directive path `{}` in `{source_rel}` of crate `{crate_name}` {reason}",
            target_raw.escape_debug()
        ))
    };
    if target_raw.is_empty()
        || target_raw.starts_with('/')
        || target_raw.starts_with('\\')
        || matches!(target_raw.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
    {
        return Err(refuse("escapes crate directory"));
    }
    // On Unix a backslash is part of a file name, on Windows it separates directories.
    if target_raw.contains(|ch: char| ch == '\\' || ch.is_control()) {
        return Err(refuse("contains a backslash or a control character"));
    }

    let mut clean_segments: Vec<&str> = Vec::new();
    for seg in target_raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(refuse("contains forbidden `..` traversal"));
        }
        clean_segments.push(seg);
    }
    if clean_segments.is_empty() {
        // `#[path = "."]` keeps the modules inside an inline module in the same directory.
        return Ok(Vec::new());
    }

    if clean_segments.contains(&".DS_Store") {
        return Err(refuse("names a file that the audit skips"));
    }
    let clean = clean_segments.join("/");

    let resolved: Vec<String> = merkle_files
        .keys()
        .filter(|rel| {
            rel.strip_suffix(clean.as_str())
                .is_some_and(|base| base.is_empty() || base.ends_with('/'))
        })
        .cloned()
        .collect();
    // On an inline module the path names a directory, whose `.rs` files are all scanned.
    let directory = format!("/{clean}/");
    if resolved.is_empty()
        && !merkle_files
            .keys()
            .any(|rel| format!("/{rel}").contains(&directory))
    {
        return Err(refuse("does not name an audited file"));
    }
    Ok(resolved)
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
        let segment = os.to_str().ok_or_else(|| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "non-UTF-8 path inside TCB crate: `{}`",
                rel.display()
            ))
        })?;
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

fn resolve_crate_root_rel_path(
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

/// Domain-separated RFC 6962 binary SHA-256 Merkle root over sorted `(rel_path, content_bytes)`.
pub(crate) fn compute_merkle_root_hex(files: &BTreeMap<String, Vec<u8>>) -> String {
    if files.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(b"oms-tcb-empty:v1\0");
        return hex::encode(hasher.finalize());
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
        let mut next: Vec<[u8; 32]> = Vec::with_capacity(level.len().div_ceil(2));
        for siblings in level.chunks(2) {
            if let [left, right] = siblings {
                let mut node = Sha256::new();
                node.update(b"oms-tcb-node:v1\0");
                node.update(left);
                node.update(right);
                next.push(node.finalize().into());
            } else {
                next.extend_from_slice(siblings);
            }
        }
        level = next;
    }

    let mut root = Sha256::new();
    root.update(b"oms-tcb-root:v1\0");
    root.update(leaf_count.to_be_bytes());
    #[expect(
        clippy::indexing_slicing,
        reason = "`files` is not empty here, so the loop above leaves exactly one digest"
    )]
    root.update(level[0]);
    hex::encode(root.finalize())
}

// ============================================================================
// Rust Tokenizer & Safety Token Scanner
// ============================================================================

/// One token of Rust source. The tokenizer drops whitespace and comments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'src> {
    /// Identifier or keyword. A raw identifier is stored without its `r#`.
    Ident { name: &'src str, raw: bool },
    /// Source text of a `"..."` or `r"..."` literal without a suffix.
    Str(&'src str),
    /// Number, lifetime, or any other literal.
    Opaque,
    /// Any other character.
    Punct(char),
}

/// Split Rust source into tokens with the same literal and comment boundaries as rustc.
///
/// Source that rustc could split differently is an error, because code could hide in the difference.
fn tokenize(src: &str) -> Result<Vec<Token<'_>>, &'static str> {
    let mut rest = skip_shebang(src)?;
    let mut tokens = Vec::new();
    loop {
        rest = skip_trivia(rest)?;
        if rest.is_empty() {
            return Ok(tokens);
        }
        let (token, after) = next_token(rest)?;
        tokens.push(token);
        rest = after;
    }
}

/// Skip a byte order mark and a `#!` line. `#![` starts an attribute, not a `#!` line.
fn skip_shebang(src: &str) -> Result<&str, &'static str> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut rest = src;
    if let Some(line) = src.strip_prefix("#!") {
        let next = line.trim_start_matches(is_rust_whitespace);
        if next.starts_with("//") || next.starts_with("/*") {
            return Err("comment after a leading `#!`");
        }
        if !next.starts_with('[') {
            rest = line.split_once('\n').map_or("", |(_, after)| after);
        }
    }
    if rest
        .trim_start_matches(is_rust_whitespace)
        .starts_with("---")
    {
        return Err("frontmatter is not supported");
    }
    Ok(rest)
}

/// Skip whitespace, line comments and nested block comments.
fn skip_trivia(mut rest: &str) -> Result<&str, &'static str> {
    loop {
        rest = rest.trim_start_matches(is_rust_whitespace);
        if rest.starts_with("//") {
            rest = rest.split_once('\n').map_or("", |(_, after)| after);
        } else if let Some(body) = rest.strip_prefix("/*") {
            rest = skip_block_comment(body)?;
        } else {
            return Ok(rest);
        }
    }
}

fn skip_block_comment(mut body: &str) -> Result<&str, &'static str> {
    let mut depth = 1usize;
    while depth > 0 {
        if let Some(after) = body.strip_prefix("/*") {
            depth += 1;
            body = after;
        } else if let Some(after) = body.strip_prefix("*/") {
            depth -= 1;
            body = after;
        } else {
            let mut chars = body.chars();
            if chars.next().is_none() {
                return Err("unterminated block comment");
            }
            body = chars.as_str();
        }
    }
    Ok(body)
}

/// Read the token at the start of `rest`, which must not be empty or start with trivia.
fn next_token(rest: &str) -> Result<(Token<'_>, &str), &'static str> {
    let word = word_prefix(rest);
    let after = rest.get(word.len()..).unwrap_or_default();
    if starts_with_digit(word) {
        return Ok((Token::Opaque, after));
    }
    let mut after_chars = after.chars();
    let next = after_chars.next();
    let tail = after_chars.as_str();
    match (word, next) {
        ("r" | "br" | "cr", Some('"' | '#')) => raw_token(rest, word, after),
        ("" | "b" | "c", Some('"')) => {
            let end = skip_escaped(tail, '"').ok_or("unterminated string literal")?;
            let token = if word.is_empty() {
                Token::Str(text_before(rest, end))
            } else {
                Token::Opaque
            };
            Ok(with_suffix(token, end))
        }
        ("" | "b", Some('\'')) => {
            if let Some(end) = skip_char_literal(tail) {
                return Ok(with_suffix(Token::Opaque, end));
            }
            let lifetime = word_prefix(tail);
            let end = tail.get(lifetime.len()..).unwrap_or_default();
            if word == "b" || lifetime.is_empty() || end.starts_with('\'') {
                return Err("malformed character literal");
            }
            Ok((Token::Opaque, end))
        }
        ("", Some(punct)) => Ok((Token::Punct(punct), tail)),
        _ => Ok((
            Token::Ident {
                name: word,
                raw: false,
            },
            after,
        )),
    }
}

/// Read a raw identifier, or a raw string whose `prefix` is `r`, `br` or `cr`.
fn raw_token<'src>(
    rest: &'src str,
    prefix: &str,
    after_prefix: &'src str,
) -> Result<(Token<'src>, &'src str), &'static str> {
    let unhashed = after_prefix.trim_start_matches('#');
    let hashes = after_prefix.len() - unhashed.len();
    let Some(mut body) = unhashed.strip_prefix('"') else {
        let name = word_prefix(unhashed);
        if prefix == "r" && hashes == 1 && !name.is_empty() && !starts_with_digit(name) {
            let after = unhashed.get(name.len()..).unwrap_or_default();
            return Ok((Token::Ident { name, raw: true }, after));
        }
        return Err("malformed raw string literal");
    };
    let end = loop {
        let (_, tail) = body
            .split_once('"')
            .ok_or("unterminated raw string literal")?;
        if let Some((marks, end)) = tail.split_at_checked(hashes) {
            if marks.bytes().all(|byte| byte == b'#') {
                break end;
            }
        }
        body = tail;
    };
    let text = text_before(rest, end);
    // Before edition 2021 `cr"..."` is the word `cr` and an ordinary string, which can end elsewhere.
    if prefix == "cr" && (text.contains('\\') || text.matches('"').count() != 2) {
        return Err("raw C string that older editions read differently");
    }
    let token = if prefix == "r" {
        Token::Str(text)
    } else {
        Token::Opaque
    };
    Ok(with_suffix(token, end))
}

/// Skip a literal body with backslash escapes up to and including `quote`.
fn skip_escaped(mut body: &str, quote: char) -> Option<&str> {
    loop {
        let at = body.find(['\\', quote])?;
        let mut chars = body.get(at..)?.chars();
        if chars.next()? == quote {
            return Some(chars.as_str());
        }
        chars.next()?;
        body = chars.as_str();
    }
}

/// Skip a character literal whose opening quote was already read. `None` for a lifetime.
fn skip_char_literal(body: &str) -> Option<&str> {
    let mut chars = body.chars();
    match chars.next()? {
        '\\' => skip_escaped(body, '\''),
        '\'' => None,
        _ => chars.as_str().strip_prefix('\''),
    }
}

/// Add the literal suffix that rustc reads as part of the token, as in `"text"suffix`.
fn with_suffix<'src>(token: Token<'src>, after: &'src str) -> (Token<'src>, &'src str) {
    let suffix = word_prefix(after);
    if suffix.is_empty() || starts_with_digit(suffix) {
        return (token, after);
    }
    (Token::Opaque, after.get(suffix.len()..).unwrap_or_default())
}

/// The part of `whole` before `rest`, which must be the end of `whole`.
fn text_before<'src>(whole: &'src str, rest: &str) -> &'src str {
    whole.get(..whole.len() - rest.len()).unwrap_or_default()
}

/// The longest start of `text` made of identifier characters or digits.
fn word_prefix(text: &str) -> &str {
    let end = text
        .find(|ch: char| {
            let is_word = if ch.is_ascii() {
                ch == '_' || ch.is_ascii_alphanumeric()
            } else {
                !is_rust_whitespace(ch)
            };
            !is_word
        })
        .unwrap_or(text.len());
    text.get(..end).unwrap_or_default()
}

fn starts_with_digit(text: &str) -> bool {
    text.starts_with(|ch: char| ch.is_ascii_digit())
}

fn is_rust_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\n'
            | '\u{b}'
            | '\u{c}'
            | '\r'
            | ' '
            | '\u{85}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Decode the source text of a [`Token::Str`]. `None` for an escape that rustc rejects.
fn decode_string_literal(text: &str) -> Option<String> {
    if let Some(raw) = text.strip_prefix('r') {
        let quoted = raw.trim_matches('#');
        return quoted
            .strip_prefix('"')?
            .strip_suffix('"')
            .map(str::to_owned);
    }
    let mut rest = text.strip_prefix('"')?.strip_suffix('"')?;
    let mut decoded = String::with_capacity(rest.len());
    while let Some((plain, escape)) = rest.split_once('\\') {
        decoded.push_str(plain);
        let mut chars = escape.chars();
        let kind = chars.next()?;
        rest = chars.as_str();
        let ch = match kind {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '0' => '\0',
            '\\' | '\'' | '"' => kind,
            'x' => {
                let (digits, after) = rest.split_at_checked(2)?;
                rest = after;
                parse_hex_char(digits).filter(char::is_ascii)?
            }
            'u' => {
                let (digits, after) = rest.strip_prefix('{')?.split_once('}')?;
                rest = after;
                parse_hex_char(&digits.replace('_', ""))?
            }
            // rustc turns CRLF into LF first, so a CR here also ends the line.
            '\n' | '\r' => {
                rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
                continue;
            }
            _ => return None,
        };
        decoded.push(ch);
    }
    decoded.push_str(rest);
    Some(decoded)
}

fn parse_hex_char(digits: &str) -> Option<char> {
    // `from_str_radix` alone would also accept a leading `+`.
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    char::from_u32(u32::from_str_radix(digits, 16).ok()?)
}

/// The tokens of a group whose opening delimiter was already read. `None` if it is not closed.
fn group_body<'tok, 'src>(tokens: &'tok [Token<'src>]) -> Option<&'tok [Token<'src>]> {
    let mut depth = 1usize;
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Token::Punct('(' | '[' | '{') => depth += 1,
            Token::Punct(')' | ']' | '}') => {
                depth -= 1;
                if depth == 0 {
                    return tokens.get(..index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Returns `true` if the source starts with inner attributes that include `#![forbid(unsafe_code)]`.
///
/// The same attribute inside a nested module does not cover the crate, so later tokens do not count.
fn contains_crate_forbid_unsafe(tokens: &[Token<'_>]) -> bool {
    let mut rest = tokens;
    while let [
        Token::Punct('#'),
        Token::Punct('!'),
        Token::Punct('['),
        tail @ ..,
    ] = rest
    {
        let Some(attribute) = group_body(tail) else {
            return false;
        };
        if let [
            Token::Ident { name: "forbid", .. },
            Token::Punct('('),
            lints @ ..,
            Token::Punct(')'),
        ] = attribute
        {
            let forbids = lints
                .split(|token| *token == Token::Punct(','))
                .any(|lint| {
                    matches!(
                        lint,
                        [Token::Ident {
                            name: "unsafe_code",
                            ..
                        }]
                    )
                });
            if forbids {
                return true;
            }
        }
        rest = tail.get(attribute.len() + 1..).unwrap_or_default();
    }
    false
}

/// Returns `true` if `allow(...unsafe_code...)` or `expect(...unsafe_code...)` appears.
fn contains_allow_or_expect_unsafe(tokens: &[Token<'_>]) -> bool {
    let mut rest = tokens;
    while let [_, tail @ ..] = rest {
        if let [
            Token::Ident {
                name: "allow" | "expect",
                ..
            },
            Token::Punct('('),
            lints @ ..,
        ] = rest
        {
            let overrides = lints
                .iter()
                .take_while(|token| **token != Token::Punct(')'))
                .any(|token| {
                    matches!(
                        token,
                        Token::Ident {
                            name: "unsafe_code",
                            ..
                        }
                    )
                });
            if overrides {
                return true;
            }
        }
        rest = tail;
    }
    false
}

/// Returns `true` if the keyword `unsafe` (not `r#unsafe` or `my_unsafe_var`) appears.
fn contains_unsafe_keyword_token(tokens: &[Token<'_>]) -> bool {
    tokens.contains(&Token::Ident {
        name: "unsafe",
        raw: false,
    })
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
        let tokens = tokenize(sample).expect("tokenize sample");
        assert!(contains_crate_forbid_unsafe(&tokens));
        assert!(!contains_allow_or_expect_unsafe(&tokens));
        assert!(!contains_unsafe_keyword_token(&tokens));
    }

    #[test]
    fn lexer_detects_real_unsafe_and_allow_unsafe_code() {
        let sample = r"
#[expect(unsafe_code)]
pub unsafe fn raw_fn() {}
";
        let tokens = tokenize(sample).expect("tokenize sample");
        assert!(!contains_crate_forbid_unsafe(&tokens));
        assert!(contains_allow_or_expect_unsafe(&tokens));
        assert!(contains_unsafe_keyword_token(&tokens));
    }

    #[test]
    fn literals_end_where_rustc_ends_them() {
        // Each literal holds or looks like it holds a quote. `unsafe` after it is real code.
        for literal in [
            r#"'"'"#,
            r"'\''",
            r"b'\''",
            r"'\u{2____________________2}'",
            r##"r#"a"b"#"##,
            r#"r"\""#,
            r#""\"""#,
            r#"br"\""#,
            // `r` is the suffix of the first string, so the second one has escapes.
            r#""x"r"\"""#,
            // Before edition 2021 this is the word `ab` and the lifetime `'c`.
            "ab'c",
            "r#r",
            "/* /* \" */ */",
        ] {
            let source = format!("m!({literal}); fn f() {{ unsafe {{}} }} // \" '");
            let tokens = tokenize(&source).expect("tokenize literal");
            assert!(contains_unsafe_keyword_token(&tokens), "{literal}");
        }
    }

    #[test]
    fn first_line_cannot_hide_the_code_after_it() {
        for first_line in ["#!/usr/bin/env \"", "\u{feff}#!/usr/bin/env r#\"", "#! '"] {
            let source = format!("{first_line}\nunsafe {{}}\n");
            let tokens = tokenize(&source).expect("tokenize shebang source");
            assert!(contains_unsafe_keyword_token(&tokens), "{first_line}");
        }
        assert!(contains_crate_forbid_unsafe(
            &tokenize("#!\n[forbid(unsafe_code)]").expect("tokenize attribute")
        ));
    }

    #[test]
    fn tokenizer_refuses_source_it_cannot_split_like_rustc() {
        for source in [
            "/* /* */",
            "\"open",
            "r#\"open\"",
            "'ab'",
            "b'ab'",
            "br##x",
            r#"cr"\""#,
            "#!/* c */[forbid(unsafe_code)]",
            "---\n\"\n---\n",
        ] {
            assert!(tokenize(source).is_err(), "{source}");
        }
    }

    #[test]
    fn string_literals_decode_like_rustc() {
        for (literal, expected) in [
            (r#""\x2e\u{2_e}/a""#, Some("../a")),
            ("\"a\\\n   /b\"", Some("a/b")),
            ("\"a\\\r\n\t/b\"", Some("a/b")),
            (r#""\n\t\r\0\\\'\"""#, Some("\n\t\r\0\\'\"")),
            (r##"r#"\x2e"#"##, Some(r"\x2e")),
            (r#""\x+1""#, None),
            (r#""\xff""#, None),
            (r#""\u{110000}""#, None),
            (r#""\q""#, None),
        ] {
            assert_eq!(
                decode_string_literal(literal).as_deref(),
                expected,
                "{literal}"
            );
        }
    }

    #[test]
    fn directives_skip_comments_strings_and_other_attributes() {
        let sample = r##"
//! #[path = "../a.rs"]
/* include!("../b.rs") */
const TEXT: &str = r#"#[path = "../c.rs"] include!("../d.rs")"#;
#[cfg_attr(all(), serde(path = "../e.rs"), doc = "x")]
#[cfg_attr(path = "../f.rs", allow(dead_code))]
#[path::helper]
struct Options { include: bool }
fn check(options: &Options, include: bool) -> bool {
    include != (options.include) && include as usize == 1 && include_str!("../g.txt").is_empty()
}
"##;
        let tokens = tokenize(sample).expect("tokenize sample");
        assert_eq!(extract_include_and_path_directives(&tokens), Ok(Vec::new()));
    }

    #[test]
    fn directives_built_by_a_macro_are_refused() {
        for source in [
            "macro_rules! m { ($file:literal) => { include!($file); } }",
            "macro_rules! m { ($file:literal) => { #[path = $file] mod a; } }",
            "use std::include as load;",
            "m!(include !);",
        ] {
            let tokens = tokenize(source).expect("tokenize macro");
            assert!(
                extract_include_and_path_directives(&tokens).is_err(),
                "{source}"
            );
        }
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
