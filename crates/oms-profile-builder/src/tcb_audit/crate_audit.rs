//! The audit record of one crate and the ordered checks that produce it.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use oms_contracts::{ModuleManifest, ModuleTransport, TrustClass};
use oms_platform_fs_safe::names::name_key;
use serde::{Deserialize, Serialize};

use super::{
    build_scripts::inspect_build_scripts,
    cargo_manifest::{
        detect_proc_macro, extract_manifest_target_paths, resolve_crate_edition,
        resolve_crate_root_rel_path, resolve_workspace_version,
    },
    macro_rules_check::find_macro_built_directive,
    rust_lexer::{Token, has_word, tokenize},
    source_directives::{
        declares_target_module, extract_include_and_path_directives,
        resolve_and_validate_directive_target, starts_in_skipped_dir,
    },
    source_tree::{collect_crate_files_recursive, compute_merkle_root_hex},
    unsafe_tokens::{
        contains_allow_or_expect_unsafe, contains_crate_forbid_unsafe,
        contains_unsafe_keyword_token,
    },
};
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

/// Compute `(crate_name, tree_sha256)` over a local workspace/path-dependency crate directory
/// using the same symlink-rejecting recursive walk and canonical RFC 6962 binary Merkle root as
/// [`audit_crate_tcb`].
///
/// Unlike [`audit_crate_tcb`], this accepts transitive workspace crates that legitimately use
/// `build.rs` codegen (such as `prost-build` `include!(concat!(env!("OUT_DIR"), ...))` in
/// `oms-wire`) or targeted OS syscall FFI wrappers (such as `oms-confinement` and
/// `oms-platform-*`), while still rejecting symlinks, store archives, store markers, and special
/// files fail-closed.
pub(crate) fn compute_crate_directory_merkle(
    crate_dir: &Path,
) -> Result<(String, String), ProfileBuildError> {
    let normalized_dir: PathBuf = crate_dir.components().collect();
    let crate_dir = normalized_dir.as_path();

    if has_store_archive_suffix(crate_dir) {
        return Err(
            ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                path: crate_dir.to_path_buf(),
                reason: "store archive or binary package cannot link as a path dependency"
                    .to_owned(),
            },
        );
    }

    let dir_meta =
        fs::symlink_metadata(crate_dir).map_err(|error| ProfileBuildError::io(crate_dir, error))?;
    if dir_meta.file_type().is_symlink() || fs::read_link(crate_dir).is_ok() {
        return Err(ProfileBuildError::SymlinkRejected {
            path: crate_dir.to_path_buf(),
        });
    }
    if !dir_meta.is_dir() {
        return Err(
            ProfileBuildError::UntrustedStorePackageCannotLinkStatically {
                path: crate_dir.to_path_buf(),
                reason: "path dependency source_path must be a Rust crate source directory"
                    .to_owned(),
            },
        );
    }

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

    let cargo_toml_path = crate_dir.join("Cargo.toml");
    let cargo_toml_bytes = match fs::symlink_metadata(&cargo_toml_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || fs::read_link(&cargo_toml_path).is_ok() {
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
    let crate_name = cargo_doc
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|pkg| pkg.get("name"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            ProfileBuildError::InvalidProfileSpec(format!(
                "`{}` is missing `[package].name`",
                cargo_toml_path.display()
            ))
        })?
        .to_owned();

    let mut merkle_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    merkle_files.insert("Cargo.toml".to_owned(), cargo_toml_bytes);
    collect_crate_files_recursive(crate_dir, crate_dir, &mut merkle_files)?;
    let tree_sha256 = compute_merkle_root_hex(&merkle_files);
    Ok((crate_name, tree_sha256))
}

/// Perform a full source-tree Merkle SHA-256 & compile-time execution boundary audit on `crate_dir`.
pub fn audit_crate_tcb(crate_dir: &Path) -> Result<CrateTcbAudit, ProfileBuildError> {
    // Strip trailing separators and `.` segments so POSIX §4.13 trailing-slash resolution cannot
    // dereference a symlinked crate root (`<symlink>/` or `<symlink>/.`).
    let normalized_dir: PathBuf = crate_dir.components().collect();
    let crate_dir = normalized_dir.as_path();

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
    if dir_meta.file_type().is_symlink() || fs::read_link(crate_dir).is_ok() {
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

    let crate_edition = resolve_crate_edition(&cargo_doc);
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

    let has_any_rs = merkle_files.keys().any(|path| has_extension(path, "rs"))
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

    for rel in merkle_files.keys() {
        if (has_extension(rel, "rs") || has_extension(rel, "inc")) && scanned.insert(rel.clone()) {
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
        let tokens = tokenize(src, crate_edition).map_err(refuse)?;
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

/// Compares like a file system that ignores case, where `mod evil;` also loads `evil.RS`.
/// `extension` is in lower case.
fn has_extension(path: &str, extension: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, found)| name_key(found) == extension)
}

fn has_store_archive_suffix(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    STORE_ARCHIVE_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::tcb_audit::sha256_hex;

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

    #[test]
    fn raw_lifetime_string_desync_cannot_hide_unsafe_or_path_escape() {
        for payload in [
            r##"#![forbid(unsafe_code)]
const _: &str = stringify!('r#r#"a");
#[path = "../../outside.rs"]
mod outside;
pub fn hidden() { unsafe {} } // "#);
"##,
            r#"#![forbid(unsafe_code)]
const _: &str = stringify!('r#r"\"");
pub fn hidden() { unsafe {} } // ");
"#,
        ] {
            let tmp = TempDir::new().expect("tempdir");
            let root = tmp.path().join("desync-crate");
            fs::create_dir_all(root.join("src")).expect("mkdir src");
            fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"desync-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .expect("write Cargo.toml");
            fs::write(root.join("src/lib.rs"), payload).expect("write lib.rs");

            let outcome = audit_crate_tcb(&root);
            assert!(
                outcome.is_err(),
                "ambiguous raw-lifetime payload must fail closed, got {outcome:?}"
            );
        }
    }

    #[test]
    fn raw_lifetime_cannot_hide_target_module_or_audit_tokens() {
        for payload in [
            "#![forbid(unsafe_code)]\nmacro_rules! load { ($l:lifetime #$m:ident) => { pub mod $m; }; }\nload!('r#target);\n",
            "#![forbid(unsafe_code)]\nmacro_rules! load { ($l:lifetime #$m:ident) => { pub mod $m; }; }\nload!('r#TARGET);\n",
            "#![forbid(unsafe_code)]\nmacro_rules! allow_lint { ($l:lifetime #$k:ident) => { #[allow($k)] pub fn f() {} }; }\nallow_lint!('r#unsafe_code);\n",
            "#![forbid(unsafe_code)]\nmacro_rules! feat { ($l:lifetime #$f:ident) => { const _: &str = stringify!($f); }; }\nfeat!('r#concat_idents);\n",
            "#![forbid(unsafe_code)]\nmacro_rules! non_ascii { ($l:lifetime #$n:ident) => { pub fn $n() {} }; }\nnon_ascii!('r#caf\u{e9});\n",
        ] {
            let tmp = TempDir::new().expect("tempdir");
            let root = tmp.path().join("ed2018-raw-lifetime-crate");
            fs::create_dir_all(root.join("target")).expect("mkdir target");
            fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"ed2018-raw-lifetime-crate\"\nversion = \"0.1.0\"\nedition = \"2018\"\n\n[lib]\npath = \"lib.rs\"\n",
            )
            .expect("write Cargo.toml");
            fs::write(root.join("lib.rs"), payload).expect("write lib.rs");
            fs::write(
                root.join("target/mod.rs"),
                "pub unsafe fn unaudited_payload() {}\n",
            )
            .expect("write target/mod.rs");

            let outcome = audit_crate_tcb(&root);
            assert!(
                outcome.is_err(),
                "edition-ambiguous raw-lifetime payload must fail closed, got {outcome:?} for:\n{payload}"
            );
        }

        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().join("ed2021-valid-raw-lifetime");
        fs::create_dir_all(root.join("src")).expect("mkdir src");
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"ed2021-valid-raw-lifetime\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(
            root.join("src/lib.rs"),
            "#![forbid(unsafe_code)]\npub fn id<'r#type>(x: &'r#type str) -> &'r#type str { x }\n",
        )
        .expect("write lib.rs");

        let audit = audit_crate_tcb(&root).expect("benign edition 2021 raw lifetime must audit");
        assert!(audit.is_strictly_safe_rust());
    }

    #[test]
    fn pre_2021_editions_reject_macro_hiding_via_raw_lifetimes() {
        let hidden_macro_call = concat!(
            "#![forbid(unsafe_code)]\n",
            "macro_rules! load { ($m:ident) => { pub mod $m; }; }\n",
            "helper::rest!('r#load!{target});\n",
        );

        for manifest in [
            // Explicit edition 2018
            "[package]\nname = \"hidden-ed2018\"\nversion = \"0.1.0\"\nedition = \"2018\"\n\n[lib]\npath = \"lib.rs\"\n",
            // Explicit edition 2015
            "[package]\nname = \"hidden-ed2015\"\nversion = \"0.1.0\"\nedition = \"2015\"\n\n[lib]\npath = \"lib.rs\"\n",
            // Omitted edition defaults to edition 2015
            "[package]\nname = \"hidden-default\"\nversion = \"0.1.0\"\n\n[lib]\npath = \"lib.rs\"\n",
            // Package declares 2021, but [lib] overrides edition to 2018
            "[package]\nname = \"hidden-lib-2018\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"lib.rs\"\nedition = \"2018\"\n",
        ] {
            let tmp = TempDir::new().expect("tempdir");
            let root = tmp.path().join("crate");
            fs::create_dir_all(root.join("target")).expect("mkdir target");
            fs::write(root.join("Cargo.toml"), manifest).expect("write Cargo.toml");
            fs::write(root.join("lib.rs"), hidden_macro_call).expect("write lib.rs");
            fs::write(
                root.join("target/mod.rs"),
                "pub unsafe fn unaudited_payload() {}\n",
            )
            .expect("write target/mod.rs");

            let outcome = audit_crate_tcb(&root);
            assert!(
                outcome.is_err(),
                "pre-2021 crate must reject raw-lifetime macro hiding, got {outcome:?} for:\n{manifest}"
            );
        }

        // Workspace-inherited `edition.workspace = true` always fails closed for raw lifetimes
        // (Cargo's `[workspace].exclude` can cause a different ancestor workspace to apply); only
        // an explicit `[package].edition` >= 2021 in the crate's own manifest accepts them.
        for workspace_edition in ["2018", "2021", "2024"] {
            let tmp = TempDir::new().expect("tempdir");
            let ws_root = tmp.path().join("ws");
            let crate_dir = ws_root.join("crates/member");
            fs::create_dir_all(crate_dir.join("src")).expect("mkdir src");
            fs::write(
                ws_root.join("Cargo.toml"),
                format!(
                    "[workspace]\nmembers = [\"crates/member\"]\n[workspace.package]\nedition = \"{workspace_edition}\"\n"
                ),
            )
            .expect("write workspace Cargo.toml");
            fs::write(
                crate_dir.join("Cargo.toml"),
                "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
            )
            .expect("write member Cargo.toml");
            fs::write(
                crate_dir.join("src/lib.rs"),
                "#![forbid(unsafe_code)]\npub fn id<'r#type>(x: &'r#type str) -> &'r#type str { x }\n",
            )
            .expect("write lib.rs");

            let outcome = audit_crate_tcb(&crate_dir);
            assert!(
                outcome.is_err(),
                "workspace-inherited edition {workspace_edition} must fail closed for raw lifetimes, got {outcome:?}"
            );
        }

        for explicit_edition in ["2021", "2024"] {
            let tmp = TempDir::new().expect("tempdir");
            let crate_dir = tmp.path().join("explicit");
            fs::create_dir_all(crate_dir.join("src")).expect("mkdir src");
            fs::write(
                crate_dir.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"explicit\"\nversion = \"0.1.0\"\nedition = \"{explicit_edition}\"\n"
                ),
            )
            .expect("write explicit Cargo.toml");
            fs::write(
                crate_dir.join("src/lib.rs"),
                "#![forbid(unsafe_code)]\npub fn id<'r#type>(x: &'r#type str) -> &'r#type str { x }\n",
            )
            .expect("write lib.rs");

            let outcome = audit_crate_tcb(&crate_dir);
            assert!(
                outcome.is_ok(),
                "explicit edition {explicit_edition} should accept valid raw lifetimes, got {outcome:?}"
            );
        }
    }
}
