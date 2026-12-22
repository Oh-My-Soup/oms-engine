//! Crate file collection, file hashing and the source tree Merkle root.

use std::{collections::BTreeMap, fs, path::Path};

use oms_platform_fs_safe::names::{is_git_dir_name, may_be_same_name};
use sha2::{Digest, Sha256};

use crate::error::ProfileBuildError;

/// Compute lowercase 64-character hex SHA-256 of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn collect_crate_files_recursive(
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
        } else {
            // rustc would read a pipe or a device like a source file, and nothing would hash it.
            return Err(ProfileBuildError::Io {
                path,
                reason: "expected a regular file or a directory".to_owned(),
            });
        }
    }
    Ok(())
}

/// Returns `true` if this path relative to the crate root can name something that the crate walk
/// leaves out.
pub(super) fn is_skipped_path(rel: &str) -> bool {
    rel.split('/').any(is_ds_store) || rel.split('/').next().is_some_and(is_skipped_root_dir)
}

/// Returns `true` if `name` can open a directory that the crate walk skips next to `Cargo.toml`.
/// Many file systems of macOS and Windows ignore case, or take another spelling for the same name.
pub(super) fn is_skipped_root_dir(name: &str) -> bool {
    may_be_same_name(name, "target") || is_git_dir_name(name)
}

/// Returns `true` if `name` can open a `.DS_Store` file, which the crate walk skips.
pub(super) fn is_ds_store(name: &str) -> bool {
    may_be_same_name(name, ".DS_Store")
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

/// Domain-separated RFC 6962 binary SHA-256 Merkle root over sorted `(rel_path, content_bytes)`.
pub(super) fn compute_merkle_root_hex(files: &BTreeMap<String, Vec<u8>>) -> String {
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
