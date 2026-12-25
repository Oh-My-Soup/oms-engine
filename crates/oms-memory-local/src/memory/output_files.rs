//! Confined per-scope `MEMORY.md` / `learned.md` path resolution, validation, atomic writing,
//! and fail-closed symlink-safe deletion (`CS-48`, `CS-49`, `CS-85`).

use std::{
    io,
    path::{Component, Path, PathBuf},
};

use oms_contracts::{BranchId, ContentDigest, ExecutionContextScope, SessionId};
use oms_platform_user::{canonicalize, private};
use oms_sdk::SdkError;

/// Canonical filename for consolidated long-term memory markdown.
pub(crate) const MEMORY_MD_FILENAME: &str = "MEMORY.md";

/// Canonical filename for consolidated distilled lessons markdown.
pub(crate) const LEARNED_MD_FILENAME: &str = "learned.md";

/// Compute the isolated per-scope output subdirectory name under a confined memory directory.
pub(crate) fn scope_output_subdir(scope: &ExecutionContextScope) -> String {
    match scope {
        ExecutionContextScope::UserGlobal => "user_global".to_owned(),
        ExecutionContextScope::Profile { .. } => {
            format!(
                "profile_{}",
                ContentDigest::sha256_of(scope.scope_key().as_bytes()).as_hex()
            )
        }
        ExecutionContextScope::Project {
            project_fingerprint,
            ..
        } => format!("project_{}", project_fingerprint.as_hex()),
        ExecutionContextScope::Session {
            session_id,
            branch_id,
        } => format!(
            "session_{}_branch_{}",
            session_id.as_u64(),
            branch_id.as_u64()
        ),
    }
}

/// Compute the per-scope output subdirectory name directly from a canonical `scope_key` string.
pub(crate) fn scope_output_subdir_from_key(skey: &str) -> Option<String> {
    scope_from_key_fallback(skey).map(|scope| scope_output_subdir(&scope))
}

/// Reconstruct an [`ExecutionContextScope`] from its canonical `scope_key` string when
/// `scope_json` is absent on legacy migrated rows.
pub(crate) fn scope_from_key_fallback(skey: &str) -> Option<ExecutionContextScope> {
    if skey == "user_global" {
        return Some(ExecutionContextScope::UserGlobal);
    }
    if let Some(profile_id) = skey.strip_prefix("profile:") {
        if !profile_id.is_empty() {
            return Some(ExecutionContextScope::Profile {
                profile_id: profile_id.to_owned(),
            });
        }
        return None;
    }
    if let Some(hex) = skey.strip_prefix("project:") {
        return ContentDigest::from_hex(hex)
            .ok()
            .map(|project_fingerprint| ExecutionContextScope::Project {
                project_fingerprint,
                label: None,
            });
    }
    if let Some(rest) = skey.strip_prefix("session:") {
        let (sid_str, bid_str) = rest.split_once(":branch:")?;
        let sid: u64 = sid_str.parse().ok()?;
        let bid: u64 = bid_str.parse().ok()?;
        if sid > 0 && bid > 0 {
            return Some(ExecutionContextScope::Session {
                session_id: SessionId::new(sid),
                branch_id: BranchId::new(bid),
            });
        }
    }
    None
}

/// Ensure `dir` has no `..` traversal components, no ancestor or leaf symlinks (`CS-48`),
/// and is an owner-only private (`0700`) directory (`CS-49`).
///
/// Pre-existing directories that are permissive or owned by another user fail closed.
pub(crate) fn ensure_confined_memory_dir(dir: &Path) -> Result<(), SdkError> {
    reject_traversal_and_symlink_ancestors(dir)?;

    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SdkError::CapabilityDenied(format!(
                    "refusing to consolidate into non-directory or symlink `{}`",
                    dir.display()
                )));
            }
            private::check_private(dir).map_err(|error| {
                SdkError::CapabilityDenied(format!(
                    "existing confined memory directory `{}` failed private/owner check: {error}",
                    dir.display()
                ))
            })?;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            private::create_trusted_dir(dir).map_err(|err| {
                SdkError::Internal(format!(
                    "failed to create confined memory directory `{}`: {err}",
                    dir.display()
                ))
            })?;
            private::check_private(dir).map_err(|err| {
                SdkError::CapabilityDenied(format!(
                    "created confined memory directory `{}` failed private/owner check: {err}",
                    dir.display()
                ))
            })?;
            Ok(())
        }
        Err(error) => Err(SdkError::Internal(format!(
            "failed to stat confined memory directory `{}`: {error}",
            dir.display()
        ))),
    }
}

/// Validate `dir` via [`ensure_confined_memory_dir`] and return its canonical path.
pub(crate) fn canonical_confined_memory_dir(dir: &Path) -> Result<PathBuf, SdkError> {
    ensure_confined_memory_dir(dir)?;
    canonicalize(dir).map_err(|error| {
        SdkError::Internal(format!(
            "failed to canonicalize confined memory directory `{}`: {error}",
            dir.display()
        ))
    })
}

/// Atomically write a regular confined markdown file, refusing symlinks fail-closed.
pub(crate) fn write_confined_markdown(path: &Path, bytes: &[u8]) -> Result<(), SdkError> {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(SdkError::CapabilityDenied(format!(
            "refusing to overwrite symlinked memory markdown `{}`",
            path.display()
        )));
    }
    private::replace_file(path, bytes).map_err(|error| {
        SdkError::Internal(format!(
            "failed to atomically write `{}`: {error}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Remove `MEMORY.md` and `learned.md` for `scope_subdir` inside `output_dir`.
///
/// Verifies non-symlink confined directories and regular files, ignores `NotFound`, and fails
/// closed with [`SdkError::CapabilityDenied`] if any directory component or target file is a
/// symlink or fails private ownership checks (`CS-48`, `CS-49`).
pub(crate) fn remove_scope_markdown_files_in_dir(
    output_dir: &Path,
    scope_subdir: &str,
) -> Result<(), SdkError> {
    if scope_subdir.is_empty()
        || scope_subdir == "."
        || scope_subdir == ".."
        || scope_subdir.contains(['/', '\\', '\0'])
    {
        return Err(SdkError::InvalidArgument(format!(
            "invalid memory scope subdirectory `{scope_subdir}`"
        )));
    }

    reject_traversal_and_symlink_ancestors(output_dir)?;

    match std::fs::symlink_metadata(output_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SdkError::CapabilityDenied(format!(
                    "refusing to clean non-directory or symlink memory output_dir `{}`",
                    output_dir.display()
                )));
            }
            private::check_private(output_dir).map_err(|error| {
                SdkError::CapabilityDenied(format!(
                    "memory output_dir `{}` failed private/owner check: {error}",
                    output_dir.display()
                ))
            })?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(SdkError::Internal(format!(
                "failed to stat memory output_dir `{}`: {error}",
                output_dir.display()
            )));
        }
    }

    let scope_dir = output_dir.join(scope_subdir);
    match std::fs::symlink_metadata(&scope_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SdkError::CapabilityDenied(format!(
                    "refusing to clean symlinked or non-directory scope dir `{}`",
                    scope_dir.display()
                )));
            }
            private::check_private(&scope_dir).map_err(|error| {
                SdkError::CapabilityDenied(format!(
                    "scope memory directory `{}` failed private/owner check: {error}",
                    scope_dir.display()
                ))
            })?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(SdkError::Internal(format!(
                "failed to stat scope memory directory `{}`: {error}",
                scope_dir.display()
            )));
        }
    }

    for filename in [MEMORY_MD_FILENAME, LEARNED_MD_FILENAME] {
        let file_path = scope_dir.join(filename);
        match std::fs::symlink_metadata(&file_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refusing to delete symlinked memory markdown `{}`",
                        file_path.display()
                    )));
                }
                if !meta.is_file() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refusing to delete non-regular memory markdown `{}`",
                        file_path.display()
                    )));
                }
                match std::fs::remove_file(&file_path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(SdkError::Internal(format!(
                            "failed to remove memory markdown `{}`: {error}",
                            file_path.display()
                        )));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SdkError::Internal(format!(
                    "failed to stat memory markdown `{}`: {error}",
                    file_path.display()
                )));
            }
        }
    }

    Ok(())
}

fn reject_traversal_and_symlink_ancestors(dir: &Path) -> Result<(), SdkError> {
    if dir.as_os_str().is_empty() {
        return Err(SdkError::InvalidArgument(
            "confined memory output_dir must not be empty".to_owned(),
        ));
    }

    let mut prefix = PathBuf::new();
    for component in dir.components() {
        if matches!(component, Component::ParentDir) {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing parent traversal in confined memory directory `{}`",
                dir.display()
            )));
        }
        prefix.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(prefix.to_str(), Some("/tmp" | "/var" | "/etc")) {
            continue;
        }
        match std::fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refusing to traverse symlinked ancestor `{}` for confined memory directory `{}`",
                        prefix.display(),
                        dir.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "confined memory directory component `{}` is not a directory",
                        prefix.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SdkError::Internal(format!(
                    "failed to inspect ancestor `{}`: {error}",
                    prefix.display()
                )));
            }
        }
    }

    Ok(())
}
