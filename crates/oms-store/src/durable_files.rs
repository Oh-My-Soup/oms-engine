//! Atomic, crash-durable file writes and private directory trees (`#![forbid(unsafe_code)]`).

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::{
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};

use oms_platform_user::{private, sync_directory};

pub(crate) use self::system::make_dir_readonly;
#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;
use crate::error::StoreError;

/// Ensure that `dir` exists, rejecting symlinks at `dir`. A new one belongs to this user alone
/// (mode `0o700` on Unix).
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), StoreError> {
    private::create_dir_all(dir)
        .map_err(|error| StoreError::io(format!("create directory '{}'", dir.display()), error))
}

/// Create `dir` for this user alone, or check that an existing one can be trusted.
///
/// Grants, activation pointers and update metadata are read back as decisions of this user, so
/// nobody else may be able to change them.
pub(crate) fn ensure_trusted_dir(dir: &Path) -> Result<(), StoreError> {
    private::create_trusted_dir(dir).map_err(|error| distrust(dir, error))
}

/// Refuse a file or directory that another user owns or can change.
pub(crate) fn check_trusted(path: &Path) -> Result<(), StoreError> {
    private::check_owner_only(path).map_err(|error| distrust(path, error))
}

/// Say what the user can do if the owner or the access rules of `path` were refused.
fn distrust(path: &Path, error: io::Error) -> StoreError {
    // An error of the system itself, such as a missing right to create `path`, has a code.
    let is_refusal = error.kind() == ErrorKind::PermissionDenied && error.raw_os_error().is_none();
    let error = if !is_refusal {
        error
    } else if private::is_owned_by_user(path).unwrap_or(false) {
        let repair = system::repair_command(path);
        io::Error::new(
            error.kind(),
            format!("{error}; to keep others out, run: {repair}"),
        )
    } else {
        io::Error::new(
            error.kind(),
            format!("{error}; choose a directory of your own"),
        )
    };
    StoreError::io(format!("refusing to trust '{}'", path.display()), error)
}

/// Atomically write `bytes` to `target_path`, so that only this user can read them and they
/// survive a crash. A missing parent directory is created.
pub(crate) fn atomic_write_file(target_path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if let Some(parent) = target_path.parent() {
        ensure_private_dir(parent)?;
    }
    private::replace_file(target_path, bytes)
        .map_err(|error| StoreError::io(format!("write '{}'", target_path.display()), error))
}

/// Make renames and new entries in `dir` survive a crash.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    sync_directory(dir)
        .map_err(|error| StoreError::io(format!("fsync dir '{}'", dir.display()), error))
}

/// Recursively fsync all regular files and directories beneath `root`.
pub(crate) fn sync_tree(root: &Path) -> Result<(), StoreError> {
    let mut dirs = vec![root.to_path_buf()];
    let mut visited_dirs = Vec::new();
    while let Some(dir) = dirs.pop() {
        visited_dirs.push(dir.clone());
        let entries = fs::read_dir(&dir)
            .map_err(|error| StoreError::io(format!("read_dir '{}'", dir.display()), error))?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                StoreError::io(format!("read_dir entry '{}'", dir.display()), error)
            })?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|error| StoreError::io(format!("lstat '{}'", path.display()), error))?;
            if meta.file_type().is_symlink() {
                return Err(StoreError::Io {
                    context: format!("unexpected symlink inside staged tree '{}'", path.display()),
                    source: io::Error::new(
                        ErrorKind::InvalidInput,
                        "symlink forbidden in staged tree",
                    ),
                });
            }
            if meta.is_dir() {
                dirs.push(path);
            } else if meta.is_file() {
                system::sync_file(&path).map_err(|error| {
                    StoreError::io(format!("fsync '{}'", path.display()), error)
                })?;
            }
        }
    }
    for dir in visited_dirs.into_iter().rev() {
        sync_dir(&dir)?;
    }
    Ok(())
}

/// Mark all files and subdirectories beneath `root` read-only (on Unix `0o500` exec files &
/// subdirs, `0o400` non-exec files; on Windows the read-only attribute of files). When `include_root` is `false`, `root` itself stays writable (`0o700`)
/// so Linux `rename(2)` across parent directories (`staging/` -> `generations/`) can update `..`,
/// after which the caller sets `0o500` on the published generation directory.
pub(crate) fn make_tree_readonly(root: &Path, include_root: bool) -> Result<(), StoreError> {
    let mut stack = vec![root.to_path_buf()];
    let mut dirs_postorder: Vec<PathBuf> = Vec::new();

    while let Some(dir) = stack.pop() {
        dirs_postorder.push(dir.clone());
        let entries = fs::read_dir(&dir)
            .map_err(|error| StoreError::io(format!("read_dir '{}'", dir.display()), error))?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                StoreError::io(format!("read_dir entry '{}'", dir.display()), error)
            })?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|error| StoreError::io(format!("lstat '{}'", path.display()), error))?;
            if meta.file_type().is_symlink() {
                return Err(StoreError::Io {
                    context: format!("unexpected symlink '{}'", path.display()),
                    source: io::Error::new(
                        ErrorKind::InvalidInput,
                        "symlink forbidden in generation tree",
                    ),
                });
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                system::make_file_readonly(&path, &meta).map_err(|error| {
                    StoreError::io(format!("chmod readonly '{}'", path.display()), error)
                })?;
            }
        }
    }

    for dir in dirs_postorder.into_iter().rev() {
        if !include_root && dir == root {
            continue;
        }
        make_dir_readonly(&dir).map_err(|error| {
            StoreError::io(format!("chmod dir 0o500 '{}'", dir.display()), error)
        })?;
    }
    Ok(())
}

/// Make directories and files writable top-down before removing a temporary or GC'd tree.
pub(crate) fn remove_tree_best_effort(root: &Path) -> Result<(), StoreError> {
    if !root.exists() {
        return Ok(());
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort chmod; remove_dir_all below reports a tree it cannot remove"
                )]
                let _ = system::make_dir_removable(&dir);
                if let Ok(entries) = fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if let Ok(entry_meta) = fs::symlink_metadata(&path) {
                            if entry_meta.is_dir() && !entry_meta.file_type().is_symlink() {
                                stack.push(path);
                            } else if entry_meta.is_file() {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "best-effort chmod; remove_dir_all below reports a tree it cannot remove"
                                )]
                                let _ = system::make_file_removable(&path);
                            }
                        }
                    }
                }
            }
        }
    }
    fs::remove_dir_all(root).map_err(|error| {
        StoreError::io(format!("remove directory tree '{}'", root.display()), error)
    })
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn a_refused_directory_is_trusted_after_the_suggested_repair() {
        let root = TempDir::new().unwrap();
        let dir = root.path().join("data");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();

        let error = ensure_trusted_dir(&dir).unwrap_err().to_string();
        let (_, repair) = error.split_once("run: ").expect(&error);
        let status = std::process::Command::new("sh")
            .args(["-c", repair])
            .status()
            .unwrap();
        assert!(status.success(), "{repair}");
        ensure_trusted_dir(&dir).unwrap();
    }
}
