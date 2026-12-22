//! Safe, atomic filesystem and timestamp helpers (`#![forbid(unsafe_code)]`).

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::error::StoreError;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Current wall-clock timestamp in whole Unix seconds.
pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Current wall-clock timestamp in Unix milliseconds.
pub(crate) fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Ensure directory exists with restricted permissions (`0o700`), rejecting symlinks at `dir`.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), StoreError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(StoreError::Io {
                context: format!("refusing symlink directory '{}'", dir.display()),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "directory must not be a symlink",
                ),
            });
        }
        if !meta.is_dir() {
            return Err(StoreError::Io {
                context: format!("expected directory at '{}'", dir.display()),
                source: std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "path exists and is not a directory",
                ),
            });
        }
        return Ok(());
    }

    fs::create_dir_all(dir)
        .map_err(|error| StoreError::io(format!("create directory '{}'", dir.display()), error))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|error| StoreError::io(format!("chmod 0o700 '{}'", dir.display()), error))?;
    Ok(())
}

/// Atomically write `bytes` to `target_path` via a sibling temporary file (`0o600` or `mode`),
/// `fsync` of the file, atomic `rename`, and `fsync` of the parent directory.
pub(crate) fn atomic_write_file(
    target_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), StoreError> {
    let parent = target_path.parent().ok_or_else(|| {
        StoreError::io(
            format!(
                "atomic write target '{}' has no parent",
                target_path.display()
            ),
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent directory"),
        )
    })?;
    ensure_private_dir(parent)?;

    let file_name = target_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".tmp-{file_name}-{pid}-{seq}"));

    let write_result = (|| -> Result<(), StoreError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)
            .map_err(|error| {
                StoreError::io(format!("create temp '{}'", tmp_path.display()), error)
            })?;
        file.write_all(bytes).map_err(|error| {
            StoreError::io(format!("write temp '{}'", tmp_path.display()), error)
        })?;
        file.sync_all().map_err(|error| {
            StoreError::io(format!("fsync temp '{}'", tmp_path.display()), error)
        })?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)).map_err(|error| {
            StoreError::io(format!("chmod temp '{}'", tmp_path.display()), error)
        })?;
        drop(file);

        fs::rename(&tmp_path, target_path).map_err(|error| {
            StoreError::io(
                format!(
                    "atomic rename '{}' -> '{}'",
                    tmp_path.display(),
                    target_path.display()
                ),
                error,
            )
        })?;

        sync_dir(parent)?;
        Ok(())
    })();

    if write_result.is_err() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temp file cleanup; the original write error is returned"
        )]
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Fsync a directory entry table so renames/unlinks inside it are crash-durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    let dir_file = File::open(dir).map_err(|error| {
        StoreError::io(format!("open dir for fsync '{}'", dir.display()), error)
    })?;
    dir_file
        .sync_all()
        .map_err(|error| StoreError::io(format!("fsync dir '{}'", dir.display()), error))?;
    Ok(())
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
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "symlink forbidden in staged tree",
                    ),
                });
            }
            if meta.is_dir() {
                dirs.push(path);
            } else if meta.is_file() {
                let file = File::open(&path)
                    .map_err(|error| StoreError::io(format!("open '{}'", path.display()), error))?;
                file.sync_all().map_err(|error| {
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

/// Mark all files and subdirectories beneath `root` read-only (`0o500` exec files & subdirs,
/// `0o400` non-exec files). When `include_root` is `false`, `root` itself stays writable (`0o700`)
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
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "symlink forbidden in generation tree",
                    ),
                });
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let exec = (meta.permissions().mode() & 0o111) != 0;
                let mode = if exec { 0o500 } else { 0o400 };
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).map_err(|error| {
                    StoreError::io(format!("chmod readonly '{}'", path.display()), error)
                })?;
            }
        }
    }

    for dir in dirs_postorder.into_iter().rev() {
        if !include_root && dir == root {
            continue;
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).map_err(|error| {
            StoreError::io(format!("chmod dir 0o500 '{}'", dir.display()), error)
        })?;
    }
    Ok(())
}

/// Make directories writable (`0o700`) top-down before removing a temporary or GC'd tree.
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
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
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
                                let _ =
                                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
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
