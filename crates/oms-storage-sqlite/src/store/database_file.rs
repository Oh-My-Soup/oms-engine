//! Private paths and permissions of the SQLite database files.

use std::{
    path::{Component, Path, PathBuf},
    sync::{Mutex, PoisonError},
};

use oms_platform_user::{canonicalize, home_dir, private};
use oms_sdk::SdkError;

const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

pub(crate) fn prepare_private_sqlite_path(path: &Path) -> Result<PathBuf, SdkError> {
    let file_name = path.file_name().ok_or_else(|| {
        SdkError::InvalidArgument(format!("invalid SQLite database path `{}`", path.display()))
    })?;

    reject_sqlite_file_or_sidecar_symlinks(path)?;

    let (parent, has_explicit_parent) = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => (dir, true),
        _ => (Path::new("."), false),
    };
    if has_explicit_parent {
        reject_ancestor_symlinks(parent, path)?;
    }

    let existed = match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() && !is_macos_os_root_symlink(parent) {
                return Err(SdkError::CapabilityDenied(format!(
                    "refusing SQLite database inside symlinked directory `{}`",
                    parent.display()
                )));
            }
            if !meta.file_type().is_dir() && !is_macos_os_root_symlink(parent) {
                return Err(SdkError::InvalidArgument(format!(
                    "SQLite parent path `{}` is not a directory",
                    parent.display()
                )));
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            private::create_dir_all(parent).map_err(|err| {
                SdkError::Internal(format!(
                    "failed to create parent directory `{}`: {err}",
                    parent.display()
                ))
            })?;
            false
        }
        Err(error) => {
            return Err(SdkError::Internal(format!(
                "failed to stat parent directory `{}`: {error}",
                parent.display()
            )));
        }
    };

    if has_explicit_parent && existed && !is_shared_dir(parent) {
        restrict_own_dir(parent)?;
    }

    // Canonicalize the verified non-symlink parent directory so OS root symlinks on macOS
    // (`/tmp -> /private/tmp`, `/var -> /private/var`) are resolved before opening the leaf
    // with `SQLITE_OPEN_NOFOLLOW`.
    let canonical_parent = canonicalize(parent).map_err(|error| {
        SdkError::Internal(format!(
            "failed to canonicalize SQLite parent directory `{}`: {error}",
            parent.display()
        ))
    })?;
    let canonical_path = canonical_parent.join(file_name);
    reject_sqlite_file_or_sidecar_symlinks(&canonical_path)?;
    create_private_sqlite_file(&canonical_path)?;
    Ok(canonical_path)
}

fn is_macos_os_root_symlink(path: &Path) -> bool {
    cfg!(target_os = "macos") && matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
}

fn reject_ancestor_symlinks(dir: &Path, display_path: &Path) -> Result<(), SdkError> {
    let mut prefix = PathBuf::new();
    for component in dir.components() {
        prefix.push(component);
        if matches!(component, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        if is_macos_os_root_symlink(&prefix) {
            continue;
        }
        match std::fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refusing SQLite database `{}` inside symlinked ancestor `{}`",
                        display_path.display(),
                        prefix.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(SdkError::Internal(format!(
                    "failed to stat ancestor directory `{}`: {error}",
                    prefix.display()
                )));
            }
        }
    }
    Ok(())
}

fn reject_sqlite_file_or_sidecar_symlinks(path: &Path) -> Result<(), SdkError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing to open symlinked SQLite database `{}`",
                path.display()
            )));
        }
    }
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if let Ok(meta) = std::fs::symlink_metadata(sidecar_path) {
            if meta.file_type().is_symlink() {
                return Err(SdkError::CapabilityDenied(format!(
                    "refusing to open SQLite database with symlinked sidecar `{}`",
                    sidecar_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Whether other programs also use this directory, so that its permissions must stay.
fn is_shared_dir(dir: &Path) -> bool {
    const SHARED_DIRS: [&str; 6] = [
        "/",
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        // `/tmp` and `/var` are symlinks on macOS.
        "/private/tmp",
        "/private/var/tmp",
    ];
    let resolved = canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    resolved
        .to_str()
        .is_some_and(|path| SHARED_DIRS.contains(&path))
        || home_dir().is_some_and(|home| home == resolved)
}

/// Close an existing directory of this user to everyone else.
///
/// Windows would also change the files in it, which can belong to other programs. There only the
/// database files are restricted.
fn restrict_own_dir(dir: &Path) -> Result<(), SdkError> {
    if cfg!(windows) || !private::is_owned_by_user(dir).unwrap_or(false) {
        return Ok(());
    }
    private::restrict_existing(dir).map_err(|error| {
        SdkError::Internal(format!(
            "failed to set 0o700 on SQLite parent directory `{}`: {error}",
            dir.display()
        ))
    })
}

/// Held while [`create_private_sqlite_file`] has a database file open. Closing any descriptor of a
/// file drops all POSIX locks that the process holds on it, including those of a SQLite connection
/// that another thread opened in the meantime.
static CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Create a missing database file for this user alone before SQLite opens it. SQLite itself would
/// create it with the default permissions, and another user could open it before the later chmod.
fn create_private_sqlite_file(path: &Path) -> Result<(), SdkError> {
    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // Close the file here, before the guard is released.
    let created = private::create_new_file(path).map(drop);
    match created {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(SdkError::Internal(format!(
            "failed to create SQLite database `{}`: {error}",
            path.display()
        ))),
    }
}

pub(crate) fn harden_sqlite_db_files(path: &Path) -> Result<(), SdkError> {
    private::restrict_existing(path).map_err(|error| {
        SdkError::Internal(format!(
            "failed to set 0o600 on SQLite database `{}`: {error}",
            path.display()
        ))
    })?;
    // Best-effort restrict WAL/SHM/journal sidecar files if SQLite created them.
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if std::fs::symlink_metadata(sidecar_path).is_ok_and(|meta| meta.is_file()) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best effort: SQLite may remove a sidecar between the stat and the chmod"
            )]
            let _ = private::restrict_existing(sidecar_path);
        }
    }
    Ok(())
}
