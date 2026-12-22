//! Private paths and permissions of the SQLite database files.

use std::{
    path::Path,
    sync::{Mutex, PoisonError},
};

use oms_sdk::SdkError;

pub(crate) fn prepare_private_sqlite_path(path: &Path) -> Result<(), SdkError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(SdkError::CapabilityDenied(format!(
                "refusing to open symlinked SQLite database `{}`",
                path.display()
            )));
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let existed = match std::fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SdkError::CapabilityDenied(format!(
                            "refusing SQLite database inside symlinked directory `{}`",
                            parent.display()
                        )));
                    }
                    true
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir_all(parent).map_err(|err| {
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

            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let canon = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                let is_shared_dir =
                    matches!(canon.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/dev/shm"))
                        || std::env::var_os("HOME")
                            .is_some_and(|home| Path::new(&home) == canon.as_path());

                let owned_by_self = std::fs::metadata("/proc/self")
                    .ok()
                    .zip(std::fs::metadata(parent).ok())
                    .is_some_and(|(self_meta, dir_meta)| self_meta.uid() == dir_meta.uid());

                if (!existed || owned_by_self) && !is_shared_dir {
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .map_err(|error| {
                            SdkError::Internal(format!(
                                "failed to set 0o700 on SQLite parent directory `{}`: {error}",
                                parent.display()
                            ))
                        })?;
                }
            }
        }
    }

    create_private_sqlite_file(path)
}

/// Held while [`create_private_sqlite_file`] has a database file open. Closing any descriptor of a
/// file drops all POSIX locks that the process holds on it, including those of a SQLite connection
/// that another thread opened in the meantime.
static CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Create a missing database file with mode `0o600` before SQLite opens it. SQLite itself would
/// create it with the umask permissions, and another user could open it before the later chmod.
fn create_private_sqlite_file(path: &Path) -> Result<(), SdkError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // Close the file here, before the guard is released.
    let created = options.open(path).map(drop);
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
            |error| {
                SdkError::Internal(format!(
                    "failed to set 0o600 on SQLite database `{}`: {error}",
                    path.display()
                ))
            },
        )?;
        // Best-effort restrict WAL/SHM sidecar files if SQLite created them.
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = Path::new(&sidecar);
            if let Ok(meta) = std::fs::symlink_metadata(sidecar_path) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best effort: SQLite may remove a sidecar between the stat and the chmod"
                    )]
                    let _ = std::fs::set_permissions(
                        sidecar_path,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
