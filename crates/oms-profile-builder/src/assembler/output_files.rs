//! Directory and file output that rejects symlinks.

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use oms_platform_user::canonicalize;

use crate::{error::ProfileBuildError, spec::ProfileTransport};

/// Strip trailing path separators and `.` segments so `fs::symlink_metadata` /
/// `ConfinedRoot::open` inspects the entry itself rather than dereferencing a symlinked directory
/// via POSIX §4.13 trailing-slash semantics (`<symlink>/` or `<symlink>/.`).
pub(crate) fn strip_trailing_separators(path: &Path) -> PathBuf {
    path.components().collect()
}

pub(super) fn canonicalize_rejecting_symlink(path: &Path) -> Result<PathBuf, ProfileBuildError> {
    let inspect_path = strip_trailing_separators(path);
    let meta =
        fs::symlink_metadata(&inspect_path).map_err(|error| ProfileBuildError::io(path, error))?;
    if meta.file_type().is_symlink() || fs::read_link(&inspect_path).is_ok() {
        return Err(ProfileBuildError::SymlinkRejected {
            path: path.to_path_buf(),
        });
    }
    // Cargo and build scripts do not all understand the `\\?\` prefix of Windows.
    canonicalize(&inspect_path).map_err(|error| ProfileBuildError::io(path, error))
}

pub(super) fn ensure_dir_not_symlink(dir: &Path) -> Result<(), ProfileBuildError> {
    let inspect_dir = strip_trailing_separators(dir);
    match fs::symlink_metadata(&inspect_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || fs::read_link(&inspect_dir).is_ok() {
                return Err(ProfileBuildError::SymlinkRejected {
                    path: dir.to_path_buf(),
                });
            }
            if !meta.is_dir() {
                return Err(ProfileBuildError::Io {
                    path: dir.to_path_buf(),
                    reason: "destination path exists and is not a directory".to_owned(),
                });
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&inspect_dir).map_err(|err| ProfileBuildError::io(dir, err))
        }
        Err(error) => Err(ProfileBuildError::io(dir, error)),
    }
}

pub(super) fn write_file_rejecting_symlink(
    path: &Path,
    bytes: &[u8],
) -> Result<(), ProfileBuildError> {
    let inspect_path = strip_trailing_separators(path);
    match fs::symlink_metadata(&inspect_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || fs::read_link(&inspect_path).is_ok() {
                return Err(ProfileBuildError::SymlinkRejected {
                    path: path.to_path_buf(),
                });
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(ProfileBuildError::io(path, error)),
    }
    fs::write(&inspect_path, bytes).map_err(|error| ProfileBuildError::io(path, error))
}

pub(super) fn write_readonly_artifact_rejecting_symlink(
    path: &Path,
    bytes: &[u8],
    transport: ProfileTransport,
) -> Result<(), ProfileBuildError> {
    let inspect_path = strip_trailing_separators(path);
    match fs::symlink_metadata(&inspect_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || fs::read_link(&inspect_path).is_ok() {
                return Err(ProfileBuildError::SymlinkRejected {
                    path: path.to_path_buf(),
                });
            }
            // Unlink existing read-only file so re-assembling into the same `output_dir` is idempotent.
            fs::remove_file(&inspect_path).map_err(|error| ProfileBuildError::io(path, error))?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(ProfileBuildError::io(path, error)),
    }

    fs::write(&inspect_path, bytes).map_err(|error| ProfileBuildError::io(path, error))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match transport {
            ProfileTransport::ConfinedNative => 0o555,
            ProfileTransport::ConfinedComponent | ProfileTransport::TrustedStatic => 0o444,
        };
        let perms = fs::Permissions::from_mode(mode);
        fs::set_permissions(&inspect_path, perms)
            .map_err(|error| ProfileBuildError::io(path, error))?;
    }

    #[cfg(not(unix))]
    {
        let _ = transport;
        let mut perms = fs::metadata(&inspect_path)
            .map_err(|error| ProfileBuildError::io(path, error))?
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(&inspect_path, perms)
            .map_err(|error| ProfileBuildError::io(path, error))?;
    }

    Ok(())
}
