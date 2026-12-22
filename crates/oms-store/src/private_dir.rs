//! Owner and permission checks for the directories and files that hold trusted host state.

use std::{
    fs::{self, Metadata},
    io::{Error, ErrorKind},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

use crate::{durable_files::ensure_private_dir, error::StoreError};

const WRITABLE_BY_GROUP: u32 = 0o020;

const WRITABLE_BY_OTHERS: u32 = 0o002;

/// Create `dir` with mode `0o700`, or check that an existing one can be trusted.
///
/// Grants, activation pointers and update metadata are read back as decisions of this user. An
/// existing directory must therefore belong to this user and must not be writable by everyone.
/// Write permission for the group, which some systems give by default, is removed.
pub(crate) fn ensure_trusted_dir(dir: &Path) -> Result<(), StoreError> {
    ensure_private_dir(dir)?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|error| StoreError::io(format!("lstat '{}'", dir.display()), error))?;
    check_trusted(dir, &meta)?;
    let mode = meta.permissions().mode();
    if mode & WRITABLE_BY_GROUP != 0 {
        let narrowed = mode & 0o7777 & !WRITABLE_BY_GROUP;
        fs::set_permissions(dir, fs::Permissions::from_mode(narrowed)).map_err(|error| {
            StoreError::io(
                format!("remove group write permission from '{}'", dir.display()),
                error,
            )
        })?;
    }
    Ok(())
}

/// Refuse a file or directory that belongs to another user or that everyone can write.
pub(crate) fn check_trusted(path: &Path, meta: &Metadata) -> Result<(), StoreError> {
    let own_uid = fs::metadata("/proc/self")
        .map_err(|error| StoreError::io("read the user ID of this process", error))?
        .uid();
    check_owner_and_mode(path, meta.uid(), own_uid, meta.permissions().mode())
}

fn check_owner_and_mode(
    path: &Path,
    owner_uid: u32,
    own_uid: u32,
    mode: u32,
) -> Result<(), StoreError> {
    let problem = if owner_uid != own_uid {
        format!("it belongs to user {owner_uid}, not to user {own_uid}")
    } else if mode & WRITABLE_BY_OTHERS != 0 {
        "every user can write to it".to_owned()
    } else {
        return Ok(());
    };
    Err(StoreError::io(
        format!("refusing to trust '{}'", path.display()),
        Error::new(ErrorKind::PermissionDenied, problem),
    ))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn foreign_or_world_writable_directories_are_refused() {
        let path = Path::new("/data");
        assert!(check_owner_and_mode(path, 1000, 1000, 0o40700).is_ok());
        assert!(check_owner_and_mode(path, 1000, 1000, 0o40755).is_ok());
        assert!(check_owner_and_mode(path, 1001, 1000, 0o40700).is_err());
        assert!(check_owner_and_mode(path, 1000, 1000, 0o40707).is_err());

        let root = TempDir::new().unwrap();
        let open_dir = root.path().join("open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let error = ensure_trusted_dir(&open_dir).unwrap_err().to_string();
        assert!(error.contains("every user can write to it"), "{error}");
    }

    #[test]
    fn group_write_permission_is_removed_and_the_rest_is_kept() {
        let root = TempDir::new().unwrap();
        let dir = root.path().join("data");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
        ensure_trusted_dir(&dir).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}
