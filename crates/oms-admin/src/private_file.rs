//! Writes files that other users must not change or redirect, such as signing keys.

use std::{fs, io, path::Path};

use oms_platform_user::{private, replace_public_file};

use crate::AdminResult;

/// Atomically write `content` to `path`, so that only this user can read it.
///
/// A missing parent directory is created. The write is refused if `path` or its parent directory
/// is a symlink. If it fails, the old file stays and no temp file is left behind.
pub fn write_private_file(path: &Path, content: &[u8]) -> AdminResult<()> {
    write_with(path, content, private::replace_file)
}

/// Like [`write_private_file`], but every user can read the file.
pub(crate) fn write_public_file(path: &Path, content: &[u8]) -> AdminResult<()> {
    write_with(path, content, replace_public_file)
}

fn write_with(
    path: &Path,
    content: &[u8],
    replace: fn(&Path, &[u8]) -> io::Result<()>,
) -> AdminResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!("failed to create directory `{}`: {error}", parent.display())
        })?;
    }
    replace(path, content).map_err(|error| format!("failed to write `{}`: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::{
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "oms-admin-file-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_private_file_is_replaced_without_leftovers() {
        let dir = temp_dir("write");
        let target = dir.join("keys/secret.key");
        write_private_file(&target, b"old").unwrap();
        write_private_file(&target, b"top-secret-key").unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"top-secret-key");
        private::check_owner_only(&target).unwrap();
        assert_eq!(fs::read_dir(dir.join("keys")).unwrap().count(), 1);

        // A directory cannot be replaced by a file.
        assert!(write_private_file(&dir.join("keys"), b"key").is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn file_modes_are_exact() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("mode");
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let (secret, public) = (dir.join("secret.key"), dir.join("public.key"));
        write_private_file(&secret, b"key").unwrap();
        write_public_file(&public, b"key").unwrap();
        assert_eq!(mode_of(&secret), 0o600);
        assert_eq!(mode_of(&public), 0o644);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Creating a symlink on Windows needs a privilege that a test runner can lack.
    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"original").unwrap();
        let link = dir.join("link.key");
        symlink(&victim, &link).unwrap();
        assert!(write_private_file(&link, b"overwritten").is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"original");

        let real_dir = dir.join("real");
        let linked_dir = dir.join("linked");
        fs::create_dir(&real_dir).unwrap();
        symlink(&real_dir, &linked_dir).unwrap();
        assert!(write_private_file(&linked_dir.join("secret.key"), b"key").is_err());
        assert_eq!(fs::read_dir(&real_dir).unwrap().count(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }
}
