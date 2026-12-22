//! Writes files that other users must not read or redirect, such as signing keys.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::AdminResult;

/// Atomically write `content` to `path` with the exact Unix permissions `mode`.
///
/// A missing parent directory is created. The write is refused if `path` or its parent directory
/// is a symlink. If it fails, the old file stays and no temp file is left behind.
pub fn write_file_atomic_mode(path: &Path, content: &[u8], mode: u32) -> AdminResult<()> {
    if path.is_symlink() {
        return Err(format!(
            "refusing to write through symlink `{}`",
            path.display()
        ));
    }

    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write inside symlinked directory `{}`",
                parent.display()
            ));
        }
    } else {
        fs::create_dir_all(parent).map_err(|error| {
            format!("failed to create directory `{}`: {error}", parent.display())
        })?;
    }

    let file_name = path
        .file_name()
        .ok_or_else(|| format!("invalid target filename `{}`", path.display()))?
        .to_string_lossy();
    let (tmp_file, tmp_path) = create_temp_file(parent, &file_name, mode)?;
    publish_temp_file(tmp_file, &tmp_path, path, content, mode, set_mode)
}

/// Create a new file in `parent` that no other writer uses.
fn create_temp_file(parent: &Path, file_name: &str, mode: u32) -> AdminResult<(File, PathBuf)> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    let mut attempts = 0u32;
    loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let candidate = parent.join(format!(
            ".{file_name}.oms-tmp-{}-{nanos}-{seq}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempts < 16 => {
                attempts += 1;
            }
            Err(error) => {
                return Err(format!(
                    "failed to create atomic temp file `{}`: {error}",
                    candidate.display()
                ));
            }
        }
    }
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Fill the temp file, set its permissions and rename it to `target`. Removes the temp file if
/// any step fails.
fn publish_temp_file(
    mut tmp_file: File,
    tmp_path: &Path,
    target: &Path,
    content: &[u8],
    mode: u32,
    set_permissions: impl FnOnce(&Path, u32) -> io::Result<()>,
) -> AdminResult<()> {
    let write_res = (|| -> AdminResult<()> {
        tmp_file
            .write_all(content)
            .map_err(|error| format!("failed to write `{}`: {error}", tmp_path.display()))?;
        tmp_file
            .sync_all()
            .map_err(|error| format!("failed to fsync `{}`: {error}", tmp_path.display()))?;
        set_permissions(tmp_path, mode).map_err(|error| {
            format!(
                "failed to set mode {:o} on `{}`: {error}",
                mode,
                tmp_path.display()
            )
        })?;
        drop(tmp_file);

        // Re-check target is not a symlink right before atomic rename.
        if target.is_symlink() {
            return Err(format!(
                "refusing to overwrite symlink `{}`",
                target.display()
            ));
        }

        fs::rename(tmp_path, target).map_err(|error| {
            format!(
                "failed to atomically rename `{}` to `{}`: {error}",
                tmp_path.display(),
                target.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temp file cleanup; the write error is returned"
        )]
        let _ = fs::remove_file(tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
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
    fn t1_h4_write_file_atomic_mode_is_atomic_0600_and_rejects_symlinks() {
        let tmp_dir = temp_dir("write-mode");
        let target = tmp_dir.join("secret.key");
        write_file_atomic_mode(&target, b"top-secret-key", 0o600).expect("write secret file");

        assert_eq!(fs::read(&target).unwrap(), b"top-secret-key");
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "secret file must be written with exact mode 0o600"
        );

        // Zero lingering temp files left behind.
        let entries: Vec<_> = fs::read_dir(&tmp_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);

        // Symlink target MUST fail closed without overwriting destination!
        let real_other = tmp_dir.join("victim.txt");
        fs::write(&real_other, b"original").unwrap();
        let sym = tmp_dir.join("sym.key");
        std::os::unix::fs::symlink(&real_other, &sym).unwrap();
        assert!(write_file_atomic_mode(&sym, b"overwritten", 0o600).is_err());
        assert_eq!(fs::read(&real_other).unwrap(), b"original");

        // A symlinked parent directory is refused too.
        let real_dir = tmp_dir.join("real");
        let linked_dir = tmp_dir.join("linked");
        fs::create_dir(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();
        assert!(write_file_atomic_mode(&linked_dir.join("secret.key"), b"key", 0o600).is_err());
        assert_eq!(fs::read_dir(&real_dir).unwrap().count(), 0);

        fs::remove_dir_all(&tmp_dir).unwrap();
    }

    #[test]
    fn failed_permission_change_removes_the_temp_file() {
        let dir = temp_dir("chmod");
        let tmp_path = dir.join(".config.toml.tmp");
        let target = dir.join("config.toml");
        let tmp_file = File::create(&tmp_path).unwrap();
        fs::write(&target, b"old").unwrap();

        let error = publish_temp_file(tmp_file, &tmp_path, &target, b"new", 0o600, |_, _| {
            Err(io::Error::other("chmod not supported"))
        })
        .unwrap_err();

        assert!(error.contains("failed to set mode 600"), "{error}");
        assert!(error.contains("chmod not supported"), "{error}");
        assert!(!tmp_path.exists());
        assert_eq!(fs::read(&target).unwrap(), b"old");
        fs::remove_dir_all(&dir).unwrap();
    }
}
