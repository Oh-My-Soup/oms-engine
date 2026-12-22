//! Windows has a read-only attribute for files, but no read-only directories.

use std::{
    fs::{self, Metadata, OpenOptions},
    io,
    path::Path,
};

use oms_platform_user::user_name;

/// Commands that leave only the user and the system account in the access rules. The first one
/// removes rules that were set on `path` itself, the second one those of the parent directory.
/// They work in `cmd` and in PowerShell.
pub(super) fn repair_command(path: &Path) -> String {
    let user = user_name().unwrap_or_else(|| "<your user name>".to_owned());
    // Files and directories in it get the same rules.
    let inheritance = if path.is_dir() { "(OI)(CI)" } else { "" };
    let path = path.display();
    format!(
        "icacls \"{path}\" /reset   and then   icacls \"{path}\" /inheritance:r /grant:r \"{user}:{inheritance}F\" \"*S-1-5-18:{inheritance}F\""
    )
}

/// Flush a file of a staged tree to the disk, which needs write access.
pub(super) fn sync_file(path: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?.sync_all()
}

pub(super) fn make_file_readonly(path: &Path, meta: &Metadata) -> io::Result<()> {
    set_readonly(path, meta, true)
}

/// Nothing to do: the read-only attribute of a directory protects nothing. The integrity check
/// finds files that were added, changed or removed.
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as on Unix, where the mode can fail to change"
)]
pub(crate) fn make_dir_readonly(_dir: &Path) -> io::Result<()> {
    Ok(())
}

pub(super) fn make_file_removable(path: &Path) -> io::Result<()> {
    set_readonly(path, &fs::symlink_metadata(path)?, false)
}

/// Nothing to do: only files are made read-only.
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as on Unix, where the mode can fail to change"
)]
pub(super) fn make_dir_removable(_dir: &Path) -> io::Result<()> {
    Ok(())
}

fn set_readonly(path: &Path, meta: &Metadata, is_readonly: bool) -> io::Result<()> {
    let mut permissions = meta.permissions();
    permissions.set_readonly(is_readonly);
    fs::set_permissions(path, permissions)
}
