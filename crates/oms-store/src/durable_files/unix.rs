//! Read-only trees are made with file modes.

use std::{
    fs::{self, File, Metadata, Permissions},
    io,
    os::unix::fs::PermissionsExt,
    path::Path,
};

/// Command that takes away the write permission of others. The path is quoted for a shell.
pub(super) fn repair_command(path: &Path) -> String {
    let quoted = path.display().to_string().replace('\'', r"'\''");
    format!("chmod go-w '{quoted}'")
}

/// Flush a file of a staged tree to the disk.
pub(super) fn sync_file(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// `0o500` for an executable file, `0o400` for another one.
pub(super) fn make_file_readonly(path: &Path, meta: &Metadata) -> io::Result<()> {
    let is_executable = meta.permissions().mode() & 0o111 != 0;
    set_mode(path, if is_executable { 0o500 } else { 0o400 })
}

pub(crate) fn make_dir_readonly(dir: &Path) -> io::Result<()> {
    set_mode(dir, 0o500)
}

pub(super) fn make_file_removable(path: &Path) -> io::Result<()> {
    set_mode(path, 0o600)
}

pub(super) fn make_dir_removable(dir: &Path) -> io::Result<()> {
    set_mode(dir, 0o700)
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(mode))
}
