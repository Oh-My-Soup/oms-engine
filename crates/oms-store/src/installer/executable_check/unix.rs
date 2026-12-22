//! Unix marks executables with a permission bit.

use std::{fs::Metadata, io, os::unix::fs::PermissionsExt, path::Path};

use oms_contracts::TargetTriple;

const EXECUTABLE_BY_OWNER: u32 = 0o100;

#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as on Windows, where the file is read"
)]
pub(in super::super) fn is_executable(
    _path: &Path,
    meta: &Metadata,
    _target: &TargetTriple,
) -> io::Result<bool> {
    Ok(meta.permissions().mode() & EXECUTABLE_BY_OWNER != 0)
}
