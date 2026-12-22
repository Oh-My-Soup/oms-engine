//! Windows has no permission bit for executables, so the file header decides.

use std::{
    fs::{File, Metadata},
    io::{self, Read},
    path::Path,
};

use oms_contracts::TargetTriple;

use crate::trust::check_native_executable;

/// Enough for the PE header, which a linker puts behind a DOS stub of a few hundred bytes.
const HEADER_BYTES: u64 = 4096;

pub(in super::super) fn is_executable(
    path: &Path,
    _meta: &Metadata,
    target: &TargetTriple,
) -> io::Result<bool> {
    let mut header = Vec::new();
    File::open(path)?
        .take(HEADER_BYTES)
        .read_to_end(&mut header)?;
    Ok(check_native_executable(&header, target).is_ok())
}
