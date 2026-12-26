//! Unix file names are bytes.

use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

pub(super) fn name_bytes(name: &OsStr) -> impl Iterator<Item = u8> + '_ {
    name.as_bytes().iter().copied()
}
