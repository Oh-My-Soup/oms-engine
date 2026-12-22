//! Windows file names are 16-bit units.

use std::{ffi::OsStr, os::windows::ffi::OsStrExt};

pub(super) fn name_bytes(name: &OsStr) -> impl Iterator<Item = u8> + '_ {
    name.encode_wide().flat_map(u16::to_le_bytes)
}
