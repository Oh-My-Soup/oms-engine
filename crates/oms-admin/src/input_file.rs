//! Reads the files that are named on the command line.

use std::{fs, path::Path};

use crate::AdminResult;

/// Read the text file that the command line option `flag` names.
pub(crate) fn read_text(flag: &str, path: &Path) -> AdminResult<String> {
    fs::read_to_string(path)
        .map_err(|error| format!("failed to read {flag} `{}`: {error}", path.display()))
}

/// Read the file that the command line option `flag` names.
pub(crate) fn read_bytes(flag: &str, path: &Path) -> AdminResult<Vec<u8>> {
    fs::read(path).map_err(|error| format!("failed to read {flag} `{}`: {error}", path.display()))
}
