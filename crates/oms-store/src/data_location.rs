//! Where the OMS programs keep their data by default, and which of them share a grant store.

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

use crate::error::StoreError;

/// File name of the grant store.
pub(crate) const GRANT_STORE_FILENAME: &str = "grants.sqlite";

/// Directory below the data home that holds the grant store of all programs.
pub(crate) const SHARED_DIR_NAME: &str = "oms";

/// Default data directories of the programs. Each one had its own grant store before the shared
/// one existed.
pub(crate) const PROGRAM_DIR_NAMES: [&str; 2] = ["oms-v2", "oms-next"];

/// Default data directory `dir_name` of a program: `$XDG_DATA_HOME/<dir_name>`, or
/// `~/.local/share/<dir_name>`.
///
/// Fails if neither variable holds an absolute path. A fixed name in the temporary directory
/// would let another local user create the directory first.
pub fn default_data_dir(dir_name: &str) -> Result<PathBuf, StoreError> {
    data_home()
        .map(|home| home.join(dir_name))
        .ok_or(StoreError::DataHomeUnknown)
}

/// The data home, if `data_dir` is a default data directory whose program uses the shared grant
/// store. Any other directory has its own grant store.
pub(crate) fn shared_data_home(data_dir: &Path) -> Option<PathBuf> {
    data_home().filter(|home| uses_shared_store(data_dir, home))
}

fn data_home() -> Option<PathBuf> {
    data_home_from(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
}

fn data_home_from(xdg_data_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute = |raw: OsString| Some(PathBuf::from(raw)).filter(|path| path.is_absolute());
    xdg_data_home.and_then(absolute).or_else(|| {
        home.and_then(absolute)
            .map(|dir| dir.join(".local").join("share"))
    })
}

fn uses_shared_store(data_dir: &Path, data_home: &Path) -> bool {
    PROGRAM_DIR_NAMES
        .iter()
        .chain([&SHARED_DIR_NAME])
        .any(|name| is_same_dir(data_dir, &data_home.join(name)))
}

fn is_same_dir(left: &Path, right: &Path) -> bool {
    left == right
        || matches!(
            (fs::canonicalize(left), fs::canonicalize(right)),
            (Ok(real_left), Ok(real_right)) if real_left == real_right
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_home_needs_an_absolute_path() {
        let os = |raw: &str| Some(OsString::from(raw));
        assert_eq!(
            data_home_from(os("/xdg"), os("/home/user")),
            Some(PathBuf::from("/xdg"))
        );
        for ignored in [None, os(""), os("relative")] {
            assert_eq!(
                data_home_from(ignored, os("/home/user")),
                Some(PathBuf::from("/home/user/.local/share"))
            );
        }
        assert_eq!(data_home_from(None, None), None);
        assert_eq!(data_home_from(os("relative"), os("")), None);
    }

    #[test]
    fn only_default_data_directories_share_a_grant_store() {
        let home = Path::new("/nonexistent/share");
        assert!(uses_shared_store(&home.join("oms-v2"), home));
        assert!(uses_shared_store(&home.join("oms-next"), home));
        assert!(uses_shared_store(&home.join("oms"), home));
        assert!(!uses_shared_store(&home.join("other"), home));
        assert!(!uses_shared_store(Path::new("/tmp/data"), home));
    }
}
