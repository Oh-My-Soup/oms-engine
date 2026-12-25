//! Where the OMS programs keep their data by default, and which of them share a grant store.

use std::{
    fs,
    path::{Path, PathBuf},
};

use oms_platform_user::data_home;
pub(crate) use oms_platform_user::{PROGRAM_DIR_NAMES, SHARED_DIR_NAME, oms_dir_names};

use crate::error::StoreError;

/// File name of the grant store.
pub(crate) const GRANT_STORE_FILENAME: &str = "grants.sqlite";

/// Default data directory `dir_name` of a program: `$XDG_DATA_HOME/<dir_name>`, or
/// `~/.local/share/<dir_name>`. On Windows `%LOCALAPPDATA%\<dir_name>`.
///
/// Fails if the environment names no absolute path. A fixed name in the temporary directory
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

fn uses_shared_store(data_dir: &Path, data_home: &Path) -> bool {
    oms_dir_names().any(|name| is_same_dir(data_dir, &data_home.join(name)))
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
    fn only_default_data_directories_share_a_grant_store() {
        let home = Path::new("/nonexistent/share");
        assert!(uses_shared_store(&home.join("oms-v2"), home));
        assert!(uses_shared_store(&home.join("oms-next"), home));
        assert!(uses_shared_store(&home.join("oms"), home));
        assert!(!uses_shared_store(&home.join("other"), home));
        assert!(!uses_shared_store(Path::new("/tmp/data"), home));
    }
}
