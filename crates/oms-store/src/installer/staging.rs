//! Removes staging directories that were not published.

use std::path::PathBuf;

use crate::durable_files::remove_tree_best_effort;

/// RAII staging directory cleaner: deletes temporary staging trees on error or panic unless
/// explicitly disarmed after atomic publication into `generations/<digest>/`.
pub(crate) struct StagingGuard {
    dir: PathBuf,
    armed: bool,
}

impl StagingGuard {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "`drop` cannot return an error; a leftover directory stays under `staging/` until a caller runs `gc_staging`"
            )]
            let _ = remove_tree_best_effort(&self.dir);
        }
    }
}
