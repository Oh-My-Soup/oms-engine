//! Names staging directories and removes those that were not published.

use std::path::PathBuf;

use crate::{durable_files::remove_tree_best_effort, error::StoreError};

/// A name for a staging directory that no other process uses. Two containers with a common data
/// directory can have the same process IDs, so the name is random.
pub(crate) fn unique_dir_name(prefix: &str) -> Result<String, StoreError> {
    let random = getrandom::u64()
        .map_err(|error| StoreError::io("name a staging directory", error.into()))?;
    Ok(format!("{prefix}-{random:016x}"))
}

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
                reason = "`drop` cannot return an error; the next install removes a leftover directory"
            )]
            let _ = remove_tree_best_effort(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::installer::test_installs::TestInstalls;

    #[tokio::test]
    async fn an_install_does_not_touch_the_staging_directory_of_another_process() {
        let installs = TestInstalls::new();
        let staging = installs.manager.staging_dir();
        fs::create_dir_all(&staging).unwrap();
        // Another install is running. In its container, its process has the ID of this one.
        let running = fs::File::create(staging.with_file_name("staging.lock")).unwrap();
        running.lock_shared().unwrap();
        let foreign_files: Vec<_> = (1..=100)
            .map(|counter| {
                let dir = staging.join(format!("stage-{}-{counter}", std::process::id()));
                fs::create_dir(&dir).unwrap();
                dir.join("oms-module.toml")
            })
            .collect();
        for file in &foreign_files {
            fs::write(file, "foreign").unwrap();
        }

        installs.install("store", "1.0.0").await;

        for file in &foreign_files {
            assert_eq!(fs::read_to_string(file).unwrap(), "foreign");
        }
    }
}
