//! File locks that keep concurrent installs, activations and cleanups apart.
//!
//! The operating system releases a lock when its process ends, so a crash leaves none behind. A
//! caller that needs both locks takes the staging lock first.

use std::{
    fs::{File, OpenOptions, TryLockError},
    os::unix::fs::OpenOptionsExt,
};

use super::layout::StoreManager;
use crate::error::StoreError;

impl StoreManager {
    /// Remove what crashed installs left behind, then hold the staging directory open for one
    /// install. The lock ends when the returned file is dropped.
    pub(super) fn begin_staging(&self) -> Result<File, StoreError> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup; a leftover that cannot be removed must not block installs"
        )]
        let _ = self.gc_staging();
        let file = self.open_lock_file("staging.lock")?;
        file.lock_shared()
            .map_err(|error| StoreError::io("lock the staging directory", error))?;
        Ok(file)
    }

    /// Lock the staging directory for cleanup. Returns `None` while an install is running.
    pub(super) fn try_lock_staging(&self) -> Result<Option<File>, StoreError> {
        let file = self.open_lock_file("staging.lock")?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => {
                Err(StoreError::io("lock the staging directory", error))
            }
        }
    }

    /// Wait for other activations and hold the activation pointers and lockfiles.
    pub(super) fn lock_activation(&self) -> Result<File, StoreError> {
        let file = self.open_lock_file("activation.lock")?;
        file.lock()
            .map_err(|error| StoreError::io("lock the activation state", error))?;
        Ok(file)
    }

    fn open_lock_file(&self, name: &str) -> Result<File, StoreError> {
        let path = self.data_root.join(name);
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|error| StoreError::io(format!("open '{}'", path.display()), error))
    }
}
