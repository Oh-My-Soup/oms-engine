//! Switches the active generation of a context together with its lockfile.

use std::{fs, path::Path};

use oms_contracts::{ArtifactDigest, ExecutionContextScope, PolicyEpoch};

use super::{
    integrity::{load_json_no_symlink, verify_generation_integrity},
    layout::StoreManager,
    publication::validate_manifest_against_target,
    records::{ActiveModulePointer, GenerationReceipt, InstalledModule},
};
use crate::{
    clock::now_unix_secs,
    durable_files::{atomic_write_file, ensure_private_dir},
    error::StoreError,
    lockfile::{LockedModuleEntry, ProjectLockfile},
};

impl StoreManager {
    /// Activate a previously staged/published immutable generation (`generations/<digest>/`)
    /// in `context` after verifying both on-disk generation integrity AND an explicit
    /// context-bound grant in [`HostGrantStore`], updating BOTH the active pointer and the
    /// active context lockfile consistently.
    ///
    /// [`HostGrantStore`]: crate::grants::HostGrantStore
    pub fn activate_installed(
        &self,
        artifact_digest: &ArtifactDigest,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<InstalledModule, StoreError> {
        let receipt_path = self.receipt_path(artifact_digest);
        let receipt: GenerationReceipt = load_json_no_symlink(&receipt_path)?;
        let generation_dir = self.generation_dir(artifact_digest);

        if receipt.identity != receipt.target.module_identity() {
            return Err(StoreError::TamperDetected {
                module_id: receipt.identity.module_id.as_str().to_owned(),
                reason: "generation receipt identity disagrees with signed target entry".to_owned(),
            });
        }
        validate_manifest_against_target(&receipt.manifest, &receipt.target)?;

        // Verify zero post-install tampering before activating.
        verify_generation_integrity(&generation_dir, &receipt)?;

        // Require explicit context-bound local grant (R21, B5).
        let _grant = self.grant_store.require_authorized(
            &receipt.identity,
            context,
            &receipt.target.requested_capabilities,
            policy_epoch,
        )?;
        let grant_check = self.grant_store.is_authorized(
            &receipt.identity,
            context,
            &receipt.target.requested_capabilities,
            policy_epoch,
        )?;

        self.activate_generation_in_context(&receipt, context, policy_epoch)?;

        let entrypoint_path = generation_dir.join(receipt.target.entrypoint_rel_path.as_str());
        Ok(InstalledModule {
            identity: receipt.identity,
            trust_class: receipt.target.trust_class,
            generation_dir,
            entrypoint_path,
            activated: true,
            grant_check,
            requested_capabilities: receipt.target.requested_capabilities,
            discovered_tools: receipt.discovered_tools,
        })
    }

    /// Consistently update BOTH the active module pointer and the active context's
    /// resolution-only `oms.lock` for a verified generation receipt.
    pub(super) fn activate_generation_in_context(
        &self,
        receipt: &GenerationReceipt,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<(), StoreError> {
        // Prepare and validate the updated resolution-only `oms.lock` in memory BEFORE
        // mutating either on-disk state file.
        let lockfile_path = self.lockfile_path_for_context(context);
        let mut lockfile = ProjectLockfile::load_or_new(&lockfile_path)?;
        lockfile.upsert_entry(LockedModuleEntry::from_signed_target(&receipt.target));
        let lockfile_toml = lockfile.to_toml_string()?;

        let pointer = ActiveModulePointer {
            identity: receipt.identity.clone(),
            trust_class: receipt.target.trust_class,
            entrypoint_rel_path: receipt.target.entrypoint_rel_path.clone(),
            manifest_sha256: receipt.target.manifest_sha256.clone(),
            requested_capabilities: receipt.target.requested_capabilities.clone(),
            discovered_tools: receipt.discovered_tools.clone(),
            policy_epoch,
            activated_at_unix_secs: now_unix_secs(),
        };

        let active_dir = self.active_dir_for_context(context);
        ensure_private_dir(&active_dir)?;
        let pointer_path = self.active_pointer_path(pointer.identity.module_id.as_str(), context);
        let previous_pointer_bytes = match fs::symlink_metadata(&pointer_path) {
            Ok(meta) if !meta.file_type().is_symlink() => {
                Some(fs::read(&pointer_path).map_err(|error| {
                    StoreError::io(
                        format!("read previous active pointer '{}'", pointer_path.display()),
                        error,
                    )
                })?)
            }
            Ok(_) => {
                return Err(StoreError::TamperDetected {
                    module_id: pointer.identity.module_id.as_str().to_owned(),
                    reason: format!(
                        "refusing symlink active pointer '{}'",
                        pointer_path.display()
                    ),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(StoreError::io(
                    format!("lstat active pointer '{}'", pointer_path.display()),
                    error,
                ));
            }
        };

        self.write_active_pointer(&pointer, context)?;
        if let Err(lock_err) = atomic_write_file(&lockfile_path, lockfile_toml.as_bytes(), 0o600) {
            // Best-effort rollback of the active pointer if persisting the lockfile fails.
            let rollback = match previous_pointer_bytes {
                Some(prev) => atomic_write_file(&pointer_path, &prev, 0o600),
                None => fs::remove_file(&pointer_path).map_err(|error| {
                    StoreError::io(format!("remove '{}'", pointer_path.display()), error)
                }),
            };
            return Err(lockfile_write_error(lock_err, &pointer_path, rollback));
        }
        Ok(())
    }

    fn write_active_pointer(
        &self,
        pointer: &ActiveModulePointer,
        context: &ExecutionContextScope,
    ) -> Result<(), StoreError> {
        let active_dir = self.active_dir_for_context(context);
        ensure_private_dir(&active_dir)?;
        let pointer_path = self.active_pointer_path(pointer.identity.module_id.as_str(), context);
        let bytes = serde_json::to_vec_pretty(pointer)?;
        atomic_write_file(&pointer_path, &bytes, 0o600)
    }
}

/// Choose the error to return when `oms.lock` could not be written. A failed rollback of the
/// active pointer is reported together with the lockfile error.
fn lockfile_write_error(
    lock_err: StoreError,
    pointer_path: &Path,
    rollback: Result<(), StoreError>,
) -> StoreError {
    match rollback {
        Ok(()) => lock_err,
        Err(rollback_err) => StoreError::io(
            format!(
                "{lock_err}; restoring active pointer '{}' also failed, so the new version may still be active",
                pointer_path.display()
            ),
            std::io::Error::other(rollback_err.to_string()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk_full(context: &str) -> StoreError {
        StoreError::io(
            context,
            std::io::Error::new(std::io::ErrorKind::StorageFull, "disk full"),
        )
    }

    #[test]
    fn failed_pointer_rollback_is_reported_with_the_lockfile_error() {
        let pointer_path = Path::new("/data/active/ctx/module.json");

        let restored = lockfile_write_error(disk_full("write oms.lock"), pointer_path, Ok(()));
        assert_eq!(
            restored.to_string(),
            disk_full("write oms.lock").to_string()
        );

        let not_restored = lockfile_write_error(
            disk_full("write oms.lock"),
            pointer_path,
            Err(disk_full("write module.json")),
        )
        .to_string();
        assert!(not_restored.contains("write oms.lock"), "{not_restored}");
        assert!(not_restored.contains("write module.json"), "{not_restored}");
        assert!(
            not_restored.contains("/data/active/ctx/module.json"),
            "{not_restored}"
        );
    }
}
