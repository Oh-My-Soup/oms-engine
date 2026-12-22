//! Switches the active generation of a context together with its lockfile.

use std::{fs, io::ErrorKind, path::Path};

use oms_contracts::{ArtifactDigest, ExecutionContextScope, PolicyEpoch};

use super::{
    integrity::{load_json_no_symlink, verify_generation_integrity},
    layout::StoreManager,
    publication::validate_manifest_against_target,
    records::{ActiveModulePointer, GenerationReceipt, InstalledModule},
};
use crate::{
    clock::now_unix_secs,
    durable_files::{atomic_write_file, ensure_trusted_dir},
    error::StoreError,
    grants::{GrantCheck, tools_exceeding_capabilities},
    lockfile::{LockedModuleEntry, ProjectLockfile},
};

impl StoreManager {
    /// Activate a previously staged/published immutable generation (`generations/<digest>/`)
    /// in `context` after verifying both on-disk generation integrity AND an explicit
    /// context-bound grant in [`HostGrantStore`], updating BOTH the active pointer and the
    /// active context lockfile consistently.
    ///
    /// If the archive was installed from several stores, the module of a store with a grant in
    /// `context` is activated.
    ///
    /// [`HostGrantStore`]: crate::grants::HostGrantStore
    pub fn activate_installed(
        &self,
        artifact_digest: &ArtifactDigest,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<InstalledModule, StoreError> {
        let receipt = self.receipt_to_activate(artifact_digest, context, policy_epoch)?;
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
        let grant = self.grant_store.require_authorized(
            &receipt.identity,
            context,
            &receipt.target.requested_capabilities,
            policy_epoch,
        )?;
        tools_exceeding_capabilities(&receipt.discovered_tools, &grant.capabilities)?;
        let grant_check = GrantCheck::Authorized { grant };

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

    /// Choose the receipt whose module has a grant in `context`, or the first one if none has.
    fn receipt_to_activate(
        &self,
        artifact_digest: &ArtifactDigest,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<GenerationReceipt, StoreError> {
        let mut receipts = self.receipts_of_artifact(artifact_digest)?;
        let mut chosen = 0;
        for (index, receipt) in receipts.iter().enumerate() {
            let grant_check = self.grant_store.is_authorized(
                &receipt.identity,
                context,
                &receipt.target.requested_capabilities,
                policy_epoch,
            )?;
            if grant_check.is_authorized() {
                chosen = index;
                break;
            }
        }
        Ok(receipts.swap_remove(chosen))
    }

    /// Consistently update BOTH the active module pointer and the active context's
    /// resolution-only `oms.lock` for a verified generation receipt.
    ///
    /// The new pointer is first written to `pending/`. If the process stops between the two
    /// updates, [`Self::finish_interrupted_activation`] completes them from there.
    pub(super) fn activate_generation_in_context(
        &self,
        receipt: &GenerationReceipt,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<(), StoreError> {
        ensure_trusted_dir(&self.data_root)?;
        let _activation_lock = self.lock_activation()?;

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
        ensure_trusted_dir(&active_dir)?;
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
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                return Err(StoreError::io(
                    format!("lstat active pointer '{}'", pointer_path.display()),
                    error,
                ));
            }
        };

        let pending_path = self.pending_pointer_path(pointer.identity.module_id.as_str(), context);
        let pointer_bytes = serde_json::to_vec_pretty(&pointer)?;
        atomic_write_file(&pending_path, &pointer_bytes)?;
        atomic_write_file(&pointer_path, &pointer_bytes)?;
        if let Err(lock_err) = atomic_write_file(&lockfile_path, lockfile_toml.as_bytes()) {
            // Best-effort rollback of the active pointer if persisting the lockfile fails.
            let rollback = match previous_pointer_bytes {
                Some(prev) => atomic_write_file(&pointer_path, &prev),
                None => fs::remove_file(&pointer_path).map_err(|error| {
                    StoreError::io(format!("remove '{}'", pointer_path.display()), error)
                }),
            };
            return Err(lockfile_write_error(lock_err, &pointer_path, rollback));
        }
        remove_if_exists(&pending_path)
    }

    /// Complete an activation of the module in `receipt` that stopped after the pointer was
    /// switched but before `oms.lock` was written.
    ///
    /// Only the pointer that the interrupted activation left in `pending/` proves this. Without
    /// it, a lockfile that disagrees with the pointer is reported as tampering.
    pub(super) fn finish_interrupted_activation(
        &self,
        receipt: &GenerationReceipt,
        context: &ExecutionContextScope,
    ) -> Result<(), StoreError> {
        let module_id = receipt.identity.module_id.as_str();
        let pending_path = self.pending_pointer_path(module_id, context);
        if !pending_path.exists() {
            return Ok(());
        }
        let _activation_lock = self.lock_activation()?;
        // A running activation may have finished while this one waited for the lock.
        if !pending_path.exists() {
            return Ok(());
        }
        let pending: ActiveModulePointer = load_json_no_symlink(&pending_path)?;
        let active = self.active_module(module_id, context)?;
        if pending == active {
            if active.identity != receipt.identity {
                // The caller verifies the generation that was active before. Whoever verifies the
                // new one still needs the proof.
                return Ok(());
            }
            let lockfile_path = self.lockfile_path_for_context(context);
            let mut lockfile = ProjectLockfile::load_or_new(&lockfile_path)?;
            lockfile.upsert_entry(LockedModuleEntry::from_signed_target(&receipt.target));
            atomic_write_file(&lockfile_path, lockfile.to_toml_string()?.as_bytes())?;
        }
        remove_if_exists(&pending_path)
    }
}

fn remove_if_exists(path: &Path) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(StoreError::io(
            format!("remove '{}'", path.display()),
            error,
        )),
        Ok(()) | Err(_) => Ok(()),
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
            std::io::Error::new(ErrorKind::StorageFull, "disk full"),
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
