//! Hashes an installed generation again and compares it with its receipt.

use std::{collections::BTreeMap, fs, io::Read, path::Path};

use oms_contracts::{ContentDigest, ExecutionContextScope, PolicyEpoch};
use oms_platform_fs_safe::{ConfinedRoot, EntryKind};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{
    layout::StoreManager,
    publication::check_host_versions,
    records::{ActiveModulePointer, GenerationReceipt, LockfileAuditEntry, VerifyReport},
};
use crate::{
    error::StoreError, lockfile::ProjectLockfile, marketplace::QUARANTINE_BUNDLE_ENTRYPOINT,
};

/// Maximum directory entries listed per directory when auditing an extracted generation.
const MAX_GENERATION_DIR_ENTRIES: usize = 8192;

impl StoreManager {
    /// Re-hash every file inside the active immutable generation for `(module_id, context)`,
    /// cross-check against the host receipt and resolution-only lockfile, and report live
    /// context-bound [`HostGrantStore`] authorization status (RFC-0001 §5.3, Scenario 13).
    ///
    /// Returns [`StoreError::DigestMismatch`] or [`StoreError::TamperDetected`] immediately
    /// if ANY extracted file (including the binary or manifest) was modified, added, removed,
    /// or replaced with a symlink after installation.
    ///
    /// [`HostGrantStore`]: crate::grants::HostGrantStore
    pub fn verify_installed(
        &self,
        module_id: &str,
        context: &ExecutionContextScope,
    ) -> Result<VerifyReport, StoreError> {
        let pointer = self.active_module(module_id, context)?;
        let store_policy_epoch = self.grant_store.current_policy_epoch()?;
        let effective_epoch = pointer.policy_epoch.max(store_policy_epoch);
        self.verify_installed_at_epoch(module_id, context, effective_epoch)
    }

    /// Same as [`Self::verify_installed`], evaluating [`HostGrantStore`] authorization at an
    /// explicit [`PolicyEpoch`].
    ///
    /// [`HostGrantStore`]: crate::grants::HostGrantStore
    pub fn verify_installed_at_epoch(
        &self,
        module_id: &str,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<VerifyReport, StoreError> {
        verify_current(
            || self.active_module(module_id, context),
            |pointer| self.verify_pointer(pointer, module_id, context, policy_epoch),
        )
    }

    /// Verify the generation that `pointer` names, and that `oms.lock` agrees with it.
    fn verify_pointer(
        &self,
        pointer: &ActiveModulePointer,
        module_id: &str,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<VerifyReport, StoreError> {
        if pointer.identity.module_id.as_str() != module_id {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: format!(
                    "active pointer identity '{}' does not match requested module_id '{module_id}'",
                    pointer.identity.module_id
                ),
            });
        }

        let receipt = self.load_receipt(&pointer.identity)?;
        if receipt.target.manifest_sha256 != pointer.manifest_sha256 {
            return Err(StoreError::DigestMismatch {
                subject: format!("manifest digest in active pointer for '{module_id}'"),
                expected: receipt.target.manifest_sha256.as_hex().to_owned(),
                actual: pointer.manifest_sha256.as_hex().to_owned(),
            });
        }
        if (receipt.is_quarantined_bundle
            || receipt.target.entrypoint_rel_path.as_str() == QUARANTINE_BUNDLE_ENTRYPOINT)
            && (!receipt.discovered_tools.is_empty() || !pointer.discovered_tools.is_empty())
        {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: "quarantined marketplace bundle must not declare executable tools"
                    .to_owned(),
            });
        }

        // A newer or older OMS than the one that installed the module may support other versions.
        check_host_versions(&receipt.manifest)?;

        let generation_dir = self.generation_dir(&pointer.identity.artifact_digest);
        let verified_file_count = verify_generation_integrity(&generation_dir, &receipt)?;

        self.finish_interrupted_activation(&receipt, context)?;

        // Cross-check against context lockfile (if present).
        let lockfile_path = self.lockfile_path_for_context(context);
        let lockfile_verified = if lockfile_path.exists() {
            let lockfile = ProjectLockfile::load_from_path(&lockfile_path)?;
            let Some(locked) = lockfile.find(module_id, &pointer.identity.target_triple) else {
                return Err(StoreError::TamperDetected {
                    module_id: module_id.to_owned(),
                    reason: "active module missing from context oms.lock".to_owned(),
                });
            };
            if locked.artifact_digest != pointer.identity.artifact_digest {
                return Err(StoreError::DigestMismatch {
                    subject: format!("oms.lock artifact_digest for '{module_id}'"),
                    expected: locked.artifact_digest.as_hex().to_owned(),
                    actual: pointer.identity.artifact_digest.as_hex().to_owned(),
                });
            }
            if locked.manifest_sha256 != pointer.manifest_sha256 {
                return Err(StoreError::DigestMismatch {
                    subject: format!("oms.lock manifest_sha256 for '{module_id}'"),
                    expected: locked.manifest_sha256.as_hex().to_owned(),
                    actual: pointer.manifest_sha256.as_hex().to_owned(),
                });
            }
            if locked.module_identity() != pointer.identity {
                return Err(StoreError::TamperDetected {
                    module_id: module_id.to_owned(),
                    reason: "oms.lock module identity disagrees with active generation".to_owned(),
                });
            }
            true
        } else {
            false
        };

        let grant_check = self.grant_store.is_authorized(
            &pointer.identity,
            context,
            &pointer.requested_capabilities,
            policy_epoch,
        )?;

        Ok(VerifyReport {
            identity: pointer.identity.clone(),
            trust_class: pointer.trust_class,
            generation_dir,
            entrypoint_path: self.entrypoint_path(pointer),
            verified_file_count,
            manifest_sha256: pointer.manifest_sha256.clone(),
            lockfile_verified,
            grant_check,
            discovered_tools: pointer.discovered_tools.clone(),
        })
    }

    /// Audit an untrusted project [`ProjectLockfile`] against the local `HostGrantStore`
    /// for `context` without granting ANY permissions from the lockfile (Scenario 14).
    pub fn audit_project_lockfile(
        &self,
        lockfile: &ProjectLockfile,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<Vec<LockfileAuditEntry>, StoreError> {
        lockfile.validate()?;
        let mut results = Vec::with_capacity(lockfile.modules.len());
        for entry in &lockfile.modules {
            let identity = entry.module_identity();
            let installed_generation_present = self.generation_dir(&entry.artifact_digest).exists();
            let activated_in_context = match self.active_module(entry.module_id.as_str(), context) {
                Ok(pointer) => pointer.identity == identity,
                Err(StoreError::ModuleNotInstalled { .. }) => false,
                Err(error) => return Err(error),
            };
            let grant_check = self.grant_store.is_authorized(
                &identity,
                context,
                &entry.requested_capabilities,
                policy_epoch,
            )?;
            results.push(LockfileAuditEntry {
                identity,
                installed_generation_present,
                activated_in_context,
                grant_check,
            });
        }
        Ok(results)
    }
}

/// Run `check` on the pointer that `current` returns, and again if it failed while another process
/// activated a different generation. The pointer and `oms.lock` are then from different
/// activations, which looks like tampering but is none.
fn verify_current<P: PartialEq, T>(
    current: impl Fn() -> Result<P, StoreError>,
    check: impl Fn(&P) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let mut pointer = current()?;
    loop {
        let failure = match check(&pointer) {
            Ok(report) => return Ok(report),
            Err(error) => error,
        };
        let newer = current()?;
        if newer == pointer {
            return Err(failure);
        }
        pointer = newer;
    }
}

/// Walk a directory tree strictly through [`ConfinedRoot`] (rejecting any symlinks or
/// non-regular/non-directory entries) and compute SHA-256 digests of every regular file.
pub(super) fn hash_confined_tree(
    root: &ConfinedRoot,
) -> Result<BTreeMap<String, ContentDigest>, StoreError> {
    let mut hashes = BTreeMap::new();
    let mut pending_dirs = vec![String::new()];

    while let Some(dir_rel) = pending_dirs.pop() {
        reject_alternate_streams(root, &dir_rel)?;
        let listing = root.list_dir_page_bounded(&dir_rel, MAX_GENERATION_DIR_ENTRIES)?;
        if listing.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "directory '{dir_rel}' exceeds maximum audited entries ({MAX_GENERATION_DIR_ENTRIES})"
            )));
        }
        for entry in listing.entries {
            let child_rel = if dir_rel.is_empty() {
                entry.name
            } else {
                format!("{dir_rel}/{}", entry.name)
            };
            match entry.kind {
                EntryKind::Directory => pending_dirs.push(child_rel),
                EntryKind::File => {
                    reject_alternate_streams(root, &child_rel)?;
                    let digest = sha256_confined_file(root, &child_rel)?;
                    hashes.insert(child_rel, digest);
                }
                EntryKind::Symlink | EntryKind::Other => {
                    return Err(StoreError::TamperDetected {
                        module_id: "<generation>".to_owned(),
                        reason: format!(
                            "unexpected non-regular entry {:?} at '{child_rel}' inside generation",
                            entry.kind
                        ),
                    });
                }
            }
        }
    }

    Ok(hashes)
}

/// Refuse data that a listing and a hash of `rel` do not show. Only Windows has such streams.
fn reject_alternate_streams(root: &ConfinedRoot, rel: &str) -> Result<(), StoreError> {
    let streams = root.alternate_streams(rel)?;
    if streams.is_empty() {
        return Ok(());
    }
    Err(StoreError::TamperDetected {
        module_id: "<generation>".to_owned(),
        reason: format!(
            "unexpected alternate data stream at '{rel}' inside generation: {}",
            streams.join(", ")
        ),
    })
}

fn sha256_confined_file(root: &ConfinedRoot, rel: &str) -> Result<ContentDigest, StoreError> {
    let mut file = root.open_file_readonly(rel)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|error| StoreError::io(format!("read '{rel}' for sha256"), error))?;
        if n == 0 {
            break;
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "`File::read` returns at most `buf.len()` bytes"
        )]
        hasher.update(&buf[..n]);
    }
    let hex_str = hex::encode(hasher.finalize());
    Ok(ContentDigest::from_hex(hex_str)?)
}

/// Re-hash every file inside `generation_dir` via [`ConfinedRoot`] and assert exact
/// file-set and cryptographic digest equality with `receipt`.
pub(super) fn verify_generation_integrity(
    generation_dir: &Path,
    receipt: &GenerationReceipt,
) -> Result<usize, StoreError> {
    let module_id = receipt.identity.module_id.as_str();
    let confined =
        ConfinedRoot::open(generation_dir).map_err(|error| StoreError::TamperDetected {
            module_id: module_id.to_owned(),
            reason: format!("cannot open generation directory safely: {error}"),
        })?;

    let observed_hashes = hash_confined_tree(&confined).map_err(|err| match err {
        StoreError::TamperDetected { reason, .. } => StoreError::TamperDetected {
            module_id: module_id.to_owned(),
            reason,
        },
        other => other,
    })?;

    // Check for missing or tampered files.
    for (rel_path, expected_digest) in &receipt.file_hashes {
        let Some(actual_digest) = observed_hashes.get(rel_path) else {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: format!("missing file '{rel_path}' in installed generation"),
            });
        };
        if actual_digest != expected_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!("installed file '{rel_path}' of module '{module_id}'"),
                expected: expected_digest.as_hex().to_owned(),
                actual: actual_digest.as_hex().to_owned(),
            });
        }
    }

    // Check for unexpected injected files.
    for rel_path in observed_hashes.keys() {
        if !receipt.file_hashes.contains_key(rel_path) {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: format!("unexpected extra file '{rel_path}' injected into generation"),
            });
        }
    }

    // Explicitly cross-check oms-module.toml against signed target's manifest_sha256.
    let Some(observed_manifest_digest) = observed_hashes.get("oms-module.toml") else {
        return Err(StoreError::TamperDetected {
            module_id: module_id.to_owned(),
            reason: "oms-module.toml missing from installed generation".to_owned(),
        });
    };
    if observed_manifest_digest != &receipt.target.manifest_sha256 {
        return Err(StoreError::DigestMismatch {
            subject: format!("oms-module.toml of module '{module_id}'"),
            expected: receipt.target.manifest_sha256.as_hex().to_owned(),
            actual: observed_manifest_digest.as_hex().to_owned(),
        });
    }

    Ok(observed_hashes.len())
}

pub(super) fn load_json_no_symlink<T: for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<T, StoreError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| StoreError::io(format!("lstat '{}'", path.display()), error))?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::TamperDetected {
            module_id: path.display().to_string(),
            reason: format!("refusing symlink metadata file '{}'", path.display()),
        });
    }
    let bytes = fs::read(path)
        .map_err(|error| StoreError::io(format!("read '{}'", path.display()), error))?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use oms_contracts::ExecutionContextScope;

    use super::{super::test_installs::TestInstalls, *};

    const CONTEXT: ExecutionContextScope = ExecutionContextScope::UserGlobal;
    const MODULE_ID: &str = TestInstalls::MODULE_ID;

    #[tokio::test]
    async fn an_upgrade_during_the_check_is_not_tampering() {
        let installs = TestInstalls::new();
        let manager = &installs.manager;
        let first = installs.install("store", "0.1.0").await;
        let second = installs.stage("store", "0.2.0").await;

        let epoch = PolicyEpoch::initial();
        let checks = Cell::new(0);
        let report = verify_current(
            || manager.active_module(MODULE_ID, &CONTEXT),
            |pointer| {
                if checks.replace(checks.get() + 1) == 0 {
                    assert_eq!(pointer.identity, first.identity);
                    installs.activate(&second);
                }
                manager.verify_pointer(pointer, MODULE_ID, &CONTEXT, epoch)
            },
        )
        .unwrap();
        assert_eq!(report.identity, second.identity);
        assert_eq!(checks.get(), 2);
    }

    #[tokio::test]
    async fn checking_the_previous_version_keeps_the_trace_of_an_interrupted_activation() {
        let installs = TestInstalls::new();
        let manager = &installs.manager;
        let first = installs.install("store", "0.1.0").await;
        let first_receipt = manager.load_receipt(&first.identity).unwrap();
        let lockfile_path = manager.lockfile_path_for_context(&CONTEXT);
        let old_lockfile = fs::read(&lockfile_path).unwrap();
        let second = installs.install("store", "0.2.0").await;

        // The second activation stopped before it wrote the lockfile.
        fs::copy(
            manager.active_pointer_path(MODULE_ID, &CONTEXT),
            manager.pending_pointer_path(MODULE_ID, &CONTEXT),
        )
        .unwrap();
        fs::write(&lockfile_path, &old_lockfile).unwrap();

        // This check began before the second activation.
        manager
            .finish_interrupted_activation(&first_receipt, &CONTEXT)
            .unwrap();
        let report = manager.verify_installed(MODULE_ID, &CONTEXT).unwrap();
        assert_eq!(report.identity, second.identity);
        assert!(report.lockfile_verified);
    }

    #[tokio::test]
    async fn one_archive_can_be_installed_from_two_stores() {
        let installs = TestInstalls::new();
        let manager = &installs.manager;
        let other_context = ExecutionContextScope::Profile {
            profile_id: "other".to_owned(),
        };

        let local = installs.install("local", "0.1.0").await;
        let official = installs.install("official", "0.1.0").await;
        assert_eq!(
            local.identity.artifact_digest,
            official.identity.artifact_digest
        );
        assert_ne!(local.identity, official.identity);
        let report = manager.verify_installed(MODULE_ID, &CONTEXT).unwrap();
        assert_eq!(report.identity, official.identity);

        // Each context can use the module of either store, also without a new download.
        for installed in [&local, &official] {
            installs.grant(&installed.identity, &other_context);
            manager
                .activate_installed(
                    &installed.identity.artifact_digest,
                    &other_context,
                    PolicyEpoch::initial(),
                )
                .unwrap();
            let report = manager.verify_installed(MODULE_ID, &other_context).unwrap();
            assert_eq!(report.identity, installed.identity);
            manager
                .grant_store
                .revoke(&installed.identity, &other_context)
                .unwrap();
        }
    }
}

#[cfg(all(test, windows))]
mod alternate_stream_tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn an_alternate_data_stream_is_refused() {
        let root = TempDir::new().unwrap();
        fs::create_dir(root.path().join("bin")).unwrap();
        fs::write(root.path().join("bin/tool.exe"), b"tool").unwrap();
        let hashes = || hash_confined_tree(&ConfinedRoot::open(root.path()).unwrap());
        assert_eq!(hashes().unwrap().len(), 1);

        for name in ["bin/tool.exe:hidden", "bin:hidden"] {
            fs::write(root.path().join(name), b"extra").unwrap();
            // Wine makes a file with this name instead, which is refused as well.
            assert!(hashes().is_err(), "{name}");
            fs::remove_file(root.path().join(name)).unwrap();
        }
    }
}
