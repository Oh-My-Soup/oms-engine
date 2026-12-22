//! Saves and finds the receipts of a published generation.
//!
//! A generation is named after the digest of its archive. The same archive can come from several
//! stores, for example from a local one and from the TUF repository where it was published later.
//! Each store has its own trust root and thus its own module identity, so each gets a receipt.

use std::path::PathBuf;

use oms_contracts::{ArtifactDigest, ContentDigest, ModuleIdentity};

use super::{
    integrity::load_json_no_symlink,
    layout::{StoreManager, dir_entries},
    records::GenerationReceipt,
};
use crate::{durable_files::atomic_write_file, error::StoreError};

impl StoreManager {
    /// Save `receipt` without replacing the receipt of another store for the same archive.
    pub(super) fn save_receipt(&self, receipt: &GenerationReceipt) -> Result<(), StoreError> {
        // Two installs of the archive from different stores must not both take the first place.
        let _activation_lock = self.lock_activation()?;
        let first_path = self.receipt_path(&receipt.identity.artifact_digest);
        // A receipt that is missing or cannot be read is replaced.
        let path = match load_json_no_symlink::<GenerationReceipt>(&first_path) {
            Ok(first) if first.identity != receipt.identity => {
                self.further_receipt_path(&receipt.identity)
            }
            Ok(_) | Err(_) => first_path,
        };
        atomic_write_file(&path, &serde_json::to_vec_pretty(receipt)?)
    }

    /// The receipt of exactly this module from exactly this store.
    pub(super) fn load_receipt(
        &self,
        identity: &ModuleIdentity,
    ) -> Result<GenerationReceipt, StoreError> {
        let first_path = self.receipt_path(&identity.artifact_digest);
        for path in [&first_path, &self.further_receipt_path(identity)] {
            if path.exists() {
                let receipt: GenerationReceipt = load_json_no_symlink(path)?;
                if receipt.identity == *identity {
                    return Ok(receipt);
                }
            }
        }
        Err(StoreError::TamperDetected {
            module_id: identity.module_id.as_str().to_owned(),
            reason: format!(
                "no host generation receipt '{}' for the identity in the active pointer",
                first_path.display()
            ),
        })
    }

    /// All receipts of an archive, at least one.
    pub(super) fn receipts_of_artifact(
        &self,
        digest: &ArtifactDigest,
    ) -> Result<Vec<GenerationReceipt>, StoreError> {
        let mut receipts = vec![load_json_no_symlink(&self.receipt_path(digest))?];
        let prefix = format!("{}-", digest.as_hex());
        let mut further_paths = dir_entries(&self.manifests_dir())?;
        further_paths.retain(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix))
        });
        further_paths.sort();
        for path in further_paths {
            receipts.push(load_json_no_symlink(&path)?);
        }
        Ok(receipts)
    }

    fn further_receipt_path(&self, identity: &ModuleIdentity) -> PathBuf {
        let trust_root = ContentDigest::sha256_of(identity.store_trust_root_id.as_str().as_bytes());
        self.manifests_dir().join(format!(
            "{}-{:.24}.json",
            identity.artifact_digest.as_hex(),
            trust_root.as_hex()
        ))
    }
}
