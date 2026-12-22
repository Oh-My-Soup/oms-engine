//! The first trusted root, which comes from outside the repository.

use std::{fs, path::Path};

use oms_contracts::StoreTrustRootId;
use oms_store_kernel::{StoreKernelError, TufVerifierState};
use serde::{Deserialize, Serialize};

use super::{
    roles::TufRootRole,
    signed_role::{SignedTufRole, TufRoleKind},
};
use crate::error::StoreError;

/// Independently bootstrapped trusted TUF root (`1.root.json`) verified out-of-band
/// from local user/admin configuration (RFC-0001 §5.1, R20).
///
/// NEVER loaded from an untrusted project repository's `oms.toml` or `oms.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufBootstrapRoot {
    pub trust_root_id: StoreTrustRootId,
    pub signed_root: SignedTufRole<TufRootRole>,
}

impl TufBootstrapRoot {
    /// Construct and cryptographically self-verify an independently bootstrapped TUF root
    /// at `now_unix_secs` via [`oms_store_kernel::TufVerifierState::bootstrap`].
    pub fn from_signed_root(
        trust_root_id: StoreTrustRootId,
        signed_root: SignedTufRole<TufRootRole>,
        now_unix_secs: u64,
    ) -> Result<Self, StoreError> {
        let bootstrap = Self {
            trust_root_id,
            signed_root,
        };
        bootstrap.validate_at(now_unix_secs)?;
        Ok(bootstrap)
    }

    /// Load a `1.root.json` that the user trusts, and check its structure and signatures but not
    /// its expiry.
    ///
    /// A repository may have replaced this root since, so an expired first root is normal. The
    /// client checks the expiry of the newest root that it reaches from here.
    pub fn from_trusted_path(
        trust_root_id: StoreTrustRootId,
        path: &Path,
    ) -> Result<Self, StoreError> {
        Self::from_trusted_json(trust_root_id, &read_root_file(path)?)
    }

    /// Same as [`Self::from_trusted_path`], for the content of the file.
    pub fn from_trusted_json(
        trust_root_id: StoreTrustRootId,
        json_bytes: &[u8],
    ) -> Result<Self, StoreError> {
        let bootstrap = Self {
            trust_root_id,
            signed_root: serde_json::from_slice(json_bytes)?,
        };
        bootstrap.validate_structure_and_quorum()?;
        Ok(bootstrap)
    }

    /// Parse and self-verify an independently bootstrapped `1.root.json` byte slice.
    pub fn from_json_bytes(
        trust_root_id: StoreTrustRootId,
        json_bytes: &[u8],
        now_unix_secs: u64,
    ) -> Result<Self, StoreError> {
        let signed_root: SignedTufRole<TufRootRole> = serde_json::from_slice(json_bytes)?;
        Self::from_signed_root(trust_root_id, signed_root, now_unix_secs)
    }

    /// Load and self-verify an independently bootstrapped `1.root.json` from a local file
    /// (rejecting symlinks).
    pub fn from_path(
        trust_root_id: StoreTrustRootId,
        path: &Path,
        now_unix_secs: u64,
    ) -> Result<Self, StoreError> {
        Self::from_json_bytes(trust_root_id, &read_root_file(path)?, now_unix_secs)
    }

    /// Validate structural invariants and threshold signatures without checking wall-clock
    /// expiry (a newer root may have replaced this one).
    pub fn validate_structure_and_quorum(&self) -> Result<(), StoreError> {
        if self.signed_root.signed.store_trust_root_id != self.trust_root_id {
            return Err(StoreError::InvalidTrustRoot(format!(
                "bootstrap root trust_root_id '{}' does not match configured '{}'",
                self.signed_root.signed.store_trust_root_id, self.trust_root_id
            )));
        }
        let kernel_root = self.signed_root.signed.to_kernel_root_meta();
        if !kernel_root.is_well_formed() {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InvalidBootstrapRoot,
            ));
        }
        self.signed_root.signed.validate()?;

        let root_keys = self
            .signed_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Root)?;
        let valid_sigs = self.signed_root.count_valid_signatures(&root_keys)?;
        if valid_sigs < self.signed_root.signed.threshold {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InsufficientRoleSignatures,
            ));
        }
        Ok(())
    }

    /// Full initial bootstrap validation at `now_unix_secs`, including Verus-verified
    /// [`oms_store_kernel::TufVerifierState::bootstrap`] freshness check.
    pub fn validate_at(&self, now_unix_secs: u64) -> Result<TufVerifierState, StoreError> {
        let kernel_root = self.signed_root.signed.to_kernel_root_meta();
        let state = TufVerifierState::bootstrap(kernel_root, now_unix_secs)?;
        self.validate_structure_and_quorum()?;
        Ok(state)
    }
}

/// Read a root file, rejecting symlinks.
fn read_root_file(path: &Path) -> Result<Vec<u8>, StoreError> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        StoreError::io(format!("lstat bootstrap root '{}'", path.display()), error)
    })?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::InvalidTrustRoot(format!(
            "refusing symlink TUF bootstrap root '{}'",
            path.display()
        )));
    }
    fs::read(path)
        .map_err(|error| StoreError::io(format!("read bootstrap root '{}'", path.display()), error))
}
