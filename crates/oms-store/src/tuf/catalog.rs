//! Results of a verified TUF sync.

use oms_contracts::ContentDigest;
use oms_store_kernel::{ActivatedTarget, ArchiveBudget, StoreKernelError};

use super::{
    roles::{TufRootRole, TufSnapshotRole, TufTargetsRole, TufTimestampRole},
    signed_role::{SignedTufRole, TufRoleKind},
};
use crate::{error::StoreError, trust::SignedTargetEntry};

/// Verified TUF repository catalog returned by [`TufRemoteClient::sync_verified_targets`].
///
/// [`TufRemoteClient::sync_verified_targets`]: super::TufRemoteClient::sync_verified_targets
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTufCatalog {
    pub current_root: SignedTufRole<TufRootRole>,
    pub timestamp: SignedTufRole<TufTimestampRole>,
    pub snapshot: SignedTufRole<TufSnapshotRole>,
    pub targets: SignedTufRole<TufTargetsRole>,
}

impl VerifiedTufCatalog {
    /// Check the catalog again on its own: role documents, expiry, signature thresholds and the
    /// version and digest links between the roles.
    pub(crate) fn verify_quorum_at(&self, now_unix_secs: u64) -> Result<(), StoreError> {
        self.current_root.signed.validate()?;
        let root_id = &self.current_root.signed.store_trust_root_id;
        self.timestamp.signed.validate(root_id)?;
        self.snapshot.signed.validate(root_id)?;
        self.targets.signed.validate(root_id)?;

        // Enforce full role expiry (`now_unix_secs < expires_at`) across all 4 TUF roles.
        if now_unix_secs >= self.current_root.signed.expires_at_unix_secs {
            return Err(StoreError::StoreKernel(StoreKernelError::RootExpired));
        }
        if now_unix_secs >= self.timestamp.signed.expires_at_unix_secs
            || now_unix_secs >= self.snapshot.signed.expires_at_unix_secs
            || now_unix_secs >= self.targets.signed.expires_at_unix_secs
        {
            return Err(StoreError::StoreKernel(StoreKernelError::MetadataExpired));
        }

        let threshold = self.current_root.signed.threshold;
        if threshold == 0 {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InvalidBootstrapRoot,
            ));
        }

        // Verify threshold Ed25519 signature quorums on root, timestamp, snapshot, and targets.
        let root_keys = self
            .current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Root)?;
        let valid_root_sigs = self.current_root.count_valid_signatures(&root_keys)?;
        if valid_root_sigs < threshold {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InsufficientRoleSignatures,
            ));
        }

        let timestamp_keys = self
            .current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Timestamp)?;
        let valid_timestamp_sigs = self.timestamp.count_valid_signatures(&timestamp_keys)?;
        if valid_timestamp_sigs < threshold {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InsufficientRoleSignatures,
            ));
        }

        let snapshot_keys = self
            .current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Snapshot)?;
        let valid_snapshot_sigs = self.snapshot.count_valid_signatures(&snapshot_keys)?;
        if valid_snapshot_sigs < threshold {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InsufficientRoleSignatures,
            ));
        }

        let targets_keys = self
            .current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Targets)?;
        let valid_targets_sigs = self.targets.count_valid_signatures(&targets_keys)?;
        if valid_targets_sigs < threshold {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InsufficientRoleSignatures,
            ));
        }

        // Enforce `timestamp -> snapshot -> targets` version and SHA-256 digest linkage.
        if self.snapshot.signed.version != self.timestamp.signed.snapshot_version {
            return Err(StoreError::StoreKernel(
                StoreKernelError::SnapshotVersionMismatch,
            ));
        }
        let snapshot_bytes = self.snapshot.to_pretty_json_bytes()?;
        let actual_snapshot_sha = ContentDigest::sha256_of(&snapshot_bytes);
        if actual_snapshot_sha != self.timestamp.signed.snapshot_sha256 {
            return Err(StoreError::DigestMismatch {
                subject: "TUF snapshot.json".to_owned(),
                expected: self.timestamp.signed.snapshot_sha256.as_hex().to_owned(),
                actual: actual_snapshot_sha.as_hex().to_owned(),
            });
        }

        if self.targets.signed.version != self.snapshot.signed.targets_version {
            return Err(StoreError::StoreKernel(
                StoreKernelError::TargetsVersionMismatch,
            ));
        }
        let targets_bytes = self.targets.to_pretty_json_bytes()?;
        let actual_targets_sha = ContentDigest::sha256_of(&targets_bytes);
        if actual_targets_sha != self.snapshot.signed.targets_sha256 {
            return Err(StoreError::DigestMismatch {
                subject: "TUF targets.json".to_owned(),
                expected: self.snapshot.signed.targets_sha256.as_hex().to_owned(),
                actual: actual_targets_sha.as_hex().to_owned(),
            });
        }

        Ok(())
    }
}

/// Authenticated target descriptor, verified `.tar.gz` bytes, and Verus-verified
/// [`ActivatedTarget`] receipt returned by [`TufRemoteClient::fetch_and_verify_target`].
///
/// [`TufRemoteClient::fetch_and_verify_target`]: super::TufRemoteClient::fetch_and_verify_target
#[derive(Debug, Clone)]
pub struct VerifiedTufTargetArtifact {
    pub target: SignedTargetEntry,
    pub archive_bytes: Vec<u8>,
    pub activated_receipt: ActivatedTarget,
    pub archive_budget: ArchiveBudget,
    pub current_root_version: u64,
}
