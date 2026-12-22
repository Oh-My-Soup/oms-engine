//! Writes a signed TUF repository (`N.root.json`, `timestamp.json`, `snapshot.json`, `targets.json`).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use oms_contracts::{ContentDigest, RelativeResourcePath, StoreTrustRootId};

use super::{
    roles::{TufRootRole, TufSnapshotRole, TufTargetsRole, TufTimestampRole},
    signed_role::{SignedTufRole, TufRoleKind, TufSigningKey},
};
use crate::{
    durable_files::{atomic_write_file, ensure_private_dir},
    error::StoreError,
    trust::{PackagedModuleArtifact, SignedTargetEntry, write_packaged_artifact_to_store},
};

/// Receipt of signed metadata files emitted by [`TufRepositoryPublisher::publish_metadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedTufMetadata {
    pub targets: SignedTufRole<TufTargetsRole>,
    pub targets_sha256: ContentDigest,
    pub snapshot: SignedTufRole<TufSnapshotRole>,
    pub snapshot_sha256: ContentDigest,
    pub timestamp: SignedTufRole<TufTimestampRole>,
}

/// Static TUF repository builder and threshold signer producing a complete directory layout
/// (`1.root.json`, `2.root.json`, ..., `timestamp.json`, `snapshot.json`, `targets.json`,
/// `artifacts/...`) ready to serve over any static HTTP(S) server.
#[derive(Debug, Clone)]
pub struct TufRepositoryPublisher {
    repo_dir: PathBuf,
    trust_root_id: StoreTrustRootId,
}

impl TufRepositoryPublisher {
    /// Initialize a TUF repository directory on disk.
    pub fn new(
        repo_dir: impl Into<PathBuf>,
        trust_root_id: StoreTrustRootId,
    ) -> Result<Self, StoreError> {
        let repo_dir = repo_dir.into();
        ensure_private_dir(&repo_dir)?;
        Ok(Self {
            repo_dir,
            trust_root_id,
        })
    }

    /// Root directory of the published TUF repository.
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Trust root identifier bound into all published role metadata.
    pub fn trust_root_id(&self) -> &StoreTrustRootId {
        &self.trust_root_id
    }

    /// Build, threshold-sign, and atomically write `1.root.json` (and `root.json`).
    pub fn publish_initial_root(
        &self,
        threshold: u64,
        keys: BTreeMap<u64, String>,
        signers: &[&TufSigningKey],
        expires_at_unix_secs: u64,
    ) -> Result<SignedTufRole<TufRootRole>, StoreError> {
        self.publish_root_version(
            1,
            threshold,
            keys,
            BTreeMap::new(),
            signers,
            expires_at_unix_secs,
        )
    }

    /// Build, threshold-sign (with both old-root and new-root quorums in `signers`), and
    /// atomically write `{version}.root.json` (and update `root.json`).
    pub fn publish_rotated_root(
        &self,
        version: u64,
        threshold: u64,
        new_keys: BTreeMap<u64, String>,
        old_and_new_signers: &[&TufSigningKey],
        expires_at_unix_secs: u64,
    ) -> Result<SignedTufRole<TufRootRole>, StoreError> {
        self.publish_root_version(
            version,
            threshold,
            new_keys,
            BTreeMap::new(),
            old_and_new_signers,
            expires_at_unix_secs,
        )
    }

    /// Build, threshold-sign, and write `{version}.root.json` with optional per-role key maps.
    pub fn publish_root_version(
        &self,
        version: u64,
        threshold: u64,
        keys: BTreeMap<u64, String>,
        role_keys: BTreeMap<TufRoleKind, Vec<u64>>,
        signers: &[&TufSigningKey],
        expires_at_unix_secs: u64,
    ) -> Result<SignedTufRole<TufRootRole>, StoreError> {
        let root_role = TufRootRole::new(
            self.trust_root_id.clone(),
            version,
            threshold,
            expires_at_unix_secs,
            keys,
        )
        .with_role_keys(role_keys);
        root_role.validate()?;

        let signed = SignedTufRole::sign(root_role, signers)?;
        let bytes = signed.to_pretty_json_bytes()?;
        atomic_write_file(
            &self.repo_dir.join(format!("{version}.root.json")),
            &bytes,
            0o600,
        )?;
        atomic_write_file(&self.repo_dir.join("root.json"), &bytes, 0o600)?;
        Ok(signed)
    }

    /// Write a [`PackagedModuleArtifact`] under `repo_dir/artifacts/...` and return its
    /// [`SignedTargetEntry`] ready for [`Self::publish_metadata`].
    pub fn add_packaged_artifact(
        &self,
        packaged: &PackagedModuleArtifact,
    ) -> Result<SignedTargetEntry, StoreError> {
        write_packaged_artifact_to_store(&self.repo_dir, &self.trust_root_id, packaged)
    }

    /// Threshold-sign and write a consistent `(targets.json, snapshot.json, timestamp.json)`
    /// metadata set.
    pub fn publish_metadata(
        &self,
        targets_version: u64,
        snapshot_version: u64,
        timestamp_version: u64,
        targets: Vec<SignedTargetEntry>,
        signers: &[&TufSigningKey],
        expires_at_unix_secs: u64,
    ) -> Result<PublishedTufMetadata, StoreError> {
        let (signed_targets, targets_sha256) =
            self.write_targets(targets_version, targets, signers, expires_at_unix_secs)?;
        let (signed_snapshot, snapshot_sha256) = self.write_snapshot(
            snapshot_version,
            targets_version,
            targets_sha256.clone(),
            signers,
            expires_at_unix_secs,
        )?;
        let (signed_timestamp, _ts_sha256) = self.write_timestamp(
            timestamp_version,
            snapshot_version,
            snapshot_sha256.clone(),
            signers,
            expires_at_unix_secs,
        )?;

        Ok(PublishedTufMetadata {
            targets: signed_targets,
            targets_sha256,
            snapshot: signed_snapshot,
            snapshot_sha256,
            timestamp: signed_timestamp,
        })
    }

    /// Sign and write `targets.json` (plus `{version}.targets.json`), returning
    /// `(SignedTufRole<TufTargetsRole>, targets_sha256)`.
    pub fn write_targets(
        &self,
        version: u64,
        targets: Vec<SignedTargetEntry>,
        signers: &[&TufSigningKey],
        expires_at_unix_secs: u64,
    ) -> Result<(SignedTufRole<TufTargetsRole>, ContentDigest), StoreError> {
        let role = TufTargetsRole::new(
            self.trust_root_id.clone(),
            version,
            expires_at_unix_secs,
            targets,
        );
        role.validate(&self.trust_root_id)?;
        let signed = SignedTufRole::sign(role, signers)?;
        let bytes = signed.to_pretty_json_bytes()?;
        let sha256 = ContentDigest::sha256_of(&bytes);
        atomic_write_file(&self.repo_dir.join("targets.json"), &bytes, 0o600)?;
        atomic_write_file(
            &self.repo_dir.join(format!("{version}.targets.json")),
            &bytes,
            0o600,
        )?;
        Ok((signed, sha256))
    }

    /// Sign and write `snapshot.json` (plus `{version}.snapshot.json`), returning
    /// `(SignedTufRole<TufSnapshotRole>, snapshot_sha256)`.
    pub fn write_snapshot(
        &self,
        version: u64,
        targets_version: u64,
        targets_sha256: ContentDigest,
        signers: &[&TufSigningKey],
        expires_at_unix_secs: u64,
    ) -> Result<(SignedTufRole<TufSnapshotRole>, ContentDigest), StoreError> {
        let role = TufSnapshotRole::new(
            self.trust_root_id.clone(),
            version,
            targets_version,
            targets_sha256,
            expires_at_unix_secs,
        );
        role.validate(&self.trust_root_id)?;
        let signed = SignedTufRole::sign(role, signers)?;
        let bytes = signed.to_pretty_json_bytes()?;
        let sha256 = ContentDigest::sha256_of(&bytes);
        atomic_write_file(&self.repo_dir.join("snapshot.json"), &bytes, 0o600)?;
        atomic_write_file(
            &self.repo_dir.join(format!("{version}.snapshot.json")),
            &bytes,
            0o600,
        )?;
        Ok((signed, sha256))
    }

    /// Sign and write `timestamp.json`, returning `(SignedTufRole<TufTimestampRole>, timestamp_sha256)`.
    pub fn write_timestamp(
        &self,
        version: u64,
        snapshot_version: u64,
        snapshot_sha256: ContentDigest,
        signers: &[&TufSigningKey],
        expires_at_unix_secs: u64,
    ) -> Result<(SignedTufRole<TufTimestampRole>, ContentDigest), StoreError> {
        let role = TufTimestampRole::new(
            self.trust_root_id.clone(),
            version,
            snapshot_version,
            snapshot_sha256,
            expires_at_unix_secs,
        );
        role.validate(&self.trust_root_id)?;
        let signed = SignedTufRole::sign(role, signers)?;
        let bytes = signed.to_pretty_json_bytes()?;
        let sha256 = ContentDigest::sha256_of(&bytes);
        atomic_write_file(&self.repo_dir.join("timestamp.json"), &bytes, 0o600)?;
        Ok((signed, sha256))
    }

    /// Resolve the on-disk path of an artifact given its `archive_rel_path`.
    pub fn artifact_path(&self, archive_rel_path: &RelativeResourcePath) -> PathBuf {
        self.repo_dir.join(archive_rel_path.as_str())
    }
}
