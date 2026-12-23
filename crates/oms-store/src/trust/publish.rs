//! Writes artifacts and the signed index of a local store.

use std::path::Path;

use oms_contracts::{ArtifactDigest, RelativeResourcePath, StoreTrustRootId};
use oms_platform_fs_safe::{ConfinedRoot, validate_relative_path};

use super::{
    package::PackagedModuleArtifact,
    signed_index::{
        STORE_INDEX_FILENAME, STORE_INDEX_SCHEMA_VERSION, STORE_INDEX_SIG_FILENAME,
        SignedTargetEntry, StoreIndex,
    },
    signing::StoreKeypair,
    store_source::{TrustedStoreRoot, reject_remote_store_uri},
};
use crate::{
    archive_limits::MAX_ARCHIVE_BYTES,
    durable_files::{atomic_write_file, ensure_private_dir},
    error::StoreError,
};

impl PackagedModuleArtifact {
    /// Describe this artifact as a target of the store `trust_root_id`, without writing anything.
    ///
    /// Fails if the module ID, the version or the target triple cannot be part of a path.
    pub fn signed_target(
        &self,
        trust_root_id: &StoreTrustRootId,
    ) -> Result<SignedTargetEntry, StoreError> {
        let rel_str = format!(
            "artifacts/{}/{}/{}/{}-{}-{}.tar.gz",
            self.manifest.module_id.as_str(),
            self.manifest.module_package_version,
            self.manifest.target_triple.as_str(),
            self.manifest.module_id.as_str(),
            self.manifest.module_package_version,
            self.manifest.target_triple.as_str(),
        );
        let archive_rel_path = RelativeResourcePath::parse(&rel_str)?;
        let _ = validate_relative_path(archive_rel_path.as_str())?;

        Ok(SignedTargetEntry {
            store_trust_root_id: trust_root_id.clone(),
            publisher_id: self.manifest.publisher_id.clone(),
            module_id: self.manifest.module_id.clone(),
            version: self.manifest.module_package_version.clone(),
            target_triple: self.manifest.target_triple.clone(),
            transport: self.manifest.transport,
            trust_class: self.manifest.trust_class,
            artifact_digest: self.artifact_digest.clone(),
            archive_rel_path,
            entrypoint_rel_path: self.entrypoint_rel_path.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            requested_capabilities: self.requested_capabilities.clone(),
        })
    }
}

/// Write a [`PackagedModuleArtifact`] under `store_root_dir/artifacts/...` and construct
/// the corresponding [`SignedTargetEntry`] ready for [`sign_local_store`].
pub fn write_packaged_artifact_to_store(
    store_root_dir: &Path,
    trust_root_id: &StoreTrustRootId,
    packaged: &PackagedModuleArtifact,
) -> Result<SignedTargetEntry, StoreError> {
    let target = packaged.signed_target(trust_root_id)?;
    let dest = store_root_dir.join(target.archive_rel_path.as_str());
    if let Some(parent) = dest.parent() {
        ensure_private_dir(parent)?;
    }
    atomic_write_file(&dest, &packaged.archive_bytes)?;
    Ok(target)
}

/// Validate all target artifacts inside `store_root_dir`, write canonical `store-index.json`
/// and detached Ed25519 `store-index.sig` atomically, and return the resulting
/// `(TrustedStoreRoot, StoreIndex, signature_hex)`.
pub fn sign_local_store(
    store_root_dir: &Path,
    trust_root_id: StoreTrustRootId,
    keypair: &StoreKeypair,
    mut targets: Vec<SignedTargetEntry>,
    published_at_unix_secs: u64,
) -> Result<(TrustedStoreRoot, StoreIndex, String), StoreError> {
    reject_remote_store_uri(&store_root_dir.to_string_lossy())?;
    ensure_private_dir(store_root_dir)?;

    targets.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
    let index = StoreIndex {
        schema_version: STORE_INDEX_SCHEMA_VERSION,
        store_trust_root_id: trust_root_id.clone(),
        published_at_unix_secs,
        targets,
    };
    index.validate()?;

    // Verify every referenced archive exists beneath `store_root_dir` and matches its SHA-256
    // digest BEFORE signing the store index.
    let confined_store = ConfinedRoot::open(store_root_dir)?;
    for target in &index.targets {
        let read = confined_store
            .read_file_bounded(target.archive_rel_path.as_str(), MAX_ARCHIVE_BYTES)?;
        if read.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "artifact '{}' exceeds max local artifact size ({MAX_ARCHIVE_BYTES} bytes)",
                target.archive_rel_path
            )));
        }
        let actual = ArtifactDigest::sha256_of(&read.bytes);
        if actual != target.artifact_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!("store artifact '{}'", target.archive_rel_path),
                expected: target.artifact_digest.as_hex().to_owned(),
                actual: actual.as_hex().to_owned(),
            });
        }
    }

    let canonical_bytes = index.canonical_json_bytes()?;
    let sig_hex = keypair.sign_bytes(&canonical_bytes);

    atomic_write_file(&store_root_dir.join(STORE_INDEX_FILENAME), &canonical_bytes)?;
    let sig_file_content = format!("{sig_hex}\n");
    atomic_write_file(
        &store_root_dir.join(STORE_INDEX_SIG_FILENAME),
        sig_file_content.as_bytes(),
    )?;

    let trusted_root = TrustedStoreRoot::new(
        trust_root_id,
        keypair.public_key_hex(),
        store_root_dir.to_path_buf(),
    )?;

    Ok((trusted_root, index, sig_hex))
}
