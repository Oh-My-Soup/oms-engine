//! Builds the OCI blobs of a packaged module.

use std::collections::BTreeMap;

use oms_contracts::{ArtifactDigest, ContentDigest, RelativeResourcePath, StoreTrustRootId};

use super::{
    attestation::{OciAttestationEnvelope, OciAuthAnchor, OciTrustRoot},
    image_manifest::{
        ANNOTATION_OMS_MANIFEST_SHA256, ANNOTATION_OMS_MODULE_ID, ANNOTATION_OMS_MODULE_VERSION,
        ANNOTATION_OMS_TARGET_TRIPLE, OCI_IMAGE_MANIFEST_MEDIA_TYPE, OCI_MANIFEST_SCHEMA_VERSION,
        OMS_MODULE_CONFIG_MEDIA_TYPE, OMS_MODULE_LAYER_MEDIA_TYPE, OMS_MODULE_MANIFEST_MEDIA_TYPE,
        OciDescriptor, OciImageManifest, OciModuleConfig,
    },
    reference::{OciArtifactRef, validate_oci_repository_path},
};
use crate::{
    error::StoreError,
    trust::{PackagedModuleArtifact, SignedTargetEntry, StoreKeypair},
    tuf::{canonical_tuf_json_bytes, validate_relative_path_with_kernel},
};

/// Complete publishable OCI Distribution v1.1 module bundle produced by
/// [`build_oci_module_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciModuleBundle {
    pub repository: String,
    pub config: OciModuleConfig,
    pub config_bytes: Vec<u8>,
    pub config_digest: ContentDigest,
    pub layer_bytes: Vec<u8>,
    pub layer_digest: ArtifactDigest,
    pub manifest: OciImageManifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_digest: ContentDigest,
    pub signed_target: SignedTargetEntry,
    pub attestation: OciAttestationEnvelope,
    pub trust_root: OciTrustRoot,
}

impl OciModuleBundle {
    /// Construct a pinned [`OciArtifactRef`] pointing to this bundle on `registry_host_port`
    /// (e.g. `"127.0.0.1:5000"` or `"ghcr.io"`).
    pub fn artifact_ref(&self, registry_host_port: &str) -> Result<OciArtifactRef, StoreError> {
        let uri = format!(
            "oci://{}/{}@sha256:{}",
            registry_host_port.trim(),
            self.repository,
            self.manifest_digest.as_hex()
        );
        OciArtifactRef::parse(&uri)
    }

    /// Format the canonical digest-pinned `oci://...` URI for `registry_host_port`.
    pub fn pinned_uri(&self, registry_host_port: &str) -> Result<String, StoreError> {
        Ok(self.artifact_ref(registry_host_port)?.to_uri())
    }

    /// Construct the [`OciAuthAnchor::SignedTargetAttestation`] for this signed bundle.
    pub fn signed_auth_anchor(&self) -> OciAuthAnchor {
        OciAuthAnchor::SignedTargetAttestation {
            trusted_root: self.trust_root.clone(),
            signed_entry: self.attestation.clone(),
        }
    }
}

/// Package a [`PackagedModuleArtifact`] (`.tar.gz`) into a deterministic OCI Distribution v1.1
/// config blob + module layer + `OciImageManifest` + Ed25519-signed [`OciAttestationEnvelope`].
pub fn build_oci_module_bundle(
    oci_repository: &str,
    trust_root_id: &StoreTrustRootId,
    packaged: &PackagedModuleArtifact,
    signing_keypair: &StoreKeypair,
    issued_at_unix_secs: u64,
) -> Result<OciModuleBundle, StoreError> {
    validate_oci_repository_path(oci_repository, oci_repository)?;

    let config = OciModuleConfig {
        module_id: packaged.manifest.module_id.as_str().to_owned(),
        publisher_id: packaged.manifest.publisher_id.as_str().to_owned(),
        version: packaged.manifest.module_package_version.clone(),
        target_triple: packaged.manifest.target_triple.clone(),
        transport: packaged.manifest.transport,
        trust_class: packaged.manifest.trust_class,
        entrypoint_rel_path: packaged.entrypoint_rel_path.clone(),
        manifest_sha256: packaged.manifest_sha256.clone(),
    };
    let config_bytes = canonical_tuf_json_bytes(&config)?;
    let config_digest = ContentDigest::sha256_of(&config_bytes);

    let layer_bytes = packaged.archive_bytes.clone();
    let layer_digest = packaged.artifact_digest.clone();
    let actual_layer_digest = ArtifactDigest::sha256_of(&layer_bytes);
    if actual_layer_digest != layer_digest {
        return Err(StoreError::DigestMismatch {
            subject: "PackagedModuleArtifact archive_bytes".to_owned(),
            expected: layer_digest.as_hex().to_owned(),
            actual: actual_layer_digest.as_hex().to_owned(),
        });
    }

    let config_descriptor = OciDescriptor {
        media_type: OMS_MODULE_CONFIG_MEDIA_TYPE.to_owned(),
        digest: format!("sha256:{}", config_digest.as_hex()),
        size: config_bytes.len() as u64,
        annotations: BTreeMap::new(),
    };

    let mut layer_annotations = BTreeMap::new();
    layer_annotations.insert(
        "org.opencontainers.image.title".to_owned(),
        format!(
            "{}-{}-{}.tar.gz",
            packaged.manifest.module_id,
            packaged.manifest.module_package_version,
            packaged.manifest.target_triple
        ),
    );
    let layer_descriptor = OciDescriptor {
        media_type: OMS_MODULE_LAYER_MEDIA_TYPE.to_owned(),
        digest: format!("sha256:{}", layer_digest.as_hex()),
        size: layer_bytes.len() as u64,
        annotations: layer_annotations,
    };

    let mut manifest_annotations = BTreeMap::new();
    manifest_annotations.insert(
        ANNOTATION_OMS_MODULE_ID.to_owned(),
        packaged.manifest.module_id.as_str().to_owned(),
    );
    manifest_annotations.insert(
        ANNOTATION_OMS_MODULE_VERSION.to_owned(),
        packaged.manifest.module_package_version.to_string(),
    );
    manifest_annotations.insert(
        ANNOTATION_OMS_TARGET_TRIPLE.to_owned(),
        packaged.manifest.target_triple.as_str().to_owned(),
    );
    manifest_annotations.insert(
        ANNOTATION_OMS_MANIFEST_SHA256.to_owned(),
        packaged.manifest_sha256.as_hex().to_owned(),
    );

    let manifest = OciImageManifest {
        schema_version: OCI_MANIFEST_SCHEMA_VERSION,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_owned()),
        artifact_type: Some(OMS_MODULE_MANIFEST_MEDIA_TYPE.to_owned()),
        config: config_descriptor,
        layers: vec![layer_descriptor],
        annotations: manifest_annotations,
    };
    let _ = manifest.validate_and_locate_module_layer()?;

    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    manifest_bytes.push(b'\n');
    let manifest_digest = ContentDigest::sha256_of(&manifest_bytes);

    let archive_rel_path =
        RelativeResourcePath::parse(format!("blobs/sha256/{}.tar.gz", layer_digest.as_hex()))?;
    let _ = validate_relative_path_with_kernel(archive_rel_path.as_str(), &[])?;

    let signed_target = SignedTargetEntry {
        store_trust_root_id: trust_root_id.clone(),
        publisher_id: packaged.manifest.publisher_id.clone(),
        module_id: packaged.manifest.module_id.clone(),
        version: packaged.manifest.module_package_version.clone(),
        target_triple: packaged.manifest.target_triple.clone(),
        transport: packaged.manifest.transport,
        trust_class: packaged.manifest.trust_class,
        artifact_digest: layer_digest.clone(),
        archive_rel_path,
        entrypoint_rel_path: packaged.entrypoint_rel_path.clone(),
        manifest_sha256: packaged.manifest_sha256.clone(),
        requested_capabilities: packaged.requested_capabilities.clone(),
    };

    let attestation = OciAttestationEnvelope::sign(
        oci_repository,
        manifest_digest.clone(),
        signed_target.clone(),
        issued_at_unix_secs,
        signing_keypair,
    )?;
    let trust_root = OciTrustRoot::new(trust_root_id.clone(), signing_keypair.public_key_hex())?;

    Ok(OciModuleBundle {
        repository: oci_repository.to_owned(),
        config,
        config_bytes,
        config_digest,
        layer_bytes,
        layer_digest,
        manifest,
        manifest_bytes,
        manifest_digest,
        signed_target,
        attestation,
        trust_root,
    })
}
