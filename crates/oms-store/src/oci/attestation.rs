//! What authenticates an OCI artifact: a signed attestation or a verified TUF catalog.

use oms_contracts::{ArtifactDigest, ContentDigest, StoreTrustRootId};
use serde::{Deserialize, Serialize};

use super::reference::{OciArtifactRef, validate_oci_repository_path};
use crate::{
    clock::now_unix_secs,
    error::StoreError,
    trust::{
        SignedTargetEntry, StoreKeypair, TrustedStoreRoot, decode_verifying_key,
        verify_ed25519_signature,
    },
    tuf::{VerifiedTufCatalog, canonical_tuf_json_bytes, validate_relative_path_with_kernel},
};

/// Schema version for [`OciAttestationEnvelope`].
pub const OCI_ATTESTATION_SCHEMA_VERSION: u32 = 1;

/// Independently bootstrapped Ed25519 trust root used to verify [`OciAttestationEnvelope`]s.
///
/// Configured exclusively from trusted local user/admin configuration — never from an
/// untrusted project repository's `oms.lock` or unverified registry headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciTrustRoot {
    pub trust_root_id: StoreTrustRootId,
    pub public_key_hex: String,
}

impl OciTrustRoot {
    /// Construct and validate an [`OciTrustRoot`] with a 32-byte Ed25519 verifying key.
    pub fn new(
        trust_root_id: StoreTrustRootId,
        public_key_hex: impl Into<String>,
    ) -> Result<Self, StoreError> {
        let public_key_hex = public_key_hex.into();
        let _ = decode_verifying_key(&public_key_hex)?;
        Ok(Self {
            trust_root_id,
            public_key_hex,
        })
    }

    /// Derive an [`OciTrustRoot`] from an existing [`TrustedStoreRoot`].
    pub fn from_trusted_store_root(root: &TrustedStoreRoot) -> Result<Self, StoreError> {
        Self::new(root.trust_root_id.clone(), root.public_key_hex.clone())
    }
}

#[derive(Debug, Clone, Serialize)]
struct UnsignedOciAttestationPayload<'a> {
    schema_version: u32,
    oci_repository: &'a str,
    oci_manifest_digest: &'a ContentDigest,
    oci_layer_digest: &'a ArtifactDigest,
    target: &'a SignedTargetEntry,
    issued_at_unix_secs: u64,
}

/// Ed25519-signed attestation envelope binding an immutable OCI manifest digest + layer digest
/// to an OMS [`SignedTargetEntry`] (`ModuleIdentity`, `manifest_sha256`, `requested_capabilities`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciAttestationEnvelope {
    pub schema_version: u32,
    pub oci_repository: String,
    pub oci_manifest_digest: ContentDigest,
    pub oci_layer_digest: ArtifactDigest,
    pub target: SignedTargetEntry,
    pub issued_at_unix_secs: u64,
    pub signature_hex: String,
}

impl OciAttestationEnvelope {
    /// Deterministically sign an [`OciAttestationEnvelope`] with `keypair`.
    pub fn sign(
        oci_repository: impl Into<String>,
        oci_manifest_digest: ContentDigest,
        target: SignedTargetEntry,
        issued_at_unix_secs: u64,
        keypair: &StoreKeypair,
    ) -> Result<Self, StoreError> {
        let oci_repository = oci_repository.into();
        validate_oci_repository_path(&oci_repository, &oci_repository)?;
        validate_relative_path_with_kernel(target.entrypoint_rel_path.as_str(), &[])?;

        let oci_layer_digest = target.artifact_digest.clone();
        let payload = UnsignedOciAttestationPayload {
            schema_version: OCI_ATTESTATION_SCHEMA_VERSION,
            oci_repository: &oci_repository,
            oci_manifest_digest: &oci_manifest_digest,
            oci_layer_digest: &oci_layer_digest,
            target: &target,
            issued_at_unix_secs,
        };
        let canonical_bytes = canonical_tuf_json_bytes(&payload)?;
        let signature_hex = keypair.sign_bytes(&canonical_bytes);

        Ok(Self {
            schema_version: OCI_ATTESTATION_SCHEMA_VERSION,
            oci_repository,
            oci_manifest_digest,
            oci_layer_digest,
            target,
            issued_at_unix_secs,
            signature_hex,
        })
    }

    /// Authenticate this attestation against `trusted_root` and verify exact cryptographic
    /// binding to `oci_ref` (`repository` + `manifest_digest`) and `target.artifact_digest`.
    pub fn verify(
        &self,
        trusted_root: &OciTrustRoot,
        oci_ref: &OciArtifactRef,
    ) -> Result<&SignedTargetEntry, StoreError> {
        if self.schema_version != OCI_ATTESTATION_SCHEMA_VERSION {
            return Err(StoreError::OciManifestInvalid(format!(
                "unsupported OCI attestation schema_version {}, expected {}",
                self.schema_version, OCI_ATTESTATION_SCHEMA_VERSION
            )));
        }
        if self.target.store_trust_root_id != trusted_root.trust_root_id {
            return Err(StoreError::InvalidTrustRoot(format!(
                "OCI attestation target trust_root_id '{}' does not match configured trust root '{}'",
                self.target.store_trust_root_id, trusted_root.trust_root_id
            )));
        }
        if self.oci_layer_digest != self.target.artifact_digest {
            return Err(StoreError::DigestMismatch {
                subject: "OCI attestation layer digest vs target artifact_digest".to_owned(),
                expected: self.target.artifact_digest.as_hex().to_owned(),
                actual: self.oci_layer_digest.as_hex().to_owned(),
            });
        }

        // Verify detached Ed25519 signature over canonical unsigned payload FIRST.
        let payload = UnsignedOciAttestationPayload {
            schema_version: self.schema_version,
            oci_repository: &self.oci_repository,
            oci_manifest_digest: &self.oci_manifest_digest,
            oci_layer_digest: &self.oci_layer_digest,
            target: &self.target,
            issued_at_unix_secs: self.issued_at_unix_secs,
        };
        let canonical_bytes = canonical_tuf_json_bytes(&payload)?;
        verify_ed25519_signature(
            &trusted_root.public_key_hex,
            &canonical_bytes,
            &self.signature_hex,
        )?;

        if self.oci_repository != oci_ref.repository {
            return Err(StoreError::OciManifestInvalid(format!(
                "OCI attestation repository '{}' does not match requested OCI repository '{}'",
                self.oci_repository, oci_ref.repository
            )));
        }
        if self.oci_manifest_digest != oci_ref.manifest_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!("OCI manifest digest against attestation for '{oci_ref}'"),
                expected: self.oci_manifest_digest.as_hex().to_owned(),
                actual: oci_ref.manifest_digest.as_hex().to_owned(),
            });
        }

        validate_relative_path_with_kernel(self.target.entrypoint_rel_path.as_str(), &[])?;
        Ok(&self.target)
    }
}

/// Cryptographic trust anchor authenticating an OCI pull (`R20`, `R21`).
///
/// An OCI registry itself is treated as an untrusted content-addressed blob transport; every
/// pull MUST be anchored either by a Verus-verified TUF `Targets` catalog or by an Ed25519-signed
/// target attestation under an independently bootstrapped [`OciTrustRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "public variant fields; boxing them would break callers that build or match them"
)]
pub enum OciAuthAnchor {
    /// Target metadata & layer SHA-256 authenticated by a verified TUF `Targets` catalog.
    VerifiedTufTarget {
        catalog: VerifiedTufCatalog,
        target: SignedTargetEntry,
    },
    /// Target metadata, manifest SHA-256, and layer SHA-256 authenticated by an Ed25519-signed
    /// [`OciAttestationEnvelope`].
    SignedTargetAttestation {
        trusted_root: OciTrustRoot,
        signed_entry: OciAttestationEnvelope,
    },
}

impl OciAuthAnchor {
    /// Authenticate the anchor for `oci_ref` at current wall-clock time and return the
    /// verified [`SignedTargetEntry`].
    pub fn verify_for_ref(
        &self,
        oci_ref: &OciArtifactRef,
    ) -> Result<SignedTargetEntry, StoreError> {
        self.verify_for_ref_at(oci_ref, now_unix_secs())
    }

    /// Authenticate the anchor for `oci_ref` at an explicit `now_unix_secs` timestamp
    /// and return the verified [`SignedTargetEntry`].
    pub fn verify_for_ref_at(
        &self,
        oci_ref: &OciArtifactRef,
        now_unix_secs: u64,
    ) -> Result<SignedTargetEntry, StoreError> {
        match self {
            Self::VerifiedTufTarget { catalog, target } => {
                catalog.verify_quorum_at(now_unix_secs)?;
                let expected_root_id = &catalog.current_root.signed.store_trust_root_id;
                if &target.store_trust_root_id != expected_root_id {
                    return Err(StoreError::InvalidTrustRoot(format!(
                        "TUF target trust_root_id '{}' disagrees with TUF root '{}'",
                        target.store_trust_root_id, expected_root_id
                    )));
                }
                if !catalog.targets.signed.targets.contains(target) {
                    return Err(StoreError::TargetNotFound {
                        module_id: target.module_id.as_str().to_owned(),
                        version: Some(target.version.to_string()),
                        target_triple: target.target_triple.as_str().to_owned(),
                    });
                }
                validate_relative_path_with_kernel(target.entrypoint_rel_path.as_str(), &[])?;
                Ok(target.clone())
            }
            Self::SignedTargetAttestation {
                trusted_root,
                signed_entry,
            } => {
                let _ = decode_verifying_key(&trusted_root.public_key_hex)?;
                Ok(signed_entry.verify(trusted_root, oci_ref)?.clone())
            }
        }
    }
}
