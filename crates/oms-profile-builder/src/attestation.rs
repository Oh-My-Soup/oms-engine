//! Reproducible `TCB_BUILD_ATTESTATION.json` generation, RFC 8785-style canonical JSON
//! self-digesting, and strict Ed25519 signature creation & verification
//! (RFC-0001 v5 §4.3, §5.2, §7 Phase 3).

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use oms_contracts::{ArtifactDigest, ModuleTransport, TrustClass};
use serde::{Deserialize, Serialize};

use crate::{
    error::ProfileBuildError,
    spec::{PROFILE_KIND_LINKAGE_PROBE_ATTESTATION, PROFILE_KIND_RUNTIME_LINKAGE_PROBE},
    tcb_audit::sha256_hex,
};

fn default_profile_kind() -> String {
    PROFILE_KIND_LINKAGE_PROBE_ATTESTATION.to_owned()
}

/// Schema version for `TCB_BUILD_ATTESTATION.json`.
pub const ATTESTATION_SCHEMA_VERSION: &str = "0.1.0";

/// Domain separator prepended to canonical attestation payload bytes prior to Ed25519 signing.
pub const ATTESTATION_SIGNING_DOMAIN: &[u8] = b"oms-tcb-build-attestation:v1\0";

/// Attested TCB record for a statically linked Rust crate (`TrustedStatic`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent field of the public, serialized attestation record"
)]
pub struct StaticTcbCrateRecord {
    pub module_id: String,
    pub slot: String,
    pub crate_name: String,
    pub crate_version: String,
    pub tree_sha256: String,
    pub forbids_unsafe: bool,
    pub allow_unsafe_in_tcb: bool,
    pub has_build_rs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_script_sha256: Option<String>,
    pub is_proc_macro: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_constructor_expr: Option<String>,
}

/// Attested record for a bundled `ConfinedComponent` (`.wasm`) or `ConfinedNative` artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundledConfinedArtifactRecord {
    pub module_id: String,
    pub slot: String,
    pub trust_class: TrustClass,
    pub transport: ModuleTransport,
    pub sha256: String,
    pub byte_len: u64,
    pub bundled_rel_path: String,
}

/// Detached-style embedded Ed25519 signature block inside `TCB_BUILD_ATTESTATION.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationSignature {
    pub algorithm: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// Unsigned canonical payload over which `attestation_sha256` and `signature` are computed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbBuildAttestationPayload {
    pub attestation_schema_version: String,
    pub profile_schema_version: String,
    #[serde(default = "default_profile_kind")]
    pub profile_kind: String,
    pub profile_name: String,
    pub binary_name: String,
    pub rustc_version: String,
    pub verus_kernel_tree_sha256: String,
    pub core_tcb_crates: BTreeMap<String, String>,
    pub static_tcb_crates: Vec<StaticTcbCrateRecord>,
    pub bundled_confined_artifacts: Vec<BundledConfinedArtifactRecord>,
    /// Deterministic domain-separated `workspace_tcb_digest` binding
    /// `OPERATIONAL_RUNTIME_MANIFEST.json` directly into this signed attestation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_tcb_digest: Option<String>,
}

/// Complete `TCB_BUILD_ATTESTATION.json` document binding profile identity, compiler version,
/// Verus kernel Merkle SHA-256, static TCB crate audits, bundled confined artifact digests,
/// optional operational runtime `workspace_tcb_digest`, canonical SHA-256 self-digest, and
/// optional Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbBuildAttestation {
    pub attestation_schema_version: String,
    pub profile_schema_version: String,
    #[serde(default = "default_profile_kind")]
    pub profile_kind: String,
    pub profile_name: String,
    pub binary_name: String,
    pub rustc_version: String,
    pub verus_kernel_tree_sha256: String,
    pub core_tcb_crates: BTreeMap<String, String>,
    pub static_tcb_crates: Vec<StaticTcbCrateRecord>,
    pub bundled_confined_artifacts: Vec<BundledConfinedArtifactRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_tcb_digest: Option<String>,
    pub attestation_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<AttestationSignature>,
}

impl TcbBuildAttestation {
    /// Construct an attestation from `payload`, computing its canonical SHA-256 self-digest
    /// and optionally signing with `signing_key` (pure deterministic RFC 8032 Ed25519).
    pub(crate) fn build_and_sign(
        mut payload: TcbBuildAttestationPayload,
        signing_key: Option<&SigningKey>,
    ) -> Result<Self, ProfileBuildError> {
        // Canonicalize vector ordering so digest & JSON output are 100% reproducible.
        payload.static_tcb_crates.sort_by(|left, right| {
            (&left.crate_name, &left.module_id, &left.slot).cmp(&(
                &right.crate_name,
                &right.module_id,
                &right.slot,
            ))
        });
        payload.bundled_confined_artifacts.sort_by(|left, right| {
            (&left.module_id, &left.sha256, &left.slot).cmp(&(
                &right.module_id,
                &right.sha256,
                &right.slot,
            ))
        });

        let payload_val = serde_json::to_value(&payload)
            .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
        let canonical_bytes = canonical_json_bytes(&payload_val)?;
        let attestation_sha256 = sha256_hex(&canonical_bytes);

        let signature = signing_key.map(|sk| {
            let msg = build_signing_message(&canonical_bytes);
            let sig: Signature = sk.sign(&msg);
            let vk: VerifyingKey = sk.verifying_key();
            AttestationSignature {
                algorithm: "ed25519".to_owned(),
                public_key_hex: hex::encode(vk.to_bytes()),
                signature_hex: hex::encode(sig.to_bytes()),
            }
        });

        Ok(Self {
            attestation_schema_version: payload.attestation_schema_version,
            profile_schema_version: payload.profile_schema_version,
            profile_kind: payload.profile_kind,
            profile_name: payload.profile_name,
            binary_name: payload.binary_name,
            rustc_version: payload.rustc_version,
            verus_kernel_tree_sha256: payload.verus_kernel_tree_sha256,
            core_tcb_crates: payload.core_tcb_crates,
            static_tcb_crates: payload.static_tcb_crates,
            bundled_confined_artifacts: payload.bundled_confined_artifacts,
            workspace_tcb_digest: payload.workspace_tcb_digest,
            attestation_sha256,
            signature,
        })
    }

    /// Extract the unsigned payload view for canonical digesting and signature verification.
    fn to_payload(&self) -> TcbBuildAttestationPayload {
        TcbBuildAttestationPayload {
            attestation_schema_version: self.attestation_schema_version.clone(),
            profile_schema_version: self.profile_schema_version.clone(),
            profile_kind: self.profile_kind.clone(),
            profile_name: self.profile_name.clone(),
            binary_name: self.binary_name.clone(),
            rustc_version: self.rustc_version.clone(),
            verus_kernel_tree_sha256: self.verus_kernel_tree_sha256.clone(),
            core_tcb_crates: self.core_tcb_crates.clone(),
            static_tcb_crates: self.static_tcb_crates.clone(),
            bundled_confined_artifacts: self.bundled_confined_artifacts.clone(),
            workspace_tcb_digest: self.workspace_tcb_digest.clone(),
        }
    }

    /// Parse a `TCB_BUILD_ATTESTATION.json` string (does not verify signature automatically;
    /// call [`Self::verify`] to validate integrity and optional Ed25519 key).
    pub fn from_json_str(input: &str) -> Result<Self, ProfileBuildError> {
        serde_json::from_str(input).map_err(|error| ProfileBuildError::JsonError(error.to_string()))
    }

    /// Render deterministic pretty JSON with a trailing newline.
    pub(crate) fn to_deterministic_json_string(&self) -> Result<String, ProfileBuildError> {
        let mut json = serde_json::to_string_pretty(self)
            .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
        json.push('\n');
        Ok(json)
    }

    /// Verify `attestation_sha256` canonical self-digest and Ed25519 signature.
    ///
    /// - Recomputes `attestation_sha256` over the canonical payload JSON and rejects any tamper.
    /// - If `expected_verifying_key` is `Some(vk)`, requires an Ed25519 signature matching `vk`
    ///   and verifies it via `VerifyingKey::verify_strict`.
    /// - If `expected_verifying_key` is `None` and a `signature` block is present, still verifies
    ///   the embedded signature strictly against `signature.public_key_hex`.
    pub fn verify(
        &self,
        expected_verifying_key: Option<&VerifyingKey>,
    ) -> Result<(), ProfileBuildError> {
        ArtifactDigest::from_hex(&self.attestation_sha256).map_err(|error| {
            ProfileBuildError::AttestationVerificationFailed(format!(
                "malformed attestation_sha256: {error}"
            ))
        })?;
        ArtifactDigest::from_hex(&self.verus_kernel_tree_sha256).map_err(|error| {
            ProfileBuildError::AttestationVerificationFailed(format!(
                "malformed verus_kernel_tree_sha256: {error}"
            ))
        })?;
        if self.profile_kind == PROFILE_KIND_RUNTIME_LINKAGE_PROBE {
            let Some(ref digest_hex) = self.workspace_tcb_digest else {
                return Err(ProfileBuildError::AttestationVerificationFailed(
                    "runtime_linkage_probe attestation must bind workspace_tcb_digest".to_owned(),
                ));
            };
            ArtifactDigest::from_hex(digest_hex).map_err(|error| {
                ProfileBuildError::AttestationVerificationFailed(format!(
                    "malformed workspace_tcb_digest: {error}"
                ))
            })?;
        } else if let Some(ref digest_hex) = self.workspace_tcb_digest {
            ArtifactDigest::from_hex(digest_hex).map_err(|error| {
                ProfileBuildError::AttestationVerificationFailed(format!(
                    "malformed workspace_tcb_digest: {error}"
                ))
            })?;
        }

        let payload_val = serde_json::to_value(self.to_payload())
            .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
        let canonical_bytes = canonical_json_bytes(&payload_val)?;
        let recomputed_sha = sha256_hex(&canonical_bytes);
        if recomputed_sha != self.attestation_sha256 {
            return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                "attestation_sha256 mismatch: recorded {}, recomputed {recomputed_sha}",
                self.attestation_sha256
            )));
        }

        match (&self.signature, expected_verifying_key) {
            (None, Some(_)) => Err(ProfileBuildError::AttestationVerificationFailed(
                "expected Ed25519 signature on attestation, found unsigned attestation".to_owned(),
            )),
            (None, None) => Ok(()),
            (Some(sig_block), maybe_expected_vk) => {
                if sig_block.algorithm != "ed25519" {
                    return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                        "unsupported signature algorithm `{}`",
                        sig_block.algorithm
                    )));
                }
                let pk_bytes_vec = hex::decode(&sig_block.public_key_hex).map_err(|error| {
                    ProfileBuildError::AttestationVerificationFailed(format!(
                        "invalid public_key_hex: {error}"
                    ))
                })?;
                let pk_bytes: [u8; 32] = pk_bytes_vec.try_into().map_err(|bytes: Vec<u8>| {
                    ProfileBuildError::AttestationVerificationFailed(format!(
                        "Ed25519 public key must be 32 bytes, found {}",
                        bytes.len()
                    ))
                })?;
                let embedded_vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|error| {
                    ProfileBuildError::AttestationVerificationFailed(format!(
                        "invalid Ed25519 public key: {error}"
                    ))
                })?;

                if let Some(expected_vk) = maybe_expected_vk {
                    if expected_vk.to_bytes() != embedded_vk.to_bytes() {
                        return Err(ProfileBuildError::AttestationVerificationFailed(
                            "attestation signer public key does not match expected trusted key"
                                .to_owned(),
                        ));
                    }
                }

                let sig_bytes_vec = hex::decode(&sig_block.signature_hex).map_err(|error| {
                    ProfileBuildError::AttestationVerificationFailed(format!(
                        "invalid signature_hex: {error}"
                    ))
                })?;
                let sig = Signature::from_slice(&sig_bytes_vec).map_err(|error| {
                    ProfileBuildError::AttestationVerificationFailed(format!(
                        "invalid Ed25519 signature length: {error}"
                    ))
                })?;

                let msg = build_signing_message(&canonical_bytes);
                embedded_vk.verify_strict(&msg, &sig).map_err(|error| {
                    ProfileBuildError::AttestationVerificationFailed(format!(
                        "Ed25519 signature verification failed: {error}"
                    ))
                })?;
                Ok(())
            }
        }
    }
}

fn build_signing_message(canonical_payload_bytes: &[u8]) -> Vec<u8> {
    [ATTESTATION_SIGNING_DOMAIN, canonical_payload_bytes].concat()
}

/// Serialize a [`serde_json::Value`] into deterministic compact canonical JSON bytes
/// with lexicographically sorted object keys at every nesting level.
pub fn canonical_json_bytes(value: &serde_json::Value) -> Result<Vec<u8>, ProfileBuildError> {
    let mut out = Vec::new();
    write_canonical_json_value(value, &mut out)?;
    Ok(out)
}

fn write_canonical_json_value(
    value: &serde_json::Value,
    out: &mut Vec<u8>,
) -> Result<(), ProfileBuildError> {
    match value {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {
            let encoded = serde_json::to_vec(value)
                .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
            out.extend_from_slice(&encoded);
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_value(item, out)?;
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(key, _)| key.as_str());
            out.push(b'{');
            for (idx, (key, value)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let key_bytes = serde_json::to_vec(key)
                    .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
                out.extend_from_slice(&key_bytes);
                out.push(b':');
                write_canonical_json_value(value, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}
