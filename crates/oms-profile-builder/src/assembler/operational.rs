//! Operational runtime profile build manifest, workspace Cargo profile spec, and workspace TCB
//! digest verification (`ProfileBuildKind::OperationalRuntime`, `[P1-06]`).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use oms_contracts::ArtifactDigest;
use serde::{Deserialize, Serialize};

use super::bundle::{AssembleOptions, AssembledProfileReport, assemble_profile_bundle_with_kind};
use crate::{
    attestation::{TcbBuildAttestation, canonical_json_bytes},
    error::ProfileBuildError,
    opt_in::TcbOptInManifest,
    spec::{ProfileBuildKind, ProfileSpec},
    tcb_audit::sha256_hex,
};

/// Schema version for `OPERATIONAL_RUNTIME_MANIFEST.json`.
pub const OPERATIONAL_MANIFEST_SCHEMA_VERSION: &str = "0.1.0";

/// Deterministic filename emitted for operational runtime profile build manifests.
pub const OPERATIONAL_MANIFEST_FILENAME: &str = "OPERATIONAL_RUNTIME_MANIFEST.json";

/// Validated Cargo workspace profile specification emitted for operational runtime builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceCargoProfileSpec {
    pub package_name: String,
    pub binary_name: String,
    pub edition: String,
    pub rust_version: String,
    pub workspace_path_dependencies: BTreeMap<String, String>,
    pub release_opt_level: String,
    pub release_lto: String,
    pub release_panic: String,
}

/// Slot wiring descriptor included in [`OperationalRuntimeBuildManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalSlotRecord {
    pub module_id: String,
    pub slot: String,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_rel_path: Option<String>,
}

/// Complete validated operational runtime build manifest (`OPERATIONAL_RUNTIME_MANIFEST.json`)
/// binding Cargo workspace profile dependencies, slot wiring, Verus kernel digest, and
/// `workspace_tcb_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalRuntimeBuildManifest {
    pub manifest_schema_version: String,
    pub build_kind: ProfileBuildKind,
    pub profile_name: String,
    pub binary_name: String,
    pub interactive_agent_loop: bool,
    pub attestation_sha256: String,
    pub verus_kernel_tree_sha256: String,
    pub workspace_tcb_digest: String,
    pub core_tcb_crates: BTreeMap<String, String>,
    pub cargo_profile_spec: WorkspaceCargoProfileSpec,
    pub slots: Vec<OperationalSlotRecord>,
}

#[derive(Debug, Serialize)]
struct WorkspaceTcbDigestPayload<'a> {
    manifest_schema_version: &'a str,
    build_kind: &'a str,
    profile_name: &'a str,
    binary_name: &'a str,
    attestation_sha256: &'a str,
    verus_kernel_tree_sha256: &'a str,
    core_tcb_crates: &'a BTreeMap<String, String>,
    cargo_profile_spec: &'a WorkspaceCargoProfileSpec,
    slots: &'a [OperationalSlotRecord],
}

impl OperationalRuntimeBuildManifest {
    /// Parse an `OPERATIONAL_RUNTIME_MANIFEST.json` payload.
    pub fn from_json_str(raw: &str) -> Result<Self, ProfileBuildError> {
        serde_json::from_str(raw).map_err(|error| ProfileBuildError::JsonError(error.to_string()))
    }

    /// Compute the deterministic canonical `workspace_tcb_digest` for this manifest.
    pub(super) fn compute_workspace_tcb_digest(&self) -> Result<String, ProfileBuildError> {
        let payload = WorkspaceTcbDigestPayload {
            manifest_schema_version: &self.manifest_schema_version,
            build_kind: self.build_kind.as_str(),
            profile_name: &self.profile_name,
            binary_name: &self.binary_name,
            attestation_sha256: &self.attestation_sha256,
            verus_kernel_tree_sha256: &self.verus_kernel_tree_sha256,
            core_tcb_crates: &self.core_tcb_crates,
            cargo_profile_spec: &self.cargo_profile_spec,
            slots: &self.slots,
        };
        let value = serde_json::to_value(&payload)
            .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
        let canonical = canonical_json_bytes(&value)?;
        Ok(sha256_hex(&canonical))
    }

    /// Verify `workspace_tcb_digest` and cross-check every binding against `attestation`.
    pub fn verify(&self, attestation: &TcbBuildAttestation) -> Result<(), ProfileBuildError> {
        if self.manifest_schema_version != OPERATIONAL_MANIFEST_SCHEMA_VERSION {
            return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                "unsupported operational manifest schema `{}`",
                self.manifest_schema_version
            )));
        }
        if self.build_kind != ProfileBuildKind::OperationalRuntime || !self.interactive_agent_loop {
            return Err(ProfileBuildError::AttestationVerificationFailed(
                "operational runtime manifest must declare OperationalRuntime build_kind"
                    .to_owned(),
            ));
        }
        ArtifactDigest::from_hex(&self.workspace_tcb_digest).map_err(|error| {
            ProfileBuildError::AttestationVerificationFailed(format!(
                "malformed workspace_tcb_digest: {error}"
            ))
        })?;
        let recomputed = self.compute_workspace_tcb_digest()?;
        if recomputed != self.workspace_tcb_digest {
            return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                "workspace_tcb_digest mismatch: recorded {}, recomputed {recomputed}",
                self.workspace_tcb_digest
            )));
        }
        if self.attestation_sha256 != attestation.attestation_sha256
            || self.verus_kernel_tree_sha256 != attestation.verus_kernel_tree_sha256
            || self.profile_name != attestation.profile_name
            || self.binary_name != attestation.binary_name
            || attestation.profile_kind != ProfileBuildKind::OperationalRuntime.as_str()
        {
            return Err(ProfileBuildError::AttestationVerificationFailed(
                "operational runtime manifest does not match TCB_BUILD_ATTESTATION.json".to_owned(),
            ));
        }
        Ok(())
    }

    /// Render deterministic pretty JSON with a trailing newline.
    pub(super) fn to_deterministic_json_string(&self) -> Result<String, ProfileBuildError> {
        let mut json = serde_json::to_string_pretty(self)
            .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
        json.push('\n');
        Ok(json)
    }
}

/// Complete assembly report returned by [`assemble_operational_runtime_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalProfileReport {
    pub assembled: AssembledProfileReport,
    pub build_kind: ProfileBuildKind,
    pub manifest_path: PathBuf,
    pub manifest: OperationalRuntimeBuildManifest,
}

/// Assemble a validated [`ProfileBuildKind::OperationalRuntime`] workspace Cargo profile crate,
/// `TCB_BUILD_ATTESTATION.json`, and `OPERATIONAL_RUNTIME_MANIFEST.json` with deterministic
/// `workspace_tcb_digest`.
pub fn assemble_operational_runtime_profile(
    profile: &ProfileSpec,
    opt_in: &TcbOptInManifest,
    output_dir: &Path,
    options: &AssembleOptions,
) -> Result<OperationalProfileReport, ProfileBuildError> {
    let assembled = assemble_profile_bundle_with_kind(
        profile,
        opt_in,
        output_dir,
        ProfileBuildKind::OperationalRuntime,
        options,
    )?;
    let manifest_path = output_dir.join(OPERATIONAL_MANIFEST_FILENAME);
    let raw_manifest = std::fs::read_to_string(&manifest_path)
        .map_err(|error| ProfileBuildError::io(&manifest_path, error))?;
    let manifest = OperationalRuntimeBuildManifest::from_json_str(&raw_manifest)?;
    manifest.verify(&assembled.attestation)?;
    Ok(OperationalProfileReport {
        assembled,
        build_kind: ProfileBuildKind::OperationalRuntime,
        manifest_path,
        manifest,
    })
}
