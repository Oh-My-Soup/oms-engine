//! Runtime linkage-probe build manifest, workspace Cargo profile spec, and domain-separated
//! transitive workspace TCB digest verification (`ProfileKind::RuntimeLinkageProbe`).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use oms_contracts::ArtifactDigest;
use oms_platform_fs_safe::ConfinedRoot;
use serde::{Deserialize, Serialize};

use super::{
    bundle::{AssembleOptions, AssembledProfileReport, assemble_profile_bundle_with_kind},
    output_files::strip_trailing_separators,
};
use crate::{
    attestation::{TcbBuildAttestation, canonical_json_bytes},
    error::ProfileBuildError,
    opt_in::TcbOptInManifest,
    spec::{ProfileKind, ProfileSpec, ProfileTransport},
    tcb_audit::sha256_hex,
};

/// Direct core workspace crates always linked into a [`ProfileKind::RuntimeLinkageProbe`] bundle.
const REQUIRED_LINKAGE_PROBE_DIRECT_CORE_CRATES: &[&str] = &[
    "oms-contracts",
    "oms-sdk",
    "oms-runtime",
    "oms-storage-sqlite",
    "oms-memory-local",
    "oms-security-runtime",
    "oms-daemon",
];

/// Schema version for `OPERATIONAL_RUNTIME_MANIFEST.json`.
pub const OPERATIONAL_MANIFEST_SCHEMA_VERSION: &str = "0.1.0";

/// Deterministic filename emitted for operational runtime profile build manifests.
pub const OPERATIONAL_MANIFEST_FILENAME: &str = "OPERATIONAL_RUNTIME_MANIFEST.json";

/// Domain separator prepended to canonical manifest bytes before hashing `workspace_tcb_digest`.
pub const WORKSPACE_TCB_DIGEST_DOMAIN: &[u8] = b"oms-workspace-tcb-digest:v1\0";

/// Maximum serialized byte size permitted when reading `OPERATIONAL_RUNTIME_MANIFEST.json` (`CS-37`).
pub const MAX_OPERATIONAL_MANIFEST_BYTES: usize = 512 * 1024;

/// Required panic strategy in `[profile.release]` (`RFC-0002 CS-35`).
pub const REQUIRED_RELEASE_PANIC_STRATEGY: &str = "unwind";

/// Validated Cargo workspace profile specification emitted for operational runtime builds.
///
/// `workspace_path_dependencies` stores strictly deterministic, host-independent workspace-relative
/// coordinates (never host absolute paths) so `workspace_tcb_digest` is reproducible across
/// checkouts and never leaks host filesystem paths.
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

/// Complete validated runtime linkage-probe build manifest (`OPERATIONAL_RUNTIME_MANIFEST.json`)
/// binding Cargo workspace profile dependencies, slot wiring, Verus kernel digest, transitive
/// workspace TCB crate digests, and domain-separated `workspace_tcb_digest` (which is
/// cryptographically signed inside `TCB_BUILD_ATTESTATION.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalRuntimeBuildManifest {
    pub manifest_schema_version: String,
    pub build_kind: ProfileKind,
    pub profile_name: String,
    pub binary_name: String,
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

    /// Compute the deterministic, domain-separated `workspace_tcb_digest` over all manifest
    /// fields bound into `TCB_BUILD_ATTESTATION.json`.
    pub(super) fn compute_workspace_tcb_digest(&self) -> Result<String, ProfileBuildError> {
        let payload = WorkspaceTcbDigestPayload {
            manifest_schema_version: &self.manifest_schema_version,
            build_kind: self.build_kind.as_str(),
            profile_name: &self.profile_name,
            binary_name: &self.binary_name,
            verus_kernel_tree_sha256: &self.verus_kernel_tree_sha256,
            core_tcb_crates: &self.core_tcb_crates,
            cargo_profile_spec: &self.cargo_profile_spec,
            slots: &self.slots,
        };
        let value = serde_json::to_value(&payload)
            .map_err(|error| ProfileBuildError::JsonError(error.to_string()))?;
        let canonical = canonical_json_bytes(&value)?;
        let domain_prefixed = [WORKSPACE_TCB_DIGEST_DOMAIN, canonical.as_slice()].concat();
        Ok(sha256_hex(&domain_prefixed))
    }

    /// Verify `workspace_tcb_digest`, Cargo profile safety (`CS-35` `panic = "unwind"`,
    /// host-independent relative dependency coordinates), and every cross-binding against
    /// `attestation` (`workspace_tcb_digest`, `attestation_sha256`, `core_tcb_crates`, `slots`,
    /// and `cargo_profile_spec`).
    pub fn verify(&self, attestation: &TcbBuildAttestation) -> Result<(), ProfileBuildError> {
        if self.manifest_schema_version != OPERATIONAL_MANIFEST_SCHEMA_VERSION {
            return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                "unsupported runtime linkage-probe manifest schema `{}`",
                self.manifest_schema_version
            )));
        }
        if self.build_kind != ProfileKind::RuntimeLinkageProbe {
            return Err(ProfileBuildError::AttestationVerificationFailed(
                "runtime linkage-probe manifest must declare RuntimeLinkageProbe build_kind"
                    .to_owned(),
            ));
        }
        validate_cargo_profile_spec(&self.cargo_profile_spec, &self.binary_name)?;

        for (crate_name, digest_hex) in &self.core_tcb_crates {
            ArtifactDigest::from_hex(digest_hex).map_err(|error| {
                ProfileBuildError::AttestationVerificationFailed(format!(
                    "malformed core_tcb_crates digest for `{crate_name}`: {error}"
                ))
            })?;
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

        // Verify cryptographic binding into the signed `TCB_BUILD_ATTESTATION.json`.
        if attestation.workspace_tcb_digest.as_deref() != Some(self.workspace_tcb_digest.as_str()) {
            return Err(ProfileBuildError::AttestationVerificationFailed(
                "TCB_BUILD_ATTESTATION.json does not bind this manifest's workspace_tcb_digest"
                    .to_owned(),
            ));
        }
        if self.attestation_sha256 != attestation.attestation_sha256
            || self.verus_kernel_tree_sha256 != attestation.verus_kernel_tree_sha256
            || self.profile_name != attestation.profile_name
            || self.binary_name != attestation.binary_name
            || attestation.profile_kind != ProfileKind::RuntimeLinkageProbe.as_str()
        {
            return Err(ProfileBuildError::AttestationVerificationFailed(
                "runtime linkage-probe manifest does not match TCB_BUILD_ATTESTATION.json"
                    .to_owned(),
            ));
        }

        // Cross-check `core_tcb_crates` verbatim against `attestation.core_tcb_crates` and verify
        // the Verus kernel entry matches `verus_kernel_tree_sha256`.
        if self.core_tcb_crates != attestation.core_tcb_crates {
            return Err(ProfileBuildError::AttestationVerificationFailed(
                "runtime linkage-probe manifest core_tcb_crates does not match attestation"
                    .to_owned(),
            ));
        }
        if self.core_tcb_crates.get("oms-kernel").map(String::as_str)
            != Some(self.verus_kernel_tree_sha256.as_str())
        {
            return Err(ProfileBuildError::AttestationVerificationFailed(
                "runtime linkage-probe manifest core_tcb_crates `oms-kernel` does not match verus_kernel_tree_sha256"
                    .to_owned(),
            ));
        }

        // Cross-check `slots` 1-to-1 against `attestation.static_tcb_crates` and
        // `attestation.bundled_confined_artifacts`.
        let expected_slots = expected_slots_from_attestation(attestation);
        let mut actual_slots = self.slots.clone();
        actual_slots.sort();
        if actual_slots != expected_slots {
            return Err(ProfileBuildError::AttestationVerificationFailed(
                "runtime linkage-probe manifest slots do not match attested modules".to_owned(),
            ));
        }

        // Cross-check `cargo_profile_spec.workspace_path_dependencies` against attested crates:
        // - `core_tcb_crates` includes BOTH direct core crates and transitively discovered local
        //   path-dependency crates (e.g. `oms-confinement`, `oms-store`, `oms-wire`).
        // - Every required direct core crate and every attested static TCB crate MUST be declared
        //   in `cargo_profile_spec.workspace_path_dependencies`.
        // - Every dependency declared in `cargo_profile_spec.workspace_path_dependencies` MUST be
        //   attested in `core_tcb_crates` or `static_tcb_crates` (zero unattested direct deps).
        let actual_dep_crates: BTreeSet<&str> = self
            .cargo_profile_spec
            .workspace_path_dependencies
            .keys()
            .map(String::as_str)
            .collect();

        for &required_core in REQUIRED_LINKAGE_PROBE_DIRECT_CORE_CRATES {
            if !attestation.core_tcb_crates.contains_key(required_core)
                || !actual_dep_crates.contains(required_core)
            {
                return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                    "runtime linkage-probe manifest is missing required core crate `{required_core}`"
                )));
            }
        }

        let mut attested_crates: BTreeSet<&str> = attestation
            .core_tcb_crates
            .keys()
            .filter(|name| name.as_str() != "oms-kernel")
            .map(String::as_str)
            .collect();
        for static_rec in &attestation.static_tcb_crates {
            attested_crates.insert(static_rec.crate_name.as_str());
            if !actual_dep_crates.contains(static_rec.crate_name.as_str()) {
                return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                    "attested static TCB crate `{}` is missing from cargo_profile_spec dependencies",
                    static_rec.crate_name
                )));
            }
        }
        for dep_crate in &actual_dep_crates {
            if !attested_crates.contains(dep_crate) {
                return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                    "cargo_profile_spec dependency `{dep_crate}` is not present in attested TCB crate set"
                )));
            }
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

fn validate_cargo_profile_spec(
    spec: &WorkspaceCargoProfileSpec,
    expected_binary_name: &str,
) -> Result<(), ProfileBuildError> {
    if spec.package_name != expected_binary_name || spec.binary_name != expected_binary_name {
        return Err(ProfileBuildError::AttestationVerificationFailed(
            "cargo_profile_spec package_name/binary_name does not match manifest binary_name"
                .to_owned(),
        ));
    }
    if spec.release_panic != REQUIRED_RELEASE_PANIC_STRATEGY {
        return Err(ProfileBuildError::AttestationVerificationFailed(format!(
            "cargo_profile_spec release_panic must be `{REQUIRED_RELEASE_PANIC_STRATEGY}` (CS-35), got `{}`",
            spec.release_panic
        )));
    }
    if spec.edition.trim().is_empty() || spec.rust_version.trim().is_empty() {
        return Err(ProfileBuildError::AttestationVerificationFailed(
            "cargo_profile_spec must declare non-empty edition and rust_version".to_owned(),
        ));
    }
    for (crate_name, coord) in &spec.workspace_path_dependencies {
        if !is_deterministic_relative_coord(coord) {
            return Err(ProfileBuildError::AttestationVerificationFailed(format!(
                "cargo_profile_spec dependency `{crate_name}` must use a deterministic relative coordinate, not a host path"
            )));
        }
    }
    Ok(())
}

fn is_deterministic_relative_coord(coord: &str) -> bool {
    if coord.is_empty()
        || coord.starts_with('/')
        || coord.starts_with('\\')
        || coord.contains("..")
        || coord.contains('\0')
        || coord.contains('\\')
    {
        return false;
    }
    // Reject Windows drive-prefixed paths like `C:/...`.
    let bytes = coord.as_bytes();
    !(bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':'))
}

fn expected_slots_from_attestation(
    attestation: &TcbBuildAttestation,
) -> Vec<OperationalSlotRecord> {
    let mut slots = Vec::with_capacity(
        attestation
            .static_tcb_crates
            .len()
            .saturating_add(attestation.bundled_confined_artifacts.len()),
    );
    for rec in &attestation.static_tcb_crates {
        slots.push(OperationalSlotRecord {
            module_id: rec.module_id.clone(),
            slot: rec.slot.clone(),
            transport: ProfileTransport::TrustedStatic.as_str().to_owned(),
            crate_name: Some(rec.crate_name.clone()),
            sha256: rec.tree_sha256.clone(),
            bundled_rel_path: None,
        });
    }
    for rec in &attestation.bundled_confined_artifacts {
        let transport_str = match rec.trust_class {
            oms_contracts::TrustClass::ConfinedComponent => {
                ProfileTransport::ConfinedComponent.as_str()
            }
            oms_contracts::TrustClass::ConfinedNative => ProfileTransport::ConfinedNative.as_str(),
            oms_contracts::TrustClass::TrustedStatic => ProfileTransport::TrustedStatic.as_str(),
            oms_contracts::TrustClass::PrivilegedService => "privileged_service",
        };
        slots.push(OperationalSlotRecord {
            module_id: rec.module_id.clone(),
            slot: rec.slot.clone(),
            transport: transport_str.to_owned(),
            crate_name: None,
            sha256: rec.sha256.clone(),
            bundled_rel_path: Some(rec.bundled_rel_path.clone()),
        });
    }
    slots.sort();
    slots
}

/// Complete assembly report returned by [`assemble_operational_runtime_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalProfileReport {
    pub assembled: AssembledProfileReport,
    pub build_kind: ProfileKind,
    pub manifest_path: PathBuf,
    pub manifest: OperationalRuntimeBuildManifest,
}

/// Assemble a validated [`ProfileKind::RuntimeLinkageProbe`] workspace Cargo profile crate,
/// signed `TCB_BUILD_ATTESTATION.json`, and `OPERATIONAL_RUNTIME_MANIFEST.json` with deterministic
/// domain-separated transitive `workspace_tcb_digest`.
pub fn assemble_operational_runtime_profile(
    profile: &ProfileSpec,
    opt_in: &TcbOptInManifest,
    output_dir: &Path,
    options: &AssembleOptions,
) -> Result<OperationalProfileReport, ProfileBuildError> {
    let clean_output_dir = strip_trailing_separators(output_dir);
    let assembled = assemble_profile_bundle_with_kind(
        profile,
        opt_in,
        &clean_output_dir,
        ProfileKind::RuntimeLinkageProbe,
        options,
    )?;
    let manifest_path = clean_output_dir.join(OPERATIONAL_MANIFEST_FILENAME);
    let root = ConfinedRoot::open(&clean_output_dir).map_err(|error| ProfileBuildError::Io {
        path: output_dir.to_path_buf(),
        reason: format!("failed to confine output directory: {error}"),
    })?;
    let bounded = root
        .read_file_bounded(
            OPERATIONAL_MANIFEST_FILENAME,
            MAX_OPERATIONAL_MANIFEST_BYTES,
        )
        .map_err(|error| {
            let reason = error.to_string();
            if reason.contains("symlink") || reason.contains("escape") || reason.contains("outside")
            {
                ProfileBuildError::SymlinkRejected {
                    path: manifest_path.clone(),
                }
            } else {
                ProfileBuildError::Io {
                    path: manifest_path.clone(),
                    reason,
                }
            }
        })?;
    if bounded.truncated {
        return Err(ProfileBuildError::AttestationVerificationFailed(format!(
            "runtime linkage-probe manifest exceeds maximum size ({MAX_OPERATIONAL_MANIFEST_BYTES} bytes)"
        )));
    }
    let raw_manifest = String::from_utf8(bounded.bytes).map_err(|error| {
        ProfileBuildError::JsonError(format!("manifest is not valid UTF-8: {error}"))
    })?;
    let manifest = OperationalRuntimeBuildManifest::from_json_str(&raw_manifest)?;
    manifest.verify(&assembled.attestation)?;
    Ok(OperationalProfileReport {
        assembled,
        build_kind: ProfileKind::RuntimeLinkageProbe,
        manifest_path,
        manifest,
    })
}
