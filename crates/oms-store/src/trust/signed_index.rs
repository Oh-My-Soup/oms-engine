//! The store index document and its target entries.

use std::collections::HashMap;

use oms_contracts::{
    ArtifactDigest, CapabilitySpec, ContentDigest, ModuleId, ModuleIdentity, ModuleTransport,
    PublisherId, RelativeResourcePath, StoreTrustRootId, TargetTriple, TrustClass,
};
use oms_platform_fs_safe::{is_reserved_metadata_component, validate_relative_path};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;

/// Schema version of `store-index.json`.
pub const STORE_INDEX_SCHEMA_VERSION: u32 = 1;

/// Target triple of a WebAssembly component that runs on every host.
pub(crate) const PORTABLE_COMPONENT_TRIPLE: &str = "wasm32-wasip2";

/// Canonical store index filename inside a local signed store root.
pub const STORE_INDEX_FILENAME: &str = "store-index.json";

/// Canonical detached Ed25519 signature filename covering `store-index.json`.
pub const STORE_INDEX_SIG_FILENAME: &str = "store-index.sig";

/// Signed target entry inside `store-index.json` cryptographically binding module identity,
/// artifact digest, manifest digest, relative archive/entrypoint paths, and requested capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTargetEntry {
    pub store_trust_root_id: StoreTrustRootId,
    pub publisher_id: PublisherId,
    pub module_id: ModuleId,
    pub version: semver::Version,
    pub target_triple: TargetTriple,
    pub transport: ModuleTransport,
    pub trust_class: TrustClass,
    pub artifact_digest: ArtifactDigest,
    pub archive_rel_path: RelativeResourcePath,
    pub entrypoint_rel_path: RelativeResourcePath,
    pub manifest_sha256: ContentDigest,
    #[serde(default)]
    pub requested_capabilities: Vec<CapabilitySpec>,
}

impl SignedTargetEntry {
    /// Derive the cryptographically bound [`ModuleIdentity`] from this signed target.
    pub fn module_identity(&self) -> ModuleIdentity {
        ModuleIdentity {
            store_trust_root_id: self.store_trust_root_id.clone(),
            publisher_id: self.publisher_id.clone(),
            module_id: self.module_id.clone(),
            version: self.version.clone(),
            target_triple: self.target_triple.clone(),
            transport: self.transport,
            artifact_digest: self.artifact_digest.clone(),
        }
    }

    /// Whether this target runs on `host`: it was built for it, or it is a portable WebAssembly
    /// component.
    pub(crate) fn runs_on(&self, host: &TargetTriple) -> bool {
        &self.target_triple == host
            || (self.transport == ModuleTransport::WasmComponent
                && self.target_triple.as_str() == PORTABLE_COMPONENT_TRIPLE)
    }

    pub(super) fn sort_key(&self) -> (&str, &semver::Version, &str, &str) {
        (
            self.module_id.as_str(),
            &self.version,
            self.target_triple.as_str(),
            self.artifact_digest.as_hex(),
        )
    }
}

/// Find the target of `module_id` with the highest version that runs on `host`. At the same
/// version, a target built for the host is preferred over a portable one.
pub(crate) fn newest_target_for<'a>(
    targets: &'a [SignedTargetEntry],
    module_id: &str,
    version: Option<&semver::Version>,
    host: &TargetTriple,
) -> Option<&'a SignedTargetEntry> {
    targets
        .iter()
        .filter(|target| {
            target.module_id.as_str() == module_id
                && target.runs_on(host)
                && version.is_none_or(|wanted| &target.version == wanted)
        })
        .max_by_key(|target| (&target.version, &target.target_triple == host))
}

/// Find the exact [`SignedTargetEntry`] matching `expected` across every signed field
/// (`ModuleIdentity`, `manifest_sha256`, `archive_rel_path`, `entrypoint_rel_path`, `trust_class`,
/// and `requested_capabilities`).
///
/// Fails closed with [`StoreError::DigestMismatch`] when the catalog carries a different entry for
/// the same `(module_id, version)`, or [`StoreError::TargetNotFound`] if the target disappeared.
pub(crate) fn find_pinned_target<'a>(
    targets: &'a [SignedTargetEntry],
    expected: &SignedTargetEntry,
) -> Result<&'a SignedTargetEntry, StoreError> {
    if let Some(exact) = targets.iter().find(|entry| *entry == expected) {
        return Ok(exact);
    }
    if let Some(other) = targets
        .iter()
        .find(|entry| entry.module_id == expected.module_id && entry.version == expected.version)
    {
        return Err(StoreError::DigestMismatch {
            subject: format!(
                "pinned target '{}' ({} {})",
                expected.module_id, expected.version, expected.target_triple
            ),
            expected: expected.artifact_digest.as_hex().to_owned(),
            actual: other.artifact_digest.as_hex().to_owned(),
        });
    }
    Err(StoreError::TargetNotFound {
        module_id: expected.module_id.as_str().to_owned(),
        version: Some(expected.version.to_string()),
        target_triple: expected.target_triple.as_str().to_owned(),
    })
}

/// Signed local store index (`store-index.json`) authenticated by detached `store-index.sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreIndex {
    pub schema_version: u32,
    pub store_trust_root_id: StoreTrustRootId,
    pub published_at_unix_secs: u64,
    pub targets: Vec<SignedTargetEntry>,
}

impl StoreIndex {
    /// Validate structural invariants, relative archive/entrypoint paths, trust root
    /// consistency, and absence of case-insensitive module ID or target collisions.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != STORE_INDEX_SCHEMA_VERSION {
            return Err(StoreError::InvalidStoreIndex(format!(
                "unsupported store-index schema_version {}, expected {}",
                self.schema_version, STORE_INDEX_SCHEMA_VERSION
            )));
        }

        // Track canonical casing of every module_id to reject case-insensitive collisions
        // (e.g. `oms-tool-files` vs `OMS-Tool-Files`).
        let mut module_id_casing: HashMap<String, String> = HashMap::new();
        // Track unique `(lower(module_id), version, lower(target_triple))`.
        let mut target_keys: HashMap<(String, semver::Version, String), String> = HashMap::new();

        for target in &self.targets {
            if target.store_trust_root_id != self.store_trust_root_id {
                return Err(StoreError::InvalidStoreIndex(format!(
                    "target '{}' trust_root_id '{}' does not match index trust_root_id '{}'",
                    target.module_id, target.store_trust_root_id, self.store_trust_root_id
                )));
            }

            let lower_mod = target.module_id.as_str().to_lowercase();
            if let Some(existing) = module_id_casing.get(&lower_mod) {
                if existing != target.module_id.as_str() {
                    return Err(StoreError::InvalidStoreIndex(format!(
                        "case-insensitive module_id collision in store index: '{}' conflicts with '{}'",
                        target.module_id, existing
                    )));
                }
            } else {
                module_id_casing.insert(lower_mod.clone(), target.module_id.as_str().to_owned());
            }

            let key = (
                lower_mod,
                target.version.clone(),
                target.target_triple.as_str().to_lowercase(),
            );
            if let Some(existing_digest) = target_keys.get(&key) {
                return Err(StoreError::InvalidStoreIndex(format!(
                    "duplicate target entry for ({}, {}, {}) (existing digest {}, colliding digest {})",
                    target.module_id,
                    target.version,
                    target.target_triple,
                    existing_digest,
                    target.artifact_digest
                )));
            }
            target_keys.insert(key, target.artifact_digest.as_hex().to_owned());

            // Validate archive & entrypoint relative paths strictly.
            if target.archive_rel_path.is_root() {
                return Err(StoreError::InvalidStoreIndex(format!(
                    "target '{}' has empty archive_rel_path",
                    target.module_id
                )));
            }
            let archive_comps = validate_relative_path(target.archive_rel_path.as_str())?;
            for comp in &archive_comps {
                if is_reserved_metadata_component(comp) {
                    return Err(StoreError::InvalidStoreIndex(format!(
                        "target '{}' archive_rel_path '{}' contains reserved metadata component '{}'",
                        target.module_id, target.archive_rel_path, comp
                    )));
                }
            }

            if target.entrypoint_rel_path.is_root() {
                return Err(StoreError::InvalidStoreIndex(format!(
                    "target '{}' has empty entrypoint_rel_path",
                    target.module_id
                )));
            }
            let entry_comps = validate_relative_path(target.entrypoint_rel_path.as_str())?;
            for comp in &entry_comps {
                if is_reserved_metadata_component(comp) {
                    return Err(StoreError::InvalidStoreIndex(format!(
                        "target '{}' entrypoint_rel_path '{}' contains reserved metadata component '{}'",
                        target.module_id, target.entrypoint_rel_path, comp
                    )));
                }
            }
        }

        Ok(())
    }

    /// Serialize this index into canonical, deterministically ordered JSON bytes.
    pub fn canonical_json_bytes(&self) -> Result<Vec<u8>, StoreError> {
        self.validate()?;
        let mut canonical = self.clone();
        canonical
            .targets
            .sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
        let mut bytes = serde_json::to_vec_pretty(&canonical)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Resolve an exact [`SignedTargetEntry`] matching `(module_id, version, target_triple)`.
    /// A WebAssembly component may also be published for `wasm32-wasip2`.
    ///
    /// Rejects case-insensitive collisions in the index and refuses ambiguous case-mismatched
    /// lookups. When `version` is `None`, resolves the highest matching semantic version.
    pub fn resolve_target(
        &self,
        module_id: &str,
        version: Option<&str>,
        target_triple: &TargetTriple,
    ) -> Result<&SignedTargetEntry, StoreError> {
        self.validate()?;

        let requested_version = match version {
            Some(raw_version) => Some(semver::Version::parse(raw_version).map_err(|error| {
                StoreError::InvalidStoreIndex(format!(
                    "invalid requested version '{raw_version}': {error}"
                ))
            })?),
            None => None,
        };

        // Fail closed if caller's casing differs from a case-folding match in the index.
        let requested_lower = module_id.to_lowercase();
        for target in &self.targets {
            if target.module_id.as_str().to_lowercase() == requested_lower
                && target.module_id.as_str() != module_id
            {
                return Err(StoreError::InvalidStoreIndex(format!(
                    "module_id lookup '{}' collides case-insensitively with indexed module '{}'",
                    module_id, target.module_id
                )));
            }
        }

        newest_target_for(
            &self.targets,
            module_id,
            requested_version.as_ref(),
            target_triple,
        )
        .ok_or_else(|| StoreError::TargetNotFound {
            module_id: module_id.to_owned(),
            version: version.map(ToOwned::to_owned),
            target_triple: target_triple.as_str().to_owned(),
        })
    }
}
