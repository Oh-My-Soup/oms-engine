//! The TUF root, timestamp, snapshot and targets roles.

use std::collections::{BTreeMap, HashMap, HashSet};

use oms_contracts::{ArtifactDigest, ContentDigest, StoreTrustRootId, TargetTriple};
use oms_store_kernel::{RootMeta, SnapshotMeta, TargetsMeta, TimestampMeta, all_distinct_u64};
use serde::{Deserialize, Serialize};

use super::{
    kernel_checks::{artifact_digest_to_kernel, validate_relative_path_with_kernel},
    signed_role::TufRoleKind,
};
use crate::{
    error::StoreError,
    trust::{SignedTargetEntry, decode_verifying_key},
};

/// Schema version of OMS TUF role metadata JSON documents.
pub const TUF_SCHEMA_VERSION: u32 = 1;

/// TUF Root role metadata (`1.root.json`, `2.root.json`, ...) configuring threshold quorums
/// and Ed25519 public keys (RFC-0001 §5.1, R20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRootRole {
    pub schema_version: u32,
    pub role: String,
    pub store_trust_root_id: StoreTrustRootId,
    pub version: u64,
    pub threshold: u64,
    pub expires_at_unix_secs: u64,
    /// Map of `key_id -> 64-char hex Ed25519 public key`.
    pub keys: BTreeMap<u64, String>,
    /// Optional per-role authorized key ID subsets (`root`, `timestamp`, `snapshot`, `targets`).
    /// When omitted/empty for a role, all keys in `self.keys` are authorized for that role.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub role_keys: BTreeMap<TufRoleKind, Vec<u64>>,
}

impl TufRootRole {
    /// Construct a `TufRootRole` with a unified threshold Ed25519 key map.
    pub fn new(
        store_trust_root_id: StoreTrustRootId,
        version: u64,
        threshold: u64,
        expires_at_unix_secs: u64,
        keys: BTreeMap<u64, String>,
    ) -> Self {
        Self {
            schema_version: TUF_SCHEMA_VERSION,
            role: TufRoleKind::Root.as_str().to_owned(),
            store_trust_root_id,
            version,
            threshold,
            expires_at_unix_secs,
            keys,
            role_keys: BTreeMap::new(),
        }
    }

    /// Attach explicit per-role authorized key ID sets (`root`, `timestamp`, `snapshot`, `targets`).
    pub fn with_role_keys(mut self, role_keys: BTreeMap<TufRoleKind, Vec<u64>>) -> Self {
        self.role_keys = role_keys;
        self
    }

    /// Project this root document into the Verus-verified [`oms_store_kernel::RootMeta`].
    pub fn to_kernel_root_meta(&self) -> RootMeta {
        let key_ids = self
            .role_keys
            .get(&TufRoleKind::Root)
            .cloned()
            .unwrap_or_else(|| self.keys.keys().copied().collect());
        RootMeta {
            version: self.version,
            threshold: self.threshold,
            key_ids,
            expires_at: self.expires_at_unix_secs,
        }
    }

    /// Resolve the map of authorized `(key_id -> public_key_hex)` for `role`.
    pub fn authorized_keys_for_role(
        &self,
        role: TufRoleKind,
    ) -> Result<BTreeMap<u64, String>, StoreError> {
        if let Some(ids) = self.role_keys.get(&role) {
            if !all_distinct_u64(ids) {
                return Err(StoreError::TufMetadataInvalid(format!(
                    "duplicate key_id in role_keys for '{}'",
                    role.as_str()
                )));
            }
            let mut sub = BTreeMap::new();
            for kid in ids {
                let pk = self.keys.get(kid).ok_or_else(|| {
                    StoreError::TufMetadataInvalid(format!(
                        "role '{}' references unknown key_id {kid}",
                        role.as_str()
                    ))
                })?;
                sub.insert(*kid, pk.clone());
            }
            Ok(sub)
        } else {
            Ok(self.keys.clone())
        }
    }

    /// Validate schema version, role tag, Ed25519 public key points, pairwise distinct
    /// public keys (preventing multi-ID single-key Sybil threshold bypass), and role key bindings.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != TUF_SCHEMA_VERSION {
            return Err(StoreError::TufMetadataInvalid(format!(
                "unsupported root schema_version {}, expected {TUF_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self.role != TufRoleKind::Root.as_str() {
            return Err(StoreError::TufMetadataInvalid(format!(
                "expected role 'root', found '{}'",
                self.role
            )));
        }

        let mut distinct_pubkeys: HashSet<[u8; 32]> = HashSet::with_capacity(self.keys.len());
        for (&kid, pk_hex) in &self.keys {
            let vk = decode_verifying_key(pk_hex).map_err(|error| {
                StoreError::TufMetadataInvalid(format!("invalid Ed25519 key_id {kid}: {error}"))
            })?;
            if !distinct_pubkeys.insert(vk.to_bytes()) {
                return Err(StoreError::TufMetadataInvalid(format!(
                    "duplicate Ed25519 public key material detected at key_id {kid}"
                )));
            }
        }

        for (&role_kind, ids) in &self.role_keys {
            if !all_distinct_u64(ids) {
                return Err(StoreError::TufMetadataInvalid(format!(
                    "role '{}' contains duplicate key IDs",
                    role_kind.as_str()
                )));
            }
            if (ids.len() as u64) < self.threshold {
                return Err(StoreError::TufMetadataInvalid(format!(
                    "role '{}' has {} keys, fewer than threshold {}",
                    role_kind.as_str(),
                    ids.len(),
                    self.threshold
                )));
            }
            for kid in ids {
                if !self.keys.contains_key(kid) {
                    return Err(StoreError::TufMetadataInvalid(format!(
                        "role '{}' references unknown key_id {kid}",
                        role_kind.as_str()
                    )));
                }
            }
        }

        Ok(())
    }
}

/// TUF Timestamp role metadata (`timestamp.json`) binding repository freshness and the
/// active `snapshot.json` version + SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTimestampRole {
    pub schema_version: u32,
    pub role: String,
    pub store_trust_root_id: StoreTrustRootId,
    pub version: u64,
    pub snapshot_version: u64,
    pub snapshot_sha256: ContentDigest,
    pub expires_at_unix_secs: u64,
}

impl TufTimestampRole {
    pub fn new(
        store_trust_root_id: StoreTrustRootId,
        version: u64,
        snapshot_version: u64,
        snapshot_sha256: ContentDigest,
        expires_at_unix_secs: u64,
    ) -> Self {
        Self {
            schema_version: TUF_SCHEMA_VERSION,
            role: TufRoleKind::Timestamp.as_str().to_owned(),
            store_trust_root_id,
            version,
            snapshot_version,
            snapshot_sha256,
            expires_at_unix_secs,
        }
    }

    pub fn to_kernel_timestamp_meta(&self) -> TimestampMeta {
        TimestampMeta {
            version: self.version,
            snapshot_version: self.snapshot_version,
            expires_at: self.expires_at_unix_secs,
        }
    }

    pub fn validate(&self, expected_trust_root: &StoreTrustRootId) -> Result<(), StoreError> {
        if self.schema_version != TUF_SCHEMA_VERSION {
            return Err(StoreError::TufMetadataInvalid(format!(
                "unsupported timestamp schema_version {}, expected {TUF_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self.role != TufRoleKind::Timestamp.as_str() {
            return Err(StoreError::TufMetadataInvalid(format!(
                "expected role 'timestamp', found '{}'",
                self.role
            )));
        }
        if &self.store_trust_root_id != expected_trust_root {
            return Err(StoreError::TufMetadataInvalid(format!(
                "timestamp store_trust_root_id '{}' does not match expected '{}'",
                self.store_trust_root_id, expected_trust_root
            )));
        }
        Ok(())
    }
}

/// TUF Snapshot role metadata (`snapshot.json`) binding consistent `targets.json` version
/// and SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufSnapshotRole {
    pub schema_version: u32,
    pub role: String,
    pub store_trust_root_id: StoreTrustRootId,
    pub version: u64,
    pub targets_version: u64,
    pub targets_sha256: ContentDigest,
    pub expires_at_unix_secs: u64,
}

impl TufSnapshotRole {
    pub fn new(
        store_trust_root_id: StoreTrustRootId,
        version: u64,
        targets_version: u64,
        targets_sha256: ContentDigest,
        expires_at_unix_secs: u64,
    ) -> Self {
        Self {
            schema_version: TUF_SCHEMA_VERSION,
            role: TufRoleKind::Snapshot.as_str().to_owned(),
            store_trust_root_id,
            version,
            targets_version,
            targets_sha256,
            expires_at_unix_secs,
        }
    }

    pub fn to_kernel_snapshot_meta(&self) -> SnapshotMeta {
        SnapshotMeta {
            version: self.version,
            targets_version: self.targets_version,
            expires_at: self.expires_at_unix_secs,
        }
    }

    pub fn validate(&self, expected_trust_root: &StoreTrustRootId) -> Result<(), StoreError> {
        if self.schema_version != TUF_SCHEMA_VERSION {
            return Err(StoreError::TufMetadataInvalid(format!(
                "unsupported snapshot schema_version {}, expected {TUF_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self.role != TufRoleKind::Snapshot.as_str() {
            return Err(StoreError::TufMetadataInvalid(format!(
                "expected role 'snapshot', found '{}'",
                self.role
            )));
        }
        if &self.store_trust_root_id != expected_trust_root {
            return Err(StoreError::TufMetadataInvalid(format!(
                "snapshot store_trust_root_id '{}' does not match expected '{}'",
                self.store_trust_root_id, expected_trust_root
            )));
        }
        Ok(())
    }
}

/// TUF Targets role metadata (`targets.json`) binding authenticated [`SignedTargetEntry`]
/// descriptors (`ModuleIdentity`, `ArtifactDigest`, `manifest_sha256`, `requested_capabilities`,
/// `archive_rel_path`, `entrypoint_rel_path`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTargetsRole {
    pub schema_version: u32,
    pub role: String,
    pub store_trust_root_id: StoreTrustRootId,
    pub version: u64,
    pub expires_at_unix_secs: u64,
    pub targets: Vec<SignedTargetEntry>,
}

impl TufTargetsRole {
    pub fn new(
        store_trust_root_id: StoreTrustRootId,
        version: u64,
        expires_at_unix_secs: u64,
        mut targets: Vec<SignedTargetEntry>,
    ) -> Self {
        targets.sort_by(|left, right| {
            (
                left.module_id.as_str(),
                &left.version,
                left.target_triple.as_str(),
                left.artifact_digest.as_hex(),
            )
                .cmp(&(
                    right.module_id.as_str(),
                    &right.version,
                    right.target_triple.as_str(),
                    right.artifact_digest.as_hex(),
                ))
        });
        Self {
            schema_version: TUF_SCHEMA_VERSION,
            role: TufRoleKind::Targets.as_str().to_owned(),
            store_trust_root_id,
            version,
            expires_at_unix_secs,
            targets,
        }
    }

    /// Project this targets role + resolved target artifact digest into [`oms_store_kernel::TargetsMeta`].
    pub fn to_kernel_targets_meta(
        &self,
        target_digest: &ArtifactDigest,
    ) -> Result<TargetsMeta, StoreError> {
        Ok(TargetsMeta {
            version: self.version,
            expires_at: self.expires_at_unix_secs,
            target_digest: artifact_digest_to_kernel(target_digest)?,
        })
    }

    /// Validate schema version, trust root match, absence of case-insensitive module ID or
    /// duplicate target collisions, and Verus-verified lexical path rules on every
    /// `archive_rel_path` and `entrypoint_rel_path`.
    pub fn validate(&self, expected_trust_root: &StoreTrustRootId) -> Result<(), StoreError> {
        if self.schema_version != TUF_SCHEMA_VERSION {
            return Err(StoreError::TufMetadataInvalid(format!(
                "unsupported targets schema_version {}, expected {TUF_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self.role != TufRoleKind::Targets.as_str() {
            return Err(StoreError::TufMetadataInvalid(format!(
                "expected role 'targets', found '{}'",
                self.role
            )));
        }
        if &self.store_trust_root_id != expected_trust_root {
            return Err(StoreError::TufMetadataInvalid(format!(
                "targets store_trust_root_id '{}' does not match expected '{}'",
                self.store_trust_root_id, expected_trust_root
            )));
        }

        let mut module_id_casing: HashMap<String, String> = HashMap::new();
        let mut target_keys: HashMap<(String, semver::Version, String), String> = HashMap::new();

        for target in &self.targets {
            if &target.store_trust_root_id != expected_trust_root {
                return Err(StoreError::TufMetadataInvalid(format!(
                    "target '{}' trust_root_id '{}' does not match repository '{}'",
                    target.module_id, target.store_trust_root_id, expected_trust_root
                )));
            }

            let lower_mod = target.module_id.as_str().to_lowercase();
            if let Some(existing) = module_id_casing.get(&lower_mod) {
                if existing != target.module_id.as_str() {
                    return Err(StoreError::TufMetadataInvalid(format!(
                        "case-insensitive module_id collision in targets.json: '{}' vs '{}'",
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
            if target_keys
                .insert(key, target.artifact_digest.as_hex().to_owned())
                .is_some()
            {
                return Err(StoreError::TufMetadataInvalid(format!(
                    "duplicate target entry in targets.json for ({}, {}, {})",
                    target.module_id, target.version, target.target_triple
                )));
            }

            validate_relative_path_with_kernel(target.archive_rel_path.as_str(), &[])?;
            validate_relative_path_with_kernel(target.entrypoint_rel_path.as_str(), &[])?;
        }

        Ok(())
    }

    /// Resolve an exact [`SignedTargetEntry`] matching `(module_id, version, target_triple)`,
    /// rejecting case-insensitive collisions. When `version` is `None`, selects the highest
    /// semantic version for `(module_id, target_triple)`.
    pub fn resolve_target(
        &self,
        module_id: &str,
        version: Option<&str>,
        target_triple: &TargetTriple,
    ) -> Result<&SignedTargetEntry, StoreError> {
        self.validate(&self.store_trust_root_id)?;

        let requested_version = match version {
            Some(raw_version) => Some(semver::Version::parse(raw_version).map_err(|error| {
                StoreError::TufMetadataInvalid(format!(
                    "invalid requested version '{raw_version}': {error}"
                ))
            })?),
            None => None,
        };

        let requested_lower = module_id.to_lowercase();
        for target in &self.targets {
            if target.module_id.as_str().to_lowercase() == requested_lower
                && target.module_id.as_str() != module_id
            {
                return Err(StoreError::TufMetadataInvalid(format!(
                    "module_id lookup '{}' collides case-insensitively with target '{}'",
                    module_id, target.module_id
                )));
            }
        }

        let mut matches: Vec<&SignedTargetEntry> = self
            .targets
            .iter()
            .filter(|target| {
                target.module_id.as_str() == module_id
                    && &target.target_triple == target_triple
                    && requested_version
                        .as_ref()
                        .is_none_or(|wanted| &target.version == wanted)
            })
            .collect();

        matches.sort_by(|left, right| left.version.cmp(&right.version));
        matches.pop().ok_or_else(|| StoreError::TargetNotFound {
            module_id: module_id.to_owned(),
            version: version.map(ToOwned::to_owned),
            target_triple: target_triple.as_str().to_owned(),
        })
    }
}
