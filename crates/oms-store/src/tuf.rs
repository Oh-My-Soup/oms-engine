//! Phase 2 TUF Remote Repository Metadata, Publisher, SQLite WAL State Store, and
//! HTTP(S) / Offline Client backed directly by the Verus-verified `oms-store-kernel`
//! (`TufVerifierState`, `ArchiveBudget`, `validate_relative_components`)
//! (RFC-0001 v5 §3.2, §5.1–§5.3, R20–R22, B5).

use crate::error::StoreError;
use crate::fs_util::{atomic_write_file, ensure_private_dir, now_unix_secs};
use crate::trust::{
    decode_verifying_key, verify_ed25519_signature, write_packaged_artifact_to_store,
    PackagedModuleArtifact, SignedTargetEntry, StoreKeypair,
};
use flate2::read::GzDecoder;
use oms_contracts::{
    ArtifactDigest, ContentDigest, RelativeResourcePath, StoreTrustRootId, TargetTriple,
};
use oms_platform_fs_safe::ExtractLimits;
use oms_store_kernel::{
    all_distinct_u64, component_norm_id, normalized_path_hash, validate_relative_components,
    ActivatedTarget, ArchiveBudget, Digest256, RootMeta, SnapshotMeta, StoreKernelError,
    TargetsMeta, TimestampMeta, TufVerifierState,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

/// Schema version of OMS TUF role metadata JSON documents.
pub const TUF_SCHEMA_VERSION: u32 = 1;

/// Default maximum byte size of any TUF JSON metadata file (`16 MiB`).
pub const DEFAULT_TUF_MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;

/// Default HTTP request timeout for TUF remote fetches (`15s`).
pub const DEFAULT_TUF_REQUEST_TIMEOUT_MS: u64 = 15_000;

/// Default maximum compressed `.tar.gz` artifact size fetched over TUF (`256 MiB`).
pub const DEFAULT_TUF_MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum sequential `N -> N+1` root rotations processed in a single sync cycle.
pub const MAX_TUF_ROOT_ROTATIONS: usize = 64;

// ============================================================================
// Kernel Digest & Archive Validation Bridges (`oms-store-kernel`)
// ============================================================================

/// Convert an [`ArtifactDigest`] (64-char lowercase hex SHA-256) into a Verus-verified
/// [`oms_store_kernel::Digest256`].
pub fn artifact_digest_to_kernel(digest: &ArtifactDigest) -> Result<Digest256, StoreError> {
    hex_sha256_to_kernel_digest(digest.as_hex())
}

/// Convert a [`ContentDigest`] (64-char lowercase hex SHA-256) into a Verus-verified
/// [`oms_store_kernel::Digest256`].
pub fn content_digest_to_kernel(digest: &ContentDigest) -> Result<Digest256, StoreError> {
    hex_sha256_to_kernel_digest(digest.as_hex())
}

/// Hash arbitrary raw bytes with SHA-256 into a [`oms_store_kernel::Digest256`].
pub fn sha256_bytes_to_kernel_digest(bytes: &[u8]) -> Digest256 {
    let raw = Sha256::digest(bytes);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Digest256::from_bytes(&arr)
}

fn hex_sha256_to_kernel_digest(hex_str: &str) -> Result<Digest256, StoreError> {
    let decoded = hex::decode(hex_str).map_err(|e| {
        StoreError::TufMetadataInvalid(format!("invalid SHA-256 hex '{hex_str}': {e}"))
    })?;
    let arr: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
        StoreError::TufMetadataInvalid(format!(
            "SHA-256 digest must decode to 32 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(Digest256::from_bytes(&arr))
}

/// Validate a relative path string through `oms_store_kernel::validate_relative_components`.
pub fn validate_relative_path_with_kernel(
    rel_path: &str,
    extra_reserved_names: &[String],
) -> Result<Vec<Vec<u8>>, StoreError> {
    let reserved_ids: Vec<u64> = extra_reserved_names
        .iter()
        .map(|s| component_norm_id(s.as_bytes()))
        .collect();
    let comps: Vec<Vec<u8>> = if rel_path.is_empty() {
        Vec::new()
    } else {
        rel_path
            .as_bytes()
            .split(|&b| b == b'/')
            .map(|seg| seg.to_vec())
            .collect()
    };
    validate_relative_components(&comps, &reserved_ids)?;
    Ok(comps)
}

/// Pre-validate every entry inside a `.tar.gz` archive against the Verus-verified
/// `oms_store_kernel::validate_relative_components`, `normalized_path_hash`, and
/// [`oms_store_kernel::ArchiveBudget`] BEFORE filesystem extraction.
pub fn validate_archive_with_kernel(
    archive_bytes: &[u8],
    limits: &ExtractLimits,
) -> Result<ArchiveBudget, StoreError> {
    let reserved_ids: Vec<u64> = limits
        .extra_reserved_names
        .iter()
        .map(|s| component_norm_id(s.as_bytes()))
        .collect();

    let mut budget = ArchiveBudget::new(limits.max_entries as u64, limits.max_total_bytes as u64);
    let gz = GzDecoder::new(archive_bytes);
    let mut tar = tar::Archive::new(gz);

    let entries = tar
        .entries()
        .map_err(|e| StoreError::io("read tar.gz header stream for kernel validation", e))?;

    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| StoreError::io("decode tar.gz entry for kernel validation", e))?;
        let entry_type = entry.header().entry_type();
        if entry_type != tar::EntryType::Regular && entry_type != tar::EntryType::Directory {
            return Err(StoreError::TufMetadataInvalid(format!(
                "archive contains forbidden non-regular/non-directory tar entry type {entry_type:?}"
            )));
        }

        let raw_path = entry.path_bytes().into_owned();
        if raw_path.is_empty() {
            validate_relative_components(&[], &reserved_ids)?;
        }
        let path_slice: &[u8] =
            if entry_type == tar::EntryType::Directory && raw_path.len() > 1 && raw_path.ends_with(b"/") {
                &raw_path[..raw_path.len() - 1]
            } else {
                &raw_path
            };

        if path_slice.len() > limits.max_path_bytes {
            return Err(StoreError::StoreKernel(StoreKernelError::ComponentTooLong));
        }

        let comps: Vec<Vec<u8>> = if path_slice.is_empty() {
            Vec::new()
        } else {
            path_slice
                .split(|&b| b == b'/')
                .map(|seg| seg.to_vec())
                .collect()
        };

        if comps.len() > limits.max_path_depth {
            return Err(StoreError::StoreKernel(StoreKernelError::PathDepthExceeded));
        }

        // Validate lexical containment explicitly and count actual decompressed bytes safely.
        validate_relative_components(&comps, &reserved_ids)?;

        let header_size = entry
            .header()
            .size()
            .map_err(|e| StoreError::io("read tar entry header size", e))?;
        let max_single = limits.max_file_bytes as u64;
        if header_size > max_single {
            return Err(StoreError::StoreKernel(
                StoreKernelError::ArchiveByteBudgetExceeded,
            ));
        }

        let mut limited_reader = (&mut entry).take(max_single.saturating_add(1));
        let actual_read = std::io::copy(&mut limited_reader, &mut std::io::sink())
            .map_err(|e| StoreError::io("decompress tar entry for kernel budget check", e))?;
        if actual_read > max_single {
            return Err(StoreError::StoreKernel(
                StoreKernelError::ArchiveByteBudgetExceeded,
            ));
        }

        let effective_bytes = actual_read.max(header_size);
        let norm_hash = normalized_path_hash(&comps);
        budget.admit_entry(&comps, &reserved_ids, effective_bytes, norm_hash)?;
    }

    Ok(budget)
}

// ============================================================================
// TUF Metadata Documents & Threshold Ed25519 Signatures
// ============================================================================

/// Serialize any TUF `signed` payload into deterministic canonical JSON bytes
/// (compact UTF-8 with lexicographically sorted object keys via `serde_json::Value`).
pub fn canonical_tuf_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, StoreError> {
    let json_val = serde_json::to_value(value)?;
    Ok(serde_json::to_vec(&json_val)?)
}

/// TUF metadata role discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TufRoleKind {
    Root,
    Timestamp,
    Snapshot,
    Targets,
}

impl TufRoleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Timestamp => "timestamp",
            Self::Snapshot => "snapshot",
            Self::Targets => "targets",
        }
    }
}

/// Numbered Ed25519 signing key (`(key_id, StoreKeypair)`) used to sign TUF role metadata.
#[derive(Debug, Clone)]
pub struct TufSigningKey {
    pub key_id: u64,
    pub keypair: StoreKeypair,
}

impl TufSigningKey {
    /// Generate a fresh OS-CSPRNG Ed25519 signing key assigned to `key_id`.
    pub fn generate(key_id: u64) -> Self {
        Self {
            key_id,
            keypair: StoreKeypair::generate(),
        }
    }

    /// Wrap an existing [`StoreKeypair`] with a numeric `key_id`.
    pub fn from_keypair(key_id: u64, keypair: StoreKeypair) -> Self {
        Self { key_id, keypair }
    }

    /// Reconstruct from a 64-character hex Ed25519 secret seed.
    pub fn from_secret_hex(key_id: u64, secret_hex: &str) -> Result<Self, StoreError> {
        Ok(Self {
            key_id,
            keypair: StoreKeypair::from_secret_hex(secret_hex)?,
        })
    }

    /// Return the 64-char lowercase hex Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        self.keypair.public_key_hex()
    }

    /// Return `(key_id, public_key_hex)` ready for [`TufRootRole::keys`].
    pub fn public_key_entry(&self) -> (u64, String) {
        (self.key_id, self.keypair.public_key_hex())
    }
}

/// Individual detached Ed25519 signature inside [`SignedTufRole`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufSignature {
    pub key_id: u64,
    pub sig_hex: String,
}

/// Threshold-signed TUF metadata envelope covering canonical JSON bytes of `signed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTufRole<T> {
    pub signed: T,
    pub signatures: Vec<TufSignature>,
}

impl<T: Serialize> SignedTufRole<T> {
    /// Deterministically sign `signed` with every distinct `key_id` in `signers`.
    pub fn sign(signed: T, signers: &[&TufSigningKey]) -> Result<Self, StoreError> {
        let mut role = Self {
            signed,
            signatures: Vec::with_capacity(signers.len()),
        };
        role.add_signatures(signers)?;
        Ok(role)
    }

    /// Append additional Ed25519 signatures (e.g. old-root + new-root quorums during
    /// `N -> N+1` root key rotation), deduplicating by `key_id` and sorting deterministically.
    pub fn add_signatures(&mut self, signers: &[&TufSigningKey]) -> Result<(), StoreError> {
        let canonical = self.canonical_signed_bytes()?;
        let mut existing_ids: HashSet<u64> = self.signatures.iter().map(|s| s.key_id).collect();
        for signer in signers {
            if existing_ids.insert(signer.key_id) {
                self.signatures.push(TufSignature {
                    key_id: signer.key_id,
                    sig_hex: signer.keypair.sign_bytes(&canonical),
                });
            }
        }
        self.signatures.sort_by_key(|s| s.key_id);
        Ok(())
    }

    /// Canonical UTF-8 JSON bytes covered by every Ed25519 signature.
    pub fn canonical_signed_bytes(&self) -> Result<Vec<u8>, StoreError> {
        canonical_tuf_json_bytes(&self.signed)
    }

    /// Serialize the complete signed document (`{ signed, signatures }`) as formatted JSON.
    pub fn to_pretty_json_bytes(&self) -> Result<Vec<u8>, StoreError> {
        let mut out = serde_json::to_vec_pretty(self)?;
        out.push(b'\n');
        Ok(out)
    }

    /// Count distinct authorized Ed25519 signatures over `self.canonical_signed_bytes()`,
    /// deduplicating by both `key_id` and Ed25519 public key so duplicate signatures can
    /// NEVER inflate `valid_sigs` fed into `oms_store_kernel::TufVerifierState`.
    pub fn count_valid_signatures(
        &self,
        authorized_keys: &BTreeMap<u64, String>,
    ) -> Result<u64, StoreError> {
        let canonical = self.canonical_signed_bytes()?;
        let mut seen_key_ids: HashSet<u64> = HashSet::new();
        let mut seen_pubkeys: HashSet<String> = HashSet::new();
        let mut valid_count: u64 = 0;

        for sig in &self.signatures {
            let Some(pubkey_hex) = authorized_keys.get(&sig.key_id) else {
                continue;
            };
            let norm_pub = pubkey_hex.trim().to_ascii_lowercase();
            if seen_key_ids.contains(&sig.key_id) || seen_pubkeys.contains(&norm_pub) {
                continue;
            }
            if verify_ed25519_signature(&norm_pub, &canonical, &sig.sig_hex).is_ok() {
                seen_key_ids.insert(sig.key_id);
                seen_pubkeys.insert(norm_pub);
                valid_count = valid_count.saturating_add(1);
            }
        }

        Ok(valid_count)
    }
}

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
            let vk = decode_verifying_key(pk_hex).map_err(|e| {
                StoreError::TufMetadataInvalid(format!("invalid Ed25519 key_id {kid}: {e}"))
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
        targets.sort_by(|a, b| {
            (
                a.module_id.as_str(),
                &a.version,
                a.target_triple.as_str(),
                a.artifact_digest.as_hex(),
            )
                .cmp(&(
                    b.module_id.as_str(),
                    &b.version,
                    b.target_triple.as_str(),
                    b.artifact_digest.as_hex(),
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
            Some(v) => Some(semver::Version::parse(v).map_err(|e| {
                StoreError::TufMetadataInvalid(format!("invalid requested version '{v}': {e}"))
            })?),
            None => None,
        };

        let requested_lower = module_id.to_lowercase();
        for t in &self.targets {
            if t.module_id.as_str().to_lowercase() == requested_lower
                && t.module_id.as_str() != module_id
            {
                return Err(StoreError::TufMetadataInvalid(format!(
                    "module_id lookup '{}' collides case-insensitively with target '{}'",
                    module_id, t.module_id
                )));
            }
        }

        let mut matches: Vec<&SignedTargetEntry> = self
            .targets
            .iter()
            .filter(|t| {
                t.module_id.as_str() == module_id
                    && &t.target_triple == target_triple
                    && requested_version
                        .as_ref()
                        .is_none_or(|wanted| &t.version == wanted)
            })
            .collect();

        matches.sort_by(|a, b| a.version.cmp(&b.version));
        matches.pop().ok_or_else(|| StoreError::TargetNotFound {
            module_id: module_id.to_owned(),
            version: version.map(ToOwned::to_owned),
            target_triple: target_triple.as_str().to_owned(),
        })
    }
}

// ============================================================================
// Independently Bootstrapped TUF Root & Remote Store Configuration
// ============================================================================

/// Independently bootstrapped trusted TUF root (`1.root.json`) verified out-of-band
/// from local user/admin configuration (RFC-0001 §5.1, R20).
///
/// NEVER loaded from an untrusted project repository's `oms.toml` or `oms.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufBootstrapRoot {
    pub trust_root_id: StoreTrustRootId,
    pub signed_root: SignedTufRole<TufRootRole>,
}

impl TufBootstrapRoot {
    /// Construct and cryptographically self-verify an independently bootstrapped TUF root
    /// at `now_unix_secs` via [`oms_store_kernel::TufVerifierState::bootstrap`].
    pub fn from_signed_root(
        trust_root_id: StoreTrustRootId,
        signed_root: SignedTufRole<TufRootRole>,
        now_unix_secs: u64,
    ) -> Result<Self, StoreError> {
        let bootstrap = Self {
            trust_root_id,
            signed_root,
        };
        bootstrap.validate_at(now_unix_secs)?;
        Ok(bootstrap)
    }

    /// Parse and self-verify an independently bootstrapped `1.root.json` byte slice.
    pub fn from_json_bytes(
        trust_root_id: StoreTrustRootId,
        json_bytes: &[u8],
        now_unix_secs: u64,
    ) -> Result<Self, StoreError> {
        let signed_root: SignedTufRole<TufRootRole> = serde_json::from_slice(json_bytes)?;
        Self::from_signed_root(trust_root_id, signed_root, now_unix_secs)
    }

    /// Load and self-verify an independently bootstrapped `1.root.json` from a local file
    /// (rejecting symlinks).
    pub fn from_path(
        trust_root_id: StoreTrustRootId,
        path: &Path,
        now_unix_secs: u64,
    ) -> Result<Self, StoreError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| StoreError::io(format!("lstat bootstrap root '{}'", path.display()), e))?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::InvalidTrustRoot(format!(
                "refusing symlink TUF bootstrap root '{}'",
                path.display()
            )));
        }
        let bytes = fs::read(path)
            .map_err(|e| StoreError::io(format!("read bootstrap root '{}'", path.display()), e))?;
        Self::from_json_bytes(trust_root_id, &bytes, now_unix_secs)
    }

    /// Validate structural invariants and threshold signatures without checking wall-clock
    /// expiry (used when reloading an already-persisted historical `1.root.json` after rotation).
    pub fn validate_structure_and_quorum(&self) -> Result<(), StoreError> {
        if self.signed_root.signed.store_trust_root_id != self.trust_root_id {
            return Err(StoreError::InvalidTrustRoot(format!(
                "bootstrap root trust_root_id '{}' does not match configured '{}'",
                self.signed_root.signed.store_trust_root_id, self.trust_root_id
            )));
        }
        let kernel_root = self.signed_root.signed.to_kernel_root_meta();
        if !kernel_root.is_well_formed() {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InvalidBootstrapRoot,
            ));
        }
        self.signed_root.signed.validate()?;

        let root_keys = self
            .signed_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Root)?;
        let valid_sigs = self.signed_root.count_valid_signatures(&root_keys)?;
        if valid_sigs < self.signed_root.signed.threshold {
            return Err(StoreError::StoreKernel(
                StoreKernelError::InsufficientRoleSignatures,
            ));
        }
        Ok(())
    }

    /// Full initial bootstrap validation at `now_unix_secs`, including Verus-verified
    /// [`oms_store_kernel::TufVerifierState::bootstrap`] freshness check.
    pub fn validate_at(&self, now_unix_secs: u64) -> Result<TufVerifierState, StoreError> {
        let kernel_root = self.signed_root.signed.to_kernel_root_meta();
        let state = TufVerifierState::bootstrap(kernel_root, now_unix_secs)?;
        self.validate_structure_and_quorum()?;
        Ok(state)
    }
}

/// Phase 2 TUF Remote Store Configuration (RFC-0001 §5.1, R20).
///
/// Requires an independently bootstrapped [`TufBootstrapRoot`] and an `http://` or `https://`
/// repository base URL. Non-TUF mutable store URIs (`git://`, `ssh://`, `oci://`, `ftp://`,
/// `s3://`, `git@...`) strictly fail closed with [`StoreError::RemoteMutableStoreDisabledUntilTuf`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufRemoteStoreConfig {
    pub trust_root_id: StoreTrustRootId,
    pub repository_url: String,
    pub bootstrap_root: TufBootstrapRoot,
    pub offline: bool,
    pub max_metadata_bytes: usize,
    pub request_timeout_ms: u64,
}

impl TufRemoteStoreConfig {
    /// Construct and validate a Phase 2 TUF remote store configuration.
    pub fn new(
        trust_root_id: StoreTrustRootId,
        repository_url: impl Into<String>,
        bootstrap_root: TufBootstrapRoot,
    ) -> Result<Self, StoreError> {
        let raw_url = repository_url.into();
        let normalized_url = validate_tuf_http_repository_url(&raw_url)?;
        if trust_root_id != bootstrap_root.trust_root_id {
            return Err(StoreError::InvalidTrustRoot(format!(
                "TufRemoteStoreConfig trust_root_id '{}' does not match bootstrap_root '{}'",
                trust_root_id, bootstrap_root.trust_root_id
            )));
        }
        bootstrap_root.validate_structure_and_quorum()?;

        Ok(Self {
            trust_root_id,
            repository_url: normalized_url,
            bootstrap_root,
            offline: false,
            max_metadata_bytes: DEFAULT_TUF_MAX_METADATA_BYTES,
            request_timeout_ms: DEFAULT_TUF_REQUEST_TIMEOUT_MS,
        })
    }

    /// Enable or disable explicit offline mode (uses cached metadata & artifacts in
    /// [`TufStateStore`] with zero network I/O, while strictly enforcing `now < expires_at`
    /// through `oms_store_kernel::TufVerifierState`).
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    /// Override the maximum accepted byte length for any TUF JSON metadata file.
    pub fn with_max_metadata_bytes(mut self, max_metadata_bytes: usize) -> Self {
        self.max_metadata_bytes = max_metadata_bytes;
        self
    }

    /// Override the per-request HTTP timeout in milliseconds.
    pub fn with_request_timeout_ms(mut self, request_timeout_ms: u64) -> Self {
        self.request_timeout_ms = request_timeout_ms;
        self
    }

    /// Join a relative TUF metadata or artifact path onto `self.repository_url`.
    pub fn endpoint_url(&self, rel_path: &str) -> Result<Url, StoreError> {
        validate_relative_path_with_kernel(rel_path, &[])?;
        let base = Url::parse(&self.repository_url).map_err(|e| StoreError::TufTransport {
            url: self.repository_url.clone(),
            reason: format!("invalid repository URL: {e}"),
        })?;
        base.join(rel_path).map_err(|e| StoreError::TufTransport {
            url: format!("{}{rel_path}", self.repository_url),
            reason: format!("failed to join relative TUF path '{rel_path}': {e}"),
        })
    }
}

fn validate_tuf_http_repository_url(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    // Non-TUF mutable VCS / container / transport schemes ALWAYS fail closed under R20.
    const NON_TUF_MUTABLE_PREFIXES: &[&str] = &[
        "git://",
        "ssh://",
        "git+http://",
        "git+https://",
        "git+ssh://",
        "oci://",
        "ftp://",
        "ftps://",
        "s3://",
        "ws://",
        "wss://",
    ];
    if NON_TUF_MUTABLE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(StoreError::RemoteMutableStoreDisabledUntilTuf {
            uri: trimmed.to_owned(),
        });
    }
    if !trimmed.starts_with('/') && !trimmed.starts_with('.') {
        if let Some((before_colon, after_colon)) = trimmed.split_once(':') {
            if before_colon.contains('@')
                && !before_colon.contains('/')
                && !after_colon.is_empty()
            {
                return Err(StoreError::RemoteMutableStoreDisabledUntilTuf {
                    uri: trimmed.to_owned(),
                });
            }
        }
    }

    let mut parsed = Url::parse(trimmed).map_err(|e| StoreError::TufTransport {
        url: trimmed.to_owned(),
        reason: format!("invalid HTTP(S) TUF repository URL: {e}"),
    })?;

    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(StoreError::RemoteMutableStoreDisabledUntilTuf {
                uri: trimmed.to_owned(),
            });
        }
    }

    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(StoreError::TufTransport {
            url: trimmed.to_owned(),
            reason: "TUF repository URL must include a non-empty host".to_owned(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StoreError::TufTransport {
            url: trimmed.to_owned(),
            reason: "TUF repository URL must not embed credentials".to_owned(),
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(StoreError::TufTransport {
            url: trimmed.to_owned(),
            reason: "TUF repository base URL must not contain query or fragment components"
                .to_owned(),
        });
    }

    // Ensure trailing `/` on the base path so `Url::join("timestamp.json")` appends cleanly.
    if !parsed.path().ends_with('/') {
        let new_path = format!("{}/", parsed.path());
        parsed.set_path(&new_path);
    }

    Ok(parsed.into())
}

// ============================================================================
// Persistent SQLite WAL TUF State Store (`tuf_state.sqlite`)
// ============================================================================

/// Snapshot of persisted TUF trust state, monotonic high-water marks, and offline metadata cache
/// for a single `store_trust_root_id` inside [`TufStateStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedTufRepoState {
    pub store_trust_root_id: StoreTrustRootId,
    pub bootstrap_root: SignedTufRole<TufRootRole>,
    pub current_root: SignedTufRole<TufRootRole>,
    pub high_water_root: u64,
    pub high_water_timestamp: u64,
    pub high_water_snapshot: u64,
    pub high_water_targets: u64,
    pub cached_timestamp_json: Option<String>,
    pub cached_snapshot_json: Option<String>,
    pub cached_targets_json: Option<String>,
    pub updated_at_unix_secs: u64,
}

/// Persistent SQLite WAL state store (`tuf_state.sqlite`) storing independently bootstrapped
/// roots, rotated accepted roots, monotonic high-water versions (`root`, `timestamp`,
/// `snapshot`, `targets`), and cached verified metadata/artifacts for offline mode.
#[derive(Clone)]
pub struct TufStateStore {
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for TufStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TufStateStore")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl TufStateStore {
    /// Open or initialize `tuf_state.sqlite` in SQLite WAL mode (`0o600` file in `0o700` dir).
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let db_path = db_path.into();
        if db_path.as_os_str().is_empty() {
            return Err(StoreError::GrantStorePathUnsafe(
                "TUF state db_path must not be empty".to_owned(),
            ));
        }

        for comp in db_path.components() {
            if comp.as_os_str() == ".git" {
                return Err(StoreError::GrantStorePathUnsafe(format!(
                    "refusing TUF state store inside .git directory: '{}'",
                    db_path.display()
                )));
            }
        }

        if let Ok(meta) = fs::symlink_metadata(&db_path) {
            if meta.file_type().is_symlink() {
                return Err(StoreError::GrantStorePathUnsafe(format!(
                    "refusing symlink TUF state database '{}'",
                    db_path.display()
                )));
            }
        }

        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_private_dir(parent)?;
            }
        }

        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA secure_delete = ON;

            CREATE TABLE IF NOT EXISTS tuf_repository_state (
                store_trust_root_id TEXT PRIMARY KEY NOT NULL,
                bootstrap_root_json TEXT NOT NULL,
                current_root_json TEXT NOT NULL,
                high_water_root INTEGER NOT NULL,
                high_water_timestamp INTEGER NOT NULL,
                high_water_snapshot INTEGER NOT NULL,
                high_water_targets INTEGER NOT NULL,
                cached_timestamp_json TEXT,
                cached_snapshot_json TEXT,
                cached_targets_json TEXT,
                updated_at_unix_secs INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tuf_cached_artifacts (
                store_trust_root_id TEXT NOT NULL,
                artifact_digest TEXT NOT NULL,
                archive_bytes BLOB NOT NULL,
                cached_at_unix_secs INTEGER NOT NULL,
                PRIMARY KEY (store_trust_root_id, artifact_digest)
            );
            ",
        )?;

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| StoreError::io(format!("chmod 0o600 '{}'", db_path.display()), e))?;

        Ok(Self {
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Path to `tuf_state.sqlite`.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Verify that `tuf_state.sqlite` resides strictly outside `project_root`.
    pub fn assert_outside_project(&self, project_root: &Path) -> Result<(), StoreError> {
        let db_canon = fs::canonicalize(&self.db_path).unwrap_or_else(|_| self.db_path.clone());
        let proj_canon =
            fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
        if db_canon.starts_with(&proj_canon) {
            return Err(StoreError::GrantStorePathUnsafe(format!(
                "TUF state store '{}' must not reside inside project directory '{}'",
                db_canon.display(),
                proj_canon.display()
            )));
        }
        Ok(())
    }

    /// Ensure `bootstrap` is durably recorded for `bootstrap.trust_root_id`.
    ///
    /// - On first bootstrap, validates `bootstrap` at `now_unix_secs` via
    ///   [`oms_store_kernel::TufVerifierState::bootstrap`] and initializes high-water marks.
    /// - On subsequent runs (including after restarts and `1.root -> N.root` rotations),
    ///   verifies that the configured `bootstrap` matches the originally bootstrapped root
    ///   while strictly preserving the rotated `current_root` and monotonic high-water marks.
    pub fn ensure_bootstrapped(
        &self,
        bootstrap: &TufBootstrapRoot,
        now_unix_secs: u64,
    ) -> Result<PersistedTufRepoState, StoreError> {
        if let Some(existing) = self.load_state(&bootstrap.trust_root_id)? {
            bootstrap.validate_structure_and_quorum()?;
            let existing_canon = existing.bootstrap_root.canonical_signed_bytes()?;
            let incoming_canon = bootstrap.signed_root.canonical_signed_bytes()?;
            if existing_canon != incoming_canon {
                return Err(StoreError::InvalidTrustRoot(format!(
                    "configured bootstrap root for '{}' disagrees with persisted out-of-band bootstrap root",
                    bootstrap.trust_root_id
                )));
            }
            return Ok(existing);
        }

        let initial_verifier = bootstrap.validate_at(now_unix_secs)?;
        let root_json = String::from_utf8(bootstrap.signed_root.to_pretty_json_bytes()?)
            .map_err(|e| StoreError::TufMetadataInvalid(format!("UTF-8 error: {e}")))?;
        let hw_root = u64_to_sql_i64(initial_verifier.high_water_root())?;
        let updated_i64 = u64_to_sql_i64(now_unix_secs)?;

        let conn = self.lock_conn();
        conn.execute(
            "
            INSERT INTO tuf_repository_state (
                store_trust_root_id,
                bootstrap_root_json,
                current_root_json,
                high_water_root,
                high_water_timestamp,
                high_water_snapshot,
                high_water_targets,
                cached_timestamp_json,
                cached_snapshot_json,
                cached_targets_json,
                updated_at_unix_secs
            ) VALUES (?1, ?2, ?3, ?4, 0, 0, 0, NULL, NULL, NULL, ?5)
            ",
            params![
                bootstrap.trust_root_id.as_str(),
                root_json,
                root_json,
                hw_root,
                updated_i64,
            ],
        )?;
        drop(conn);

        self.load_state(&bootstrap.trust_root_id)?.ok_or_else(|| {
            StoreError::TufMetadataInvalid("persisted TUF bootstrap state missing".to_owned())
        })
    }

    /// Load the persisted TUF repository state for `trust_root_id`, if bootstrapped.
    pub fn load_state(
        &self,
        trust_root_id: &StoreTrustRootId,
    ) -> Result<Option<PersistedTufRepoState>, StoreError> {
        let conn = self.lock_conn();
        let row_opt = conn
            .query_row(
                "
                SELECT store_trust_root_id,
                       bootstrap_root_json,
                       current_root_json,
                       high_water_root,
                       high_water_timestamp,
                       high_water_snapshot,
                       high_water_targets,
                       cached_timestamp_json,
                       cached_snapshot_json,
                       cached_targets_json,
                       updated_at_unix_secs
                  FROM tuf_repository_state
                 WHERE store_trust_root_id = ?1
                ",
                params![trust_root_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<String>>(9)?,
                        row.get::<_, i64>(10)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            root_id_str,
            bootstrap_json,
            current_json,
            hw_root,
            hw_ts,
            hw_snap,
            hw_targets,
            cached_ts,
            cached_snap,
            cached_targets,
            updated_at,
        )) = row_opt
        else {
            return Ok(None);
        };

        let store_trust_root_id = StoreTrustRootId::new(root_id_str)?;
        let bootstrap_root: SignedTufRole<TufRootRole> = serde_json::from_str(&bootstrap_json)?;
        let current_root: SignedTufRole<TufRootRole> = serde_json::from_str(&current_json)?;

        Ok(Some(PersistedTufRepoState {
            store_trust_root_id,
            bootstrap_root,
            current_root,
            high_water_root: sql_i64_to_u64(hw_root)?,
            high_water_timestamp: sql_i64_to_u64(hw_ts)?,
            high_water_snapshot: sql_i64_to_u64(hw_snap)?,
            high_water_targets: sql_i64_to_u64(hw_targets)?,
            cached_timestamp_json: cached_ts,
            cached_snapshot_json: cached_snap,
            cached_targets_json: cached_targets,
            updated_at_unix_secs: sql_i64_to_u64(updated_at)?,
        }))
    }

    /// Reconstruct the Verus-verified [`oms_store_kernel::TufVerifierState`] directly from the
    /// persisted `current_root` and monotonic high-water marks `(high_water_root,
    /// high_water_timestamp, high_water_snapshot, high_water_targets)` so rollback across
    /// process restarts is impossible.
    pub fn reconstruct_verifier_state(
        &self,
        trust_root_id: &StoreTrustRootId,
    ) -> Result<(TufVerifierState, SignedTufRole<TufRootRole>), StoreError> {
        let persisted = self.load_state(trust_root_id)?.ok_or_else(|| {
            StoreError::TufMetadataInvalid(format!(
                "TUF state store has no bootstrapped root for '{trust_root_id}'"
            ))
        })?;

        persisted.current_root.signed.validate()?;
        if persisted.current_root.signed.version != persisted.high_water_root {
            return Err(StoreError::TufMetadataInvalid(format!(
                "persisted current_root version {} disagrees with high_water_root {}",
                persisted.current_root.signed.version, persisted.high_water_root
            )));
        }

        let kernel_root = persisted.current_root.signed.to_kernel_root_meta();
        if kernel_root.expires_at == 0 {
            return Err(StoreError::StoreKernel(StoreKernelError::RootExpired));
        }

        // Seed TufVerifierState at logical epoch 0 (`0 < expires_at`) so persisted monotonic
        // high-water marks are restored even if previously cached role metadata has since expired;
        // every subsequent `verify_timestamp` / `verify_snapshot` / `verify_targets_and_activate`
        // enforces live `now_unix_secs < expires_at` and overwrites in-flight accepted metas.
        let mut verifier = TufVerifierState::bootstrap(kernel_root, 0)?;
        let threshold = persisted.current_root.signed.threshold;

        let hw_ts = persisted.high_water_timestamp;
        let hw_snap = persisted.high_water_snapshot;
        let hw_targets = persisted.high_water_targets;

        if (hw_snap > 0 && hw_ts == 0) || (hw_targets > 0 && hw_snap == 0) {
            return Err(StoreError::TufMetadataInvalid(format!(
                "inconsistent persisted TUF high-water tuple (ts={hw_ts}, snap={hw_snap}, targets={hw_targets})"
            )));
        }

        if hw_ts > 0 {
            let ts_seed = TimestampMeta {
                version: hw_ts,
                snapshot_version: hw_snap.max(1),
                expires_at: u64::MAX,
            };
            verifier.verify_timestamp(ts_seed, threshold, 0)?;
        }
        if hw_snap > 0 {
            let snap_seed = SnapshotMeta {
                version: hw_snap,
                targets_version: hw_targets.max(1),
                expires_at: u64::MAX,
            };
            verifier.verify_snapshot(snap_seed, threshold, 0)?;
        }
        if hw_targets > 0 {
            let targets_seed = TargetsMeta {
                version: hw_targets,
                expires_at: u64::MAX,
                target_digest: Digest256::zero(),
            };
            let _ =
                verifier.verify_targets_and_activate(targets_seed, Digest256::zero(), threshold, 0)?;
        }

        debug_assert_eq!(verifier.high_water_root(), persisted.high_water_root);
        debug_assert_eq!(verifier.high_water_timestamp(), hw_ts);
        debug_assert_eq!(verifier.high_water_snapshot(), hw_snap);
        debug_assert_eq!(verifier.high_water_targets(), hw_targets);

        Ok((verifier, persisted.current_root))
    }

    /// Durably record an accepted `N -> N+1` TUF root rotation verified by
    /// `TufVerifierState::apply_root_rotation`.
    pub fn persist_rotated_root(
        &self,
        trust_root_id: &StoreTrustRootId,
        new_root: &SignedTufRole<TufRootRole>,
        now_unix_secs: u64,
    ) -> Result<(), StoreError> {
        let new_root_json = String::from_utf8(new_root.to_pretty_json_bytes()?)
            .map_err(|e| StoreError::TufMetadataInvalid(format!("UTF-8 error: {e}")))?;
        let new_version = new_root.signed.version;

        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let cur_hw_root_i64: i64 = tx.query_row(
            "SELECT high_water_root FROM tuf_repository_state WHERE store_trust_root_id = ?1",
            params![trust_root_id.as_str()],
            |r| r.get(0),
        )?;
        let cur_hw_root = sql_i64_to_u64(cur_hw_root_i64)?;
        if new_version <= cur_hw_root {
            return Err(StoreError::StoreKernel(StoreKernelError::RootVersionMismatch));
        }

        tx.execute(
            "
            UPDATE tuf_repository_state
               SET current_root_json = ?1,
                   high_water_root = ?2,
                   updated_at_unix_secs = ?3
             WHERE store_trust_root_id = ?4
            ",
            params![
                new_root_json,
                u64_to_sql_i64(new_version)?,
                u64_to_sql_i64(now_unix_secs)?,
                trust_root_id.as_str(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically persist monotonic high-water marks and exact verified raw JSON documents
    /// (`timestamp.json`, `snapshot.json`, `targets.json`) after full TUF verification succeeds.
    pub fn persist_verified_metadata(
        &self,
        trust_root_id: &StoreTrustRootId,
        verifier: &TufVerifierState,
        timestamp_raw_json: &str,
        snapshot_raw_json: &str,
        targets_raw_json: &str,
        now_unix_secs: u64,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let (cur_root, cur_ts, cur_snap, cur_targets): (i64, i64, i64, i64) = tx.query_row(
            "
            SELECT high_water_root,
                   high_water_timestamp,
                   high_water_snapshot,
                   high_water_targets
              FROM tuf_repository_state
             WHERE store_trust_root_id = ?1
            ",
            params![trust_root_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;

        let new_root = verifier.high_water_root();
        let new_ts = verifier.high_water_timestamp();
        let new_snap = verifier.high_water_snapshot();
        let new_targets = verifier.high_water_targets();

        if new_root < sql_i64_to_u64(cur_root)? {
            return Err(StoreError::StoreKernel(StoreKernelError::RootVersionMismatch));
        }
        if new_ts < sql_i64_to_u64(cur_ts)? {
            return Err(StoreError::StoreKernel(StoreKernelError::TimestampRollback));
        }
        if new_snap < sql_i64_to_u64(cur_snap)? {
            return Err(StoreError::StoreKernel(StoreKernelError::SnapshotRollback));
        }
        if new_targets < sql_i64_to_u64(cur_targets)? {
            return Err(StoreError::StoreKernel(StoreKernelError::TargetsRollback));
        }

        tx.execute(
            "
            UPDATE tuf_repository_state
               SET high_water_root = ?1,
                   high_water_timestamp = ?2,
                   high_water_snapshot = ?3,
                   high_water_targets = ?4,
                   cached_timestamp_json = ?5,
                   cached_snapshot_json = ?6,
                   cached_targets_json = ?7,
                   updated_at_unix_secs = ?8
             WHERE store_trust_root_id = ?9
            ",
            params![
                u64_to_sql_i64(new_root)?,
                u64_to_sql_i64(new_ts)?,
                u64_to_sql_i64(new_snap)?,
                u64_to_sql_i64(new_targets)?,
                timestamp_raw_json,
                snapshot_raw_json,
                targets_raw_json,
                u64_to_sql_i64(now_unix_secs)?,
                trust_root_id.as_str(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Cache a digest-verified `.tar.gz` artifact inside `tuf_state.sqlite` so explicit
    /// `offline: true` mode can install & re-verify digests with zero network access.
    pub fn cache_verified_artifact(
        &self,
        trust_root_id: &StoreTrustRootId,
        artifact_digest: &ArtifactDigest,
        archive_bytes: &[u8],
        now_unix_secs: u64,
    ) -> Result<(), StoreError> {
        let actual = ArtifactDigest::sha256_of(archive_bytes);
        if &actual != artifact_digest {
            return Err(StoreError::StoreKernel(
                StoreKernelError::ArtifactDigestMismatch,
            ));
        }
        let conn = self.lock_conn();
        conn.execute(
            "
            INSERT OR REPLACE INTO tuf_cached_artifacts (
                store_trust_root_id,
                artifact_digest,
                archive_bytes,
                cached_at_unix_secs
            ) VALUES (?1, ?2, ?3, ?4)
            ",
            params![
                trust_root_id.as_str(),
                artifact_digest.as_hex(),
                archive_bytes,
                u64_to_sql_i64(now_unix_secs)?,
            ],
        )?;
        Ok(())
    }

    /// Load a cached `.tar.gz` artifact for `(trust_root_id, artifact_digest)` during offline mode.
    pub fn load_cached_artifact(
        &self,
        trust_root_id: &StoreTrustRootId,
        artifact_digest: &ArtifactDigest,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let conn = self.lock_conn();
        let bytes_opt = conn
            .query_row(
                "
                SELECT archive_bytes
                  FROM tuf_cached_artifacts
                 WHERE store_trust_root_id = ?1
                   AND artifact_digest = ?2
                ",
                params![trust_root_id.as_str(), artifact_digest.as_hex()],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(bytes_opt)
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

// ============================================================================
// TUF Repository Publisher (`1.root.json`, `N.root.json`, `timestamp`, `snapshot`, `targets`)
// ============================================================================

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
        self.publish_root_version(1, threshold, keys, BTreeMap::new(), signers, expires_at_unix_secs)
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
        atomic_write_file(&self.repo_dir.join(format!("{version}.root.json")), &bytes, 0o600)?;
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
        let (signed_targets, targets_sha256) = self.write_targets(
            targets_version,
            targets,
            signers,
            expires_at_unix_secs,
        )?;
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

// ============================================================================
// HTTP(S) + Offline TUF Remote Client (`TufRemoteClient`)
// ============================================================================

/// Verified TUF repository catalog returned by [`TufRemoteClient::sync_verified_targets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTufCatalog {
    pub current_root: SignedTufRole<TufRootRole>,
    pub timestamp: SignedTufRole<TufTimestampRole>,
    pub snapshot: SignedTufRole<TufSnapshotRole>,
    pub targets: SignedTufRole<TufTargetsRole>,
}

/// Authenticated target descriptor, verified `.tar.gz` bytes, and Verus-verified
/// [`ActivatedTarget`] receipt returned by [`TufRemoteClient::fetch_and_verify_target`].
#[derive(Debug, Clone)]
pub struct VerifiedTufTargetArtifact {
    pub target: SignedTargetEntry,
    pub archive_bytes: Vec<u8>,
    pub activated_receipt: ActivatedTarget,
    pub archive_budget: ArchiveBudget,
    pub current_root_version: u64,
}

/// Fail-closed HTTP(S) and offline TUF client wired directly to
/// `oms_store_kernel::TufVerifierState` and [`TufStateStore`].
#[derive(Debug, Clone)]
pub struct TufRemoteClient {
    config: TufRemoteStoreConfig,
    state_store: TufStateStore,
    http_client: reqwest::Client,
    max_archive_bytes: usize,
    extract_limits: ExtractLimits,
}

impl TufRemoteClient {
    /// Construct a new `TufRemoteClient` with redirects unconditionally disabled (`Policy::none()`).
    pub fn new(config: TufRemoteStoreConfig, state_store: TufStateStore) -> Result<Self, StoreError> {
        let _ = validate_tuf_http_repository_url(&config.repository_url)?;
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(config.request_timeout_ms))
            .build()
            .map_err(|e| StoreError::TufTransport {
                url: config.repository_url.clone(),
                reason: format!("failed to build HTTP client: {e}"),
            })?;

        let extract_limits = ExtractLimits {
            max_entries: 4096,
            max_file_bytes: 128 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_path_depth: 32,
            max_path_bytes: 1024,
            allow_executable_files: true,
            extra_reserved_names: Vec::new(),
        };

        Ok(Self {
            config,
            state_store,
            http_client,
            max_archive_bytes: DEFAULT_TUF_MAX_ARCHIVE_BYTES,
            extract_limits,
        })
    }

    /// Override maximum allowed `.tar.gz` download size.
    pub fn with_max_archive_bytes(mut self, max_archive_bytes: usize) -> Self {
        self.max_archive_bytes = max_archive_bytes;
        self
    }

    /// Override extraction budget limits verified via `oms_store_kernel::ArchiveBudget`.
    pub fn with_extract_limits(mut self, limits: ExtractLimits) -> Self {
        self.extract_limits = limits;
        self
    }

    /// Reference to the underlying [`TufRemoteStoreConfig`].
    pub fn config(&self) -> &TufRemoteStoreConfig {
        &self.config
    }

    /// Reference to the backing [`TufStateStore`].
    pub fn state_store(&self) -> &TufStateStore {
        &self.state_store
    }

    /// Synchronize and verify the TUF metadata chain (`root -> timestamp -> snapshot -> targets`)
    /// at current wall-clock time without downloading target archives.
    pub async fn sync_verified_targets(&self) -> Result<VerifiedTufCatalog, StoreError> {
        self.sync_verified_targets_at(now_unix_secs()).await
    }

    /// Synchronize and verify the TUF metadata chain (`root -> timestamp -> snapshot -> targets`)
    /// at an explicit `now_unix_secs` timestamp.
    pub async fn sync_verified_targets_at(
        &self,
        now_unix_secs: u64,
    ) -> Result<VerifiedTufCatalog, StoreError> {
        let chain = self.fetch_and_verify_metadata_chain(now_unix_secs).await?;

        // Exercise `verify_targets_and_activate` on a cloned state against the targets metadata
        // version, freshness, mix-and-match, rollback, and threshold signature invariants.
        let probe_digest = match chain.signed_targets.signed.targets.first() {
            Some(first) => artifact_digest_to_kernel(&first.artifact_digest)?,
            None => Digest256::zero(),
        };
        let mut probe_verifier = chain.verifier.clone();
        let _ = probe_verifier.verify_targets_and_activate(
            TargetsMeta {
                version: chain.signed_targets.signed.version,
                expires_at: chain.signed_targets.signed.expires_at_unix_secs,
                target_digest: probe_digest,
            },
            probe_digest,
            chain.valid_targets_sigs,
            now_unix_secs,
        )?;

        Ok(VerifiedTufCatalog {
            current_root: chain.current_root,
            timestamp: chain.signed_timestamp,
            snapshot: chain.signed_snapshot,
            targets: chain.signed_targets,
        })
    }

    /// Run the full TUF update + artifact download + digest + `ArchiveBudget` verification
    /// pipeline at current wall-clock time.
    pub async fn fetch_and_verify_target(
        &self,
        module_id: &str,
        version: Option<&str>,
        target_triple: &TargetTriple,
    ) -> Result<VerifiedTufTargetArtifact, StoreError> {
        self.fetch_and_verify_target_at(module_id, version, target_triple, now_unix_secs())
            .await
    }

    /// Run the full TUF update + artifact download + digest + `ArchiveBudget` verification
    /// pipeline at an explicit `now_unix_secs` timestamp.
    pub async fn fetch_and_verify_target_at(
        &self,
        module_id: &str,
        version: Option<&str>,
        target_triple: &TargetTriple,
        now_unix_secs: u64,
    ) -> Result<VerifiedTufTargetArtifact, StoreError> {
        let mut chain = self.fetch_and_verify_metadata_chain(now_unix_secs).await?;

        // Check targets metadata version/rollback/expiry/signatures BEFORE resolving or
        // downloading potentially large `.tar.gz` archives so rollbacks & weak quorums fail
        // closed immediately even if target lists changed between versions.
        let precheck_digest = Digest256::zero();
        let mut precheck_verifier = chain.verifier.clone();
        let _ = precheck_verifier.verify_targets_and_activate(
            TargetsMeta {
                version: chain.signed_targets.signed.version,
                expires_at: chain.signed_targets.signed.expires_at_unix_secs,
                target_digest: precheck_digest,
            },
            precheck_digest,
            chain.valid_targets_sigs,
            now_unix_secs,
        )?;

        let target = chain
            .signed_targets
            .signed
            .resolve_target(module_id, version, target_triple)?
            .clone();

        // Validate relative archive path via `oms-store-kernel` prior to download.
        let _ = validate_relative_path_with_kernel(target.archive_rel_path.as_str(), &[])?;

        let archive_bytes = if self.config.offline {
            self.state_store
                .load_cached_artifact(&self.config.trust_root_id, &target.artifact_digest)?
                .ok_or_else(|| {
                    StoreError::TufMetadataInvalid(format!(
                        "offline mode requested, but artifact '{}' ({}) is not cached in TufStateStore",
                        target.module_id, target.artifact_digest
                    ))
                })?
        } else {
            let artifact_url = self.config.endpoint_url(target.archive_rel_path.as_str())?;
            self.http_get_bounded(&artifact_url, self.max_archive_bytes)
                .await?
        };

        let computed_digest = ArtifactDigest::sha256_of(&archive_bytes);
        let computed_kernel_digest = artifact_digest_to_kernel(&computed_digest)?;
        let targets_meta = chain
            .signed_targets
            .signed
            .to_kernel_targets_meta(&target.artifact_digest)?;

        // Authoritative Verus-verified TUF Targets + Artifact Digest activation check!
        let activated_receipt = chain.verifier.verify_targets_and_activate(
            targets_meta,
            computed_kernel_digest,
            chain.valid_targets_sigs,
            now_unix_secs,
        )?;

        // Pre-extraction Verus-verified lexical archive path & budget validation!
        let archive_budget = validate_archive_with_kernel(&archive_bytes, &self.extract_limits)?;

        // Persist updated monotonic high-water marks + raw verified metadata + cached artifact
        // atomically to `tuf_state.sqlite`.
        if !self.config.offline {
            self.state_store.persist_verified_metadata(
                &self.config.trust_root_id,
                &chain.verifier,
                &chain.timestamp_raw_json,
                &chain.snapshot_raw_json,
                &chain.targets_raw_json,
                now_unix_secs,
            )?;
            self.state_store.cache_verified_artifact(
                &self.config.trust_root_id,
                &target.artifact_digest,
                &archive_bytes,
                now_unix_secs,
            )?;
        }

        Ok(VerifiedTufTargetArtifact {
            target,
            archive_bytes,
            activated_receipt,
            archive_budget,
            current_root_version: chain.current_root.signed.version,
        })
    }

    async fn fetch_and_verify_metadata_chain(
        &self,
        now_unix_secs: u64,
    ) -> Result<VerifiedMetadataChain, StoreError> {
        let persisted = self
            .state_store
            .ensure_bootstrapped(&self.config.bootstrap_root, now_unix_secs)?;
        let (mut verifier, mut current_root) = self
            .state_store
            .reconstruct_verifier_state(&self.config.trust_root_id)?;

        let (timestamp_raw_json, snapshot_raw_json, targets_raw_json) = if self.config.offline {
            let ts_raw = persisted.cached_timestamp_json.ok_or_else(|| {
                StoreError::TufMetadataInvalid(
                    "offline mode requested, but no cached timestamp.json exists in TufStateStore"
                        .to_owned(),
                )
            })?;
            let snap_raw = persisted.cached_snapshot_json.ok_or_else(|| {
                StoreError::TufMetadataInvalid(
                    "offline mode requested, but no cached snapshot.json exists in TufStateStore"
                        .to_owned(),
                )
            })?;
            let targets_raw = persisted.cached_targets_json.ok_or_else(|| {
                StoreError::TufMetadataInvalid(
                    "offline mode requested, but no cached targets.json exists in TufStateStore"
                        .to_owned(),
                )
            })?;
            (ts_raw, snap_raw, targets_raw)
        } else {
            // Step 1: Sequential `N+1.root.json` rotations (checked by both old-root and new-root
            // threshold quorums via `TufVerifierState::apply_root_rotation`).
            for _ in 0..MAX_TUF_ROOT_ROTATIONS {
                let next_version = current_root
                    .signed
                    .version
                    .checked_add(1)
                    .ok_or(StoreError::StoreKernel(StoreKernelError::RootVersionOverflow))?;
                let rel = format!("{next_version}.root.json");
                let url = self.config.endpoint_url(&rel)?;
                let Some(raw_bytes) = self
                    .http_get_optional_bounded(&url, self.config.max_metadata_bytes)
                    .await?
                else {
                    break;
                };

                let candidate_root: SignedTufRole<TufRootRole> =
                    parse_tuf_json(&raw_bytes, &rel)?;
                if candidate_root.signed.store_trust_root_id != self.config.trust_root_id {
                    return Err(StoreError::TufMetadataInvalid(format!(
                        "rotated root '{rel}' trust_root_id '{}' does not match '{}'",
                        candidate_root.signed.store_trust_root_id, self.config.trust_root_id
                    )));
                }

                let old_root_keys = current_root
                    .signed
                    .authorized_keys_for_role(TufRoleKind::Root)?;
                let valid_old_sigs = candidate_root.count_valid_signatures(&old_root_keys)?;

                // Validate new root key material before counting new-root signatures; if key count
                // or distinctness is malformed, feed into `apply_root_rotation` so `oms-store-kernel`
                // returns the exact `StoreKernelError`.
                let candidate_kernel_meta = candidate_root.signed.to_kernel_root_meta();
                if !candidate_kernel_meta.is_well_formed() {
                    verifier.apply_root_rotation(
                        candidate_kernel_meta.clone(),
                        valid_old_sigs,
                        0,
                        now_unix_secs,
                    )?;
                }
                candidate_root.signed.validate()?;

                let new_root_keys = candidate_root
                    .signed
                    .authorized_keys_for_role(TufRoleKind::Root)?;
                let valid_new_sigs = candidate_root.count_valid_signatures(&new_root_keys)?;

                verifier.apply_root_rotation(
                    candidate_kernel_meta,
                    valid_old_sigs,
                    valid_new_sigs,
                    now_unix_secs,
                )?;

                self.state_store.persist_rotated_root(
                    &self.config.trust_root_id,
                    &candidate_root,
                    now_unix_secs,
                )?;
                current_root = candidate_root;
            }

            let ts_url = self.config.endpoint_url("timestamp.json")?;
            let ts_bytes = self
                .http_get_bounded(&ts_url, self.config.max_metadata_bytes)
                .await?;
            let ts_str = bytes_to_utf8(ts_bytes, "timestamp.json")?;

            // Authenticate `timestamp.json` BEFORE fetching `snapshot.json` or `targets.json`!
            let prelim_ts: SignedTufRole<TufTimestampRole> =
                parse_tuf_json(ts_str.as_bytes(), "timestamp.json")?;
            prelim_ts.signed.validate(&self.config.trust_root_id)?;
            let ts_keys = current_root
                .signed
                .authorized_keys_for_role(TufRoleKind::Timestamp)?;
            let prelim_ts_sigs = prelim_ts.count_valid_signatures(&ts_keys)?;
            let mut prelim_verifier = verifier.clone();
            prelim_verifier.verify_timestamp(
                prelim_ts.signed.to_kernel_timestamp_meta(),
                prelim_ts_sigs,
                now_unix_secs,
            )?;

            let snap_url = self.config.endpoint_url("snapshot.json")?;
            let snap_bytes = self
                .http_get_bounded(&snap_url, self.config.max_metadata_bytes)
                .await?;
            let snap_str = bytes_to_utf8(snap_bytes, "snapshot.json")?;

            let targets_url = self.config.endpoint_url("targets.json")?;
            let targets_bytes = self
                .http_get_bounded(&targets_url, self.config.max_metadata_bytes)
                .await?;
            let targets_str = bytes_to_utf8(targets_bytes, "targets.json")?;

            (ts_str, snap_str, targets_str)
        };

        // Step 2: Verify Timestamp role via `TufVerifierState::verify_timestamp`.
        let signed_timestamp: SignedTufRole<TufTimestampRole> =
            parse_tuf_json(timestamp_raw_json.as_bytes(), "timestamp.json")?;
        signed_timestamp
            .signed
            .validate(&self.config.trust_root_id)?;
        let ts_keys = current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Timestamp)?;
        let valid_ts_sigs = signed_timestamp.count_valid_signatures(&ts_keys)?;
        verifier.verify_timestamp(
            signed_timestamp.signed.to_kernel_timestamp_meta(),
            valid_ts_sigs,
            now_unix_secs,
        )?;

        // Step 3: Verify Snapshot role via `TufVerifierState::verify_snapshot` + SHA-256 binding.
        let signed_snapshot: SignedTufRole<TufSnapshotRole> =
            parse_tuf_json(snapshot_raw_json.as_bytes(), "snapshot.json")?;
        signed_snapshot
            .signed
            .validate(&self.config.trust_root_id)?;
        let snap_keys = current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Snapshot)?;
        let valid_snap_sigs = signed_snapshot.count_valid_signatures(&snap_keys)?;
        verifier.verify_snapshot(
            signed_snapshot.signed.to_kernel_snapshot_meta(),
            valid_snap_sigs,
            now_unix_secs,
        )?;

        let actual_snap_sha256 = ContentDigest::sha256_of(snapshot_raw_json.as_bytes());
        if actual_snap_sha256 != signed_timestamp.signed.snapshot_sha256 {
            return Err(StoreError::DigestMismatch {
                subject: "TUF snapshot.json".to_owned(),
                expected: signed_timestamp.signed.snapshot_sha256.as_hex().to_owned(),
                actual: actual_snap_sha256.as_hex().to_owned(),
            });
        }

        // Step 4: Parse & validate `targets.json` + SHA-256 binding against `snapshot.json`.
        let signed_targets: SignedTufRole<TufTargetsRole> =
            parse_tuf_json(targets_raw_json.as_bytes(), "targets.json")?;
        signed_targets.signed.validate(&self.config.trust_root_id)?;
        let targets_keys = current_root
            .signed
            .authorized_keys_for_role(TufRoleKind::Targets)?;
        let valid_targets_sigs = signed_targets.count_valid_signatures(&targets_keys)?;

        // If `targets.version != snapshot.targets_version`, defer directly to
        // `TufVerifierState::verify_targets_and_activate` so `StoreKernelError::TargetsVersionMismatch`
        // is surfaced; otherwise enforce raw SHA-256 equality with `snapshot.targets_sha256`.
        if signed_targets.signed.version == signed_snapshot.signed.targets_version {
            let actual_targets_sha256 = ContentDigest::sha256_of(targets_raw_json.as_bytes());
            if actual_targets_sha256 != signed_snapshot.signed.targets_sha256 {
                return Err(StoreError::DigestMismatch {
                    subject: "TUF targets.json".to_owned(),
                    expected: signed_snapshot.signed.targets_sha256.as_hex().to_owned(),
                    actual: actual_targets_sha256.as_hex().to_owned(),
                });
            }
        }

        Ok(VerifiedMetadataChain {
            verifier,
            current_root,
            signed_timestamp,
            signed_snapshot,
            signed_targets,
            valid_targets_sigs,
            timestamp_raw_json,
            snapshot_raw_json,
            targets_raw_json,
        })
    }

    async fn http_get_optional_bounded(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let resp = self
            .http_client
            .get(url.clone())
            .send()
            .await
            .map_err(|e| StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("HTTP GET failed: {e}"),
            })?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("unexpected HTTP status {}", resp.status()),
            });
        }

        let bytes = read_response_bounded(resp, url, max_bytes).await?;
        Ok(Some(bytes))
    }

    async fn http_get_bounded(&self, url: &Url, max_bytes: usize) -> Result<Vec<u8>, StoreError> {
        let resp = self
            .http_client
            .get(url.clone())
            .send()
            .await
            .map_err(|e| StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("HTTP GET failed: {e}"),
            })?;

        if !resp.status().is_success() {
            return Err(StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("unexpected HTTP status {}", resp.status()),
            });
        }

        read_response_bounded(resp, url, max_bytes).await
    }
}

struct VerifiedMetadataChain {
    verifier: TufVerifierState,
    current_root: SignedTufRole<TufRootRole>,
    signed_timestamp: SignedTufRole<TufTimestampRole>,
    signed_snapshot: SignedTufRole<TufSnapshotRole>,
    signed_targets: SignedTufRole<TufTargetsRole>,
    valid_targets_sigs: u64,
    timestamp_raw_json: String,
    snapshot_raw_json: String,
    targets_raw_json: String,
}

async fn read_response_bounded(
    mut resp: reqwest::Response,
    url: &Url,
    max_bytes: usize,
) -> Result<Vec<u8>, StoreError> {
    if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(StoreError::TufTransport {
                url: url.to_string(),
                reason: format!(
                    "Content-Length {content_len} exceeds maximum allowed {max_bytes} bytes"
                ),
            });
        }
    }

    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| StoreError::TufTransport {
        url: url.to_string(),
        reason: format!("error reading HTTP response stream: {e}"),
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(StoreError::TufTransport {
                url: url.to_string(),
                reason: format!("response body exceeds maximum allowed {max_bytes} bytes"),
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn parse_tuf_json<T: DeserializeOwned>(bytes: &[u8], label: &str) -> Result<T, StoreError> {
    serde_json::from_slice(bytes).map_err(|e| {
        StoreError::TufMetadataInvalid(format!("failed to parse TUF metadata '{label}': {e}"))
    })
}

fn bytes_to_utf8(bytes: Vec<u8>, label: &str) -> Result<String, StoreError> {
    String::from_utf8(bytes).map_err(|e| {
        StoreError::TufMetadataInvalid(format!("TUF metadata '{label}' is not valid UTF-8: {e}"))
    })
}

fn u64_to_sql_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| {
        StoreError::TufMetadataInvalid(format!("integer {value} exceeds SQLite i64 range"))
    })
}

fn sql_i64_to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| {
        StoreError::TufMetadataInvalid(format!("negative integer {value} in TUF state store"))
    })
}
