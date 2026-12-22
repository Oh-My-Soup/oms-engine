//! Independently bootstrapped trust roots, Phase 1 store policy (`R20`), Ed25519 signed
//! `store-index.json` + detached `store-index.sig`, and deterministic `.tar.gz` module
//! packaging helpers (RFC-0001 §5.1–§5.2, Scenario 13).

use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use flate2::{Compression, write::GzEncoder};
use oms_contracts::{
    ArtifactDigest, CapabilitySpec, ContentDigest, ModuleId, ModuleIdentity, ModuleManifest,
    ModuleTransport, PublisherId, RelativeResourcePath, StoreTrustRootId, TargetTriple, TrustClass,
};
use oms_platform_fs_safe::{
    CaseCollisionTracker, ConfinedRoot, is_reserved_metadata_component, validate_relative_path,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

use crate::{
    error::StoreError,
    fs_util::{atomic_write_file, ensure_private_dir},
};

/// Schema version of `store-index.json`.
pub const STORE_INDEX_SCHEMA_VERSION: u32 = 1;

/// Canonical store index filename inside a local signed store root.
pub const STORE_INDEX_FILENAME: &str = "store-index.json";

/// Canonical detached Ed25519 signature filename covering `store-index.json`.
pub const STORE_INDEX_SIG_FILENAME: &str = "store-index.sig";

/// Maximum accepted byte size of `store-index.json` (16 MiB).
const MAX_STORE_INDEX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted byte size of `store-index.sig` (1 KiB).
const MAX_STORE_SIG_BYTES: usize = 1024;

/// Maximum accepted `.tar.gz` artifact size when signing a local store (256 MiB).
const MAX_LOCAL_ARTIFACT_BYTES: usize = 256 * 1024 * 1024;

/// Return the compile-time host [`TargetTriple`] (e.g. `x86_64-unknown-linux-gnu`).
#[expect(
    clippy::expect_used,
    reason = "the build script sets this from Cargo's TARGET, which is a short non-empty triple"
)]
pub fn current_target_triple() -> TargetTriple {
    TargetTriple::new(env!("OMS_HOST_TARGET_TRIPLE"))
        .expect("compile-time TARGET triple must be a valid TargetTriple")
}

/// Store transport/source category (RFC-0001 §5.1, R20).
///
/// In Phase 1, ONLY [`StoreKind::LocalSigned`] with an independently bootstrapped
/// Ed25519 public key is admitted. [`StoreKind::RemoteTuf`] and any remote URL
/// (`http://`, `https://`, `git://`, `ssh://`, `oci://`, etc.) fail closed with
/// [`StoreError::RemoteMutableStoreDisabledUntilTuf`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoreKind {
    /// Local pinned & Ed25519-signed module store directory.
    LocalSigned { root_path: PathBuf },
    /// Remote TUF store (DISABLED in Phase 1 until full Root/Targets/Snapshot/Timestamp
    /// TUF verification is active).
    RemoteTuf { uri: String },
}

/// Store configuration entry loaded from independently trusted local config (never from
/// an untrusted project repo's `oms.toml` or `oms.lock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreConfig {
    pub trust_root_id: StoreTrustRootId,
    pub public_key_hex: String,
    pub kind: StoreKind,
}

impl StoreConfig {
    /// Construct a Phase 1 local signed store configuration.
    ///
    /// Fails closed if `root_path` looks like a remote mutable URL or if `public_key_hex`
    /// is not a valid Ed25519 public key.
    pub fn local_signed(
        trust_root_id: StoreTrustRootId,
        public_key_hex: impl Into<String>,
        root_path: impl Into<PathBuf>,
    ) -> Result<Self, StoreError> {
        let root = TrustedStoreRoot::new(trust_root_id, public_key_hex, root_path)?;
        Ok(Self {
            trust_root_id: root.trust_root_id,
            public_key_hex: root.public_key_hex,
            kind: StoreKind::LocalSigned {
                root_path: root.root_path,
            },
        })
    }

    /// Construct a remote TUF store config (which [`Self::admit_phase1`] will reject in Phase 1).
    pub fn remote_tuf(
        trust_root_id: StoreTrustRootId,
        public_key_hex: impl Into<String>,
        uri: impl Into<String>,
    ) -> Self {
        Self {
            trust_root_id,
            public_key_hex: public_key_hex.into(),
            kind: StoreKind::RemoteTuf { uri: uri.into() },
        }
    }

    /// Parse a store source string (`https://...`, `git@...`, or local filesystem path).
    ///
    /// Remote URLs produce [`StoreKind::RemoteTuf`] (rejected on [`Self::admit_phase1`]);
    /// local paths produce [`StoreKind::LocalSigned`].
    pub fn from_source(
        trust_root_id: StoreTrustRootId,
        public_key_hex: impl Into<String>,
        source: &str,
    ) -> Self {
        if is_remote_store_uri(source) {
            Self::remote_tuf(trust_root_id, public_key_hex, source)
        } else {
            Self {
                trust_root_id,
                public_key_hex: public_key_hex.into(),
                kind: StoreKind::LocalSigned {
                    root_path: PathBuf::from(source),
                },
            }
        }
    }

    /// Enforce Phase 1 store policy (`R20`) and convert an admitted [`StoreKind::LocalSigned`]
    /// configuration into a validated [`TrustedStoreRoot`].
    pub fn admit_phase1(&self) -> Result<TrustedStoreRoot, StoreError> {
        match &self.kind {
            StoreKind::RemoteTuf { uri } => {
                Err(StoreError::RemoteMutableStoreDisabledUntilTuf { uri: uri.clone() })
            }
            StoreKind::LocalSigned { root_path } => TrustedStoreRoot::new(
                self.trust_root_id.clone(),
                self.public_key_hex.clone(),
                root_path.clone(),
            ),
        }
    }
}

/// Returns `true` if `source` looks like a remote network/VCS/registry store URI.
pub fn is_remote_store_uri(source: &str) -> bool {
    const REMOTE_PREFIXES: &[&str] = &[
        "http://",
        "https://",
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
    let trimmed = source.trim();
    let lower = trimmed.to_ascii_lowercase();
    if REMOTE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    // SCP-style git remote syntax, e.g. `git@github.com:org/repo.git`.
    if !trimmed.starts_with('/') && !trimmed.starts_with('.') {
        if let Some((before_colon, after_colon)) = trimmed.split_once(':') {
            if before_colon.contains('@') && !before_colon.contains('/') && !after_colon.is_empty()
            {
                return true;
            }
        }
    }
    false
}

/// Reject any remote mutable store URI under Phase 1 policy (`R20`).
pub fn reject_remote_store_uri(source: &str) -> Result<(), StoreError> {
    if is_remote_store_uri(source) {
        return Err(StoreError::RemoteMutableStoreDisabledUntilTuf {
            uri: source.trim().to_owned(),
        });
    }
    Ok(())
}

/// Independently bootstrapped trusted local store root (RFC-0001 §5.1, R20).
///
/// Configured exclusively from locally trusted user/admin config — NEVER from an
/// untrusted project repository's `oms.toml` or `oms.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedStoreRoot {
    pub trust_root_id: StoreTrustRootId,
    pub public_key_hex: String,
    pub root_path: PathBuf,
}

impl TrustedStoreRoot {
    /// Construct and validate a local signed trust root.
    ///
    /// Rejects remote mutable URIs (`RemoteMutableStoreDisabledUntilTuf`) and malformed
    /// Ed25519 public keys (`InvalidTrustRoot`).
    pub fn new(
        trust_root_id: StoreTrustRootId,
        public_key_hex: impl Into<String>,
        root_path: impl Into<PathBuf>,
    ) -> Result<Self, StoreError> {
        let root = Self {
            trust_root_id,
            public_key_hex: public_key_hex.into(),
            root_path: root_path.into(),
        };
        root.validate()?;
        Ok(root)
    }

    /// Convert a [`StoreConfig`] into a [`TrustedStoreRoot`] enforcing Phase 1 policy (`R20`).
    pub fn from_config(config: &StoreConfig) -> Result<Self, StoreError> {
        config.admit_phase1()
    }

    /// Validate that `root_path` is local (not a remote URI) and `public_key_hex` is a
    /// valid 32-byte Ed25519 verifying key.
    pub fn validate(&self) -> Result<(), StoreError> {
        let path_str = self.root_path.to_string_lossy();
        reject_remote_store_uri(&path_str)?;
        if self.root_path.as_os_str().is_empty() {
            return Err(StoreError::InvalidTrustRoot(
                "root_path must not be empty".to_owned(),
            ));
        }
        let _ = self.verifying_key()?;
        Ok(())
    }

    /// Decode the independently bootstrapped Ed25519 verifying key.
    pub fn verifying_key(&self) -> Result<VerifyingKey, StoreError> {
        decode_verifying_key(&self.public_key_hex)
    }

    /// Path to `store-index.json` inside `root_path`.
    pub fn index_path(&self) -> PathBuf {
        self.root_path.join(STORE_INDEX_FILENAME)
    }

    /// Path to detached `store-index.sig` inside `root_path`.
    pub fn signature_path(&self) -> PathBuf {
        self.root_path.join(STORE_INDEX_SIG_FILENAME)
    }

    /// Open `root_path` via [`ConfinedRoot`], authenticate `store-index.json` against
    /// `store-index.sig` using `self.public_key_hex`, parse, and validate all target invariants.
    pub fn load_verified_index(&self) -> Result<VerifiedStoreIndex, StoreError> {
        self.validate()?;

        let confined_store = ConfinedRoot::open(&self.root_path)?;

        let index_read =
            confined_store.read_file_bounded(STORE_INDEX_FILENAME, MAX_STORE_INDEX_BYTES)?;
        if index_read.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "{STORE_INDEX_FILENAME} exceeds max size of {MAX_STORE_INDEX_BYTES} bytes"
            )));
        }

        let sig_read =
            confined_store.read_file_bounded(STORE_INDEX_SIG_FILENAME, MAX_STORE_SIG_BYTES)?;
        if sig_read.truncated {
            return Err(StoreError::InvalidSignature {
                reason: format!(
                    "{STORE_INDEX_SIG_FILENAME} exceeds max size of {MAX_STORE_SIG_BYTES} bytes"
                ),
            });
        }

        let sig_hex = std::str::from_utf8(&sig_read.bytes)
            .map_err(|_| StoreError::InvalidSignature {
                reason: format!("{STORE_INDEX_SIG_FILENAME} is not valid UTF-8"),
            })?
            .trim();

        // Verify detached Ed25519 signature over the exact raw bytes of `store-index.json`
        // BEFORE parsing JSON so any 1-byte tamper is rejected immediately (Scenario 13).
        verify_ed25519_signature(&self.public_key_hex, &index_read.bytes, sig_hex)?;

        let index: StoreIndex = serde_json::from_slice(&index_read.bytes)?;
        if index.store_trust_root_id != self.trust_root_id {
            return Err(StoreError::InvalidStoreIndex(format!(
                "index trust_root_id '{}' does not match configured trust root '{}'",
                index.store_trust_root_id, self.trust_root_id
            )));
        }
        index.validate()?;

        let index_sha256 = ContentDigest::sha256_of(&index_read.bytes);
        Ok(VerifiedStoreIndex {
            index,
            index_sha256,
            signature_hex: sig_hex.to_owned(),
        })
    }
}

/// Authenticated [`StoreIndex`] verified against a [`TrustedStoreRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStoreIndex {
    pub index: StoreIndex,
    pub index_sha256: ContentDigest,
    pub signature_hex: String,
}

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

    fn sort_key(&self) -> (&str, &semver::Version, &str, &str) {
        (
            self.module_id.as_str(),
            &self.version,
            self.target_triple.as_str(),
            self.artifact_digest.as_hex(),
        )
    }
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

/// Ed25519 signing keypair for signing local dev stores (`store-index.json` -> `store-index.sig`).
#[derive(Clone)]
pub struct StoreKeypair {
    signing_key: SigningKey,
}

impl std::fmt::Debug for StoreKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreKeypair")
            .field("public_key_hex", &self.public_key_hex())
            .finish_non_exhaustive()
    }
}

impl StoreKeypair {
    /// Generate a fresh Ed25519 keypair from OS CSPRNG.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Reconstruct a keypair from a 64-character hex-encoded 32-byte Ed25519 secret seed.
    pub fn from_secret_hex(secret_hex: &str) -> Result<Self, StoreError> {
        let raw = hex::decode(secret_hex.trim()).map_err(|error| {
            StoreError::InvalidTrustRoot(format!("invalid Ed25519 secret key hex: {error}"))
        })?;
        let seed: [u8; 32] = raw.try_into().map_err(|rejected: Vec<u8>| {
            StoreError::InvalidTrustRoot(format!(
                "Ed25519 secret key must be 32 bytes, got {}",
                rejected.len()
            ))
        })?;
        Ok(Self {
            signing_key: SigningKey::from_bytes(&seed),
        })
    }

    /// Return the 64-character lowercase hex encoding of the 32-byte Ed25519 secret seed.
    pub fn secret_key_hex(&self) -> String {
        hex::encode(self.signing_key.to_bytes())
    }

    /// Return the 64-character lowercase hex encoding of the 32-byte Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Sign `message` with Ed25519 and return the 128-character lowercase hex signature.
    pub fn sign_bytes(&self, message: &[u8]) -> String {
        let sig = self.signing_key.sign(message);
        hex::encode(sig.to_bytes())
    }
}

/// Decode a 64-char hex Ed25519 verifying key.
pub fn decode_verifying_key(public_key_hex: &str) -> Result<VerifyingKey, StoreError> {
    let raw = hex::decode(public_key_hex.trim()).map_err(|error| {
        StoreError::InvalidTrustRoot(format!("invalid Ed25519 public key hex: {error}"))
    })?;
    let bytes: [u8; 32] = raw.try_into().map_err(|rejected: Vec<u8>| {
        StoreError::InvalidTrustRoot(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            rejected.len()
        ))
    })?;
    VerifyingKey::from_bytes(&bytes).map_err(|error| {
        StoreError::InvalidTrustRoot(format!("invalid Ed25519 public key point: {error}"))
    })
}

/// Verify an Ed25519 detached signature (hex-encoded) over `message` against `public_key_hex`.
pub fn verify_ed25519_signature(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> Result<(), StoreError> {
    let verifying_key = decode_verifying_key(public_key_hex)?;
    let sig_raw =
        hex::decode(signature_hex.trim()).map_err(|error| StoreError::InvalidSignature {
            reason: format!("invalid Ed25519 signature hex: {error}"),
        })?;
    let sig_bytes: [u8; 64] =
        sig_raw
            .try_into()
            .map_err(|rejected: Vec<u8>| StoreError::InvalidSignature {
                reason: format!("Ed25519 signature must be 64 bytes, got {}", rejected.len()),
            })?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify(message, &signature)
        .map_err(|error| StoreError::InvalidSignature {
            reason: format!("Ed25519 signature verification failed: {error}"),
        })
}

/// Output of [`package_module_tar_gz`]: verified `.tar.gz` bytes + cryptographic digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackagedModuleArtifact {
    pub archive_bytes: Vec<u8>,
    pub artifact_digest: ArtifactDigest,
    pub manifest: ModuleManifest,
    pub manifest_toml: String,
    pub manifest_sha256: ContentDigest,
    pub entrypoint_rel_path: RelativeResourcePath,
    pub requested_capabilities: Vec<CapabilitySpec>,
}

/// Collect deduplicated requested capabilities declared across all `[[interfaces]]`
/// entries in a [`ModuleManifest`].
pub fn collect_manifest_capabilities(manifest: &ModuleManifest) -> Vec<CapabilitySpec> {
    let mut caps = Vec::new();
    for iface in &manifest.interfaces {
        for cap in &iface.capabilities {
            if !caps.contains(cap) {
                caps.push(cap.clone());
            }
        }
    }
    caps
}

/// Deterministically package a validated `oms-module.toml`, compiled entrypoint binary,
/// and optional extra files `(rel_path, bytes, executable)` into a `.tar.gz` archive
/// compliant with `oms-platform-fs-safe::extract_tar_gz_confined`.
pub fn package_module_tar_gz(
    manifest: &ModuleManifest,
    entrypoint_binary_bytes: &[u8],
    extra_files: &[(&str, &[u8], bool)],
) -> Result<PackagedModuleArtifact, StoreError> {
    manifest.validate()?;

    let entrypoint_rel_path = manifest.entrypoint.clone().ok_or_else(|| {
        StoreError::InvalidStoreIndex(format!(
            "manifest for '{}' must declare a non-empty entrypoint path for packaging",
            manifest.module_id
        ))
    })?;
    if entrypoint_rel_path.is_root() {
        return Err(StoreError::InvalidStoreIndex(format!(
            "manifest for '{}' entrypoint must not be root",
            manifest.module_id
        )));
    }

    let manifest_toml = manifest.to_toml_string()?;
    let manifest_sha256 = ContentDigest::sha256_of(manifest_toml.as_bytes());
    let requested_capabilities = collect_manifest_capabilities(manifest);

    // Pre-validate all archive paths for lexical containment, reserved names, and case collisions.
    let mut tracker = CaseCollisionTracker::new();
    let mut entries: Vec<(String, &[u8], u32)> = Vec::with_capacity(2 + extra_files.len());

    validate_and_track_archive_file(&mut tracker, "oms-module.toml")?;
    entries.push((
        "oms-module.toml".to_owned(),
        manifest_toml.as_bytes(),
        0o600,
    ));

    validate_and_track_archive_file(&mut tracker, entrypoint_rel_path.as_str())?;
    entries.push((
        entrypoint_rel_path.as_str().to_owned(),
        entrypoint_binary_bytes,
        0o700,
    ));

    for &(rel_path, content, executable) in extra_files {
        validate_and_track_archive_file(&mut tracker, rel_path)?;
        let mode = if executable { 0o700 } else { 0o600 };
        entries.push((rel_path.to_owned(), content, mode));
    }

    // Sort archive entries deterministically by canonical path.
    entries.sort_by(|left, right| left.0.cmp(&right.0));

    let gz_encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut tar_builder = tar::Builder::new(gz_encoder);

    for (path, data, mode) in entries {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header
            .set_path(&path)
            .map_err(|error| StoreError::io(format!("set tar header path '{path}'"), error))?;
        header.set_cksum();

        tar_builder
            .append(&header, data)
            .map_err(|error| StoreError::io(format!("append tar entry '{path}'"), error))?;
    }

    let mut gz_encoder = tar_builder
        .into_inner()
        .map_err(|error| StoreError::io("finalize tar archive", error))?;
    gz_encoder
        .flush()
        .map_err(|error| StoreError::io("flush gzip stream", error))?;
    let archive_bytes = gz_encoder
        .finish()
        .map_err(|error| StoreError::io("finish gzip stream", error))?;

    let artifact_digest = ArtifactDigest::sha256_of(&archive_bytes);

    Ok(PackagedModuleArtifact {
        archive_bytes,
        artifact_digest,
        manifest: manifest.clone(),
        manifest_toml,
        manifest_sha256,
        entrypoint_rel_path,
        requested_capabilities,
    })
}

fn validate_and_track_archive_file(
    tracker: &mut CaseCollisionTracker,
    rel_path: &str,
) -> Result<(), StoreError> {
    let comps = tracker.insert_path(rel_path)?;
    for comp in &comps {
        if is_reserved_metadata_component(comp) {
            return Err(StoreError::InvalidStoreIndex(format!(
                "archive path '{rel_path}' contains reserved metadata component '{comp}'"
            )));
        }
    }
    Ok(())
}

/// Write a [`PackagedModuleArtifact`] under `store_root_dir/artifacts/...` and construct
/// the corresponding [`SignedTargetEntry`] ready for [`sign_local_store`].
pub fn write_packaged_artifact_to_store(
    store_root_dir: &Path,
    trust_root_id: &StoreTrustRootId,
    packaged: &PackagedModuleArtifact,
) -> Result<SignedTargetEntry, StoreError> {
    let rel_str = format!(
        "artifacts/{}/{}/{}/{}-{}-{}.tar.gz",
        packaged.manifest.module_id.as_str(),
        packaged.manifest.module_package_version,
        packaged.manifest.target_triple.as_str(),
        packaged.manifest.module_id.as_str(),
        packaged.manifest.module_package_version,
        packaged.manifest.target_triple.as_str(),
    );
    let archive_rel_path = RelativeResourcePath::parse(&rel_str)?;
    let _ = validate_relative_path(archive_rel_path.as_str())?;

    let dest = store_root_dir.join(archive_rel_path.as_str());
    if let Some(parent) = dest.parent() {
        ensure_private_dir(parent)?;
    }
    atomic_write_file(&dest, &packaged.archive_bytes, 0o600)?;

    Ok(SignedTargetEntry {
        store_trust_root_id: trust_root_id.clone(),
        publisher_id: packaged.manifest.publisher_id.clone(),
        module_id: packaged.manifest.module_id.clone(),
        version: packaged.manifest.module_package_version.clone(),
        target_triple: packaged.manifest.target_triple.clone(),
        transport: packaged.manifest.transport,
        trust_class: packaged.manifest.trust_class,
        artifact_digest: packaged.artifact_digest.clone(),
        archive_rel_path,
        entrypoint_rel_path: packaged.entrypoint_rel_path.clone(),
        manifest_sha256: packaged.manifest_sha256.clone(),
        requested_capabilities: packaged.requested_capabilities.clone(),
    })
}

/// Sign a canonical [`StoreIndex`] in memory, returning `(canonical_json_bytes, signature_hex)`.
pub fn sign_store_index(
    index: &StoreIndex,
    keypair: &StoreKeypair,
) -> Result<(Vec<u8>, String), StoreError> {
    let canonical_bytes = index.canonical_json_bytes()?;
    let sig_hex = keypair.sign_bytes(&canonical_bytes);
    Ok((canonical_bytes, sig_hex))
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
            .read_file_bounded(target.archive_rel_path.as_str(), MAX_LOCAL_ARTIFACT_BYTES)?;
        if read.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "artifact '{}' exceeds max local artifact size ({MAX_LOCAL_ARTIFACT_BYTES} bytes)",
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

    let (canonical_bytes, sig_hex) = sign_store_index(&index, keypair)?;

    atomic_write_file(
        &store_root_dir.join(STORE_INDEX_FILENAME),
        &canonical_bytes,
        0o600,
    )?;
    let sig_file_content = format!("{sig_hex}\n");
    atomic_write_file(
        &store_root_dir.join(STORE_INDEX_SIG_FILENAME),
        sig_file_content.as_bytes(),
        0o600,
    )?;

    let trusted_root = TrustedStoreRoot::new(
        trust_root_id,
        keypair.public_key_hex(),
        store_root_dir.to_path_buf(),
    )?;

    Ok((trusted_root, index, sig_hex))
}
