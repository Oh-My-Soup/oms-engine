//! Where a store may come from, and the trust root that authenticates it.

use std::path::PathBuf;

use ed25519_dalek::VerifyingKey;
use oms_contracts::{ContentDigest, StoreTrustRootId};
use oms_platform_fs_safe::ConfinedRoot;
use serde::{Deserialize, Serialize};

use super::{
    signed_index::{STORE_INDEX_FILENAME, STORE_INDEX_SIG_FILENAME, StoreIndex},
    signing::{decode_verifying_key, verify_ed25519_signature},
};
use crate::error::StoreError;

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

/// Maximum accepted byte size of `store-index.json` (16 MiB).
const MAX_STORE_INDEX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted byte size of `store-index.sig` (1 KiB).
const MAX_STORE_SIG_BYTES: usize = 1024;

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
