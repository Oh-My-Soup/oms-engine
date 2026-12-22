//! Signed TUF documents: signing keys, canonical bytes and threshold Ed25519 signatures.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    error::StoreError,
    trust::{StoreKeypair, verify_ed25519_signature},
};

/// Serialize any TUF `signed` payload into deterministic canonical JSON bytes
/// (compact UTF-8 with lexicographically sorted object keys via `serde_json::Value`).
pub(crate) fn canonical_tuf_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, StoreError> {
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

    /// Return the 64-char lowercase hex Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        self.keypair.public_key_hex()
    }

    /// Return `(key_id, public_key_hex)` ready for [`TufRootRole::keys`].
    ///
    /// [`TufRootRole::keys`]: super::TufRootRole::keys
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
    fn add_signatures(&mut self, signers: &[&TufSigningKey]) -> Result<(), StoreError> {
        let canonical = self.canonical_signed_bytes()?;
        let mut existing_ids: HashSet<u64> = self.signatures.iter().map(|sig| sig.key_id).collect();
        for signer in signers {
            if existing_ids.insert(signer.key_id) {
                self.signatures.push(TufSignature {
                    key_id: signer.key_id,
                    sig_hex: signer.keypair.sign_bytes(&canonical),
                });
            }
        }
        self.signatures.sort_by_key(|sig| sig.key_id);
        Ok(())
    }

    /// Canonical UTF-8 JSON bytes covered by every Ed25519 signature.
    pub(super) fn canonical_signed_bytes(&self) -> Result<Vec<u8>, StoreError> {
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
    ///
    /// Only the first signature of each key is checked. Each check hashes the whole document, and
    /// whoever serves it could add any number of invalid signatures.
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
            if !seen_key_ids.insert(sig.key_id) || seen_pubkeys.contains(&norm_pub) {
                continue;
            }
            if verify_ed25519_signature(&norm_pub, &canonical, &sig.sig_hex).is_ok() {
                seen_pubkeys.insert(norm_pub);
                valid_count = valid_count.saturating_add(1);
            }
        }

        Ok(valid_count)
    }
}

pub(super) fn parse_tuf_json<T: DeserializeOwned>(
    bytes: &[u8],
    label: &str,
) -> Result<T, StoreError> {
    serde_json::from_slice(bytes).map_err(|error| {
        StoreError::TufMetadataInvalid(format!("failed to parse TUF metadata '{label}': {error}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_signature_of_each_key_is_checked() {
        let keys = [1, 2].map(TufSigningKey::generate);
        let authorized = keys.iter().map(TufSigningKey::public_key_entry).collect();
        let mut role = SignedTufRole::sign("content", &[&keys[0], &keys[1]]).unwrap();
        assert_eq!(role.count_valid_signatures(&authorized).unwrap(), 2);

        // Repeating a signature does not add a signer.
        role.signatures.push(role.signatures[0].clone());
        assert_eq!(role.count_valid_signatures(&authorized).unwrap(), 2);

        // An invalid signature uses up the one check of its key.
        role.signatures.insert(
            0,
            TufSignature {
                key_id: 1,
                sig_hex: "00".repeat(64),
            },
        );
        assert_eq!(role.count_valid_signatures(&authorized).unwrap(), 1);
    }
}
