//! Ed25519 keys and signatures.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::SysRng;
use rand_core::UnwrapErr;

use crate::error::StoreError;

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
        let signing_key = SigningKey::generate(&mut UnwrapErr(SysRng));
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
    pub(crate) fn sign_bytes(&self, message: &[u8]) -> String {
        let sig = self.signing_key.sign(message);
        hex::encode(sig.to_bytes())
    }
}

/// Decode a 64-char hex Ed25519 verifying key.
pub(crate) fn decode_verifying_key(public_key_hex: &str) -> Result<VerifyingKey, StoreError> {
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
pub(crate) fn verify_ed25519_signature(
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
