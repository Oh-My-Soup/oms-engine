//! Loads and writes Ed25519 signing key files.

use std::{fs, path::Path};

use ed25519_dalek::SigningKey;
use oms_store::StoreKeypair;

use crate::{
    AdminResult,
    input_file::read_text,
    private_file::{write_private_file, write_public_file},
};

/// Load the store keypair from the file that the command line option `flag` names.
pub(crate) fn load_store_keypair(flag: &str, path: &Path) -> AdminResult<StoreKeypair> {
    let secret_hex = read_text(flag, path)?;
    StoreKeypair::from_secret_hex(&secret_hex).map_err(|error| {
        format!(
            "invalid Ed25519 secret key in `{}`: {error}",
            path.display()
        )
    })
}

/// Write the secret key for this user alone and the public key for everyone, both as hex.
///
/// The secret key comes last. It can replace the only copy of an older one, which has to stay if
/// the public key cannot be written.
pub(crate) fn write_store_keypair(
    keypair: &StoreKeypair,
    key_out: &Path,
    pubkey_out: &Path,
) -> AdminResult<()> {
    write_public_file(
        pubkey_out,
        format!("{}\n", keypair.public_key_hex()).as_bytes(),
    )?;
    write_private_file(
        key_out,
        format!("{}\n", keypair.secret_key_hex()).as_bytes(),
    )
}

/// Load the key of `--signing-key-file`, which must be a regular file and not a symlink.
pub(crate) fn load_ed25519_signing_key_file(path: &Path) -> AdminResult<SigningKey> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "failed to stat --signing-key-file `{}`: {error}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "--signing-key-file `{}` must not be a symlink",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "--signing-key-file `{}` must be a regular file",
            path.display()
        ));
    }
    let raw = read_text("--signing-key-file", path)?;
    let decoded = hex::decode(raw.trim()).map_err(|error| {
        format!(
            "invalid hex in --signing-key-file `{}` (expected 64-char hex Ed25519 secret key): {error}",
            path.display()
        )
    })?;
    let secret_bytes: [u8; 32] = decoded.try_into().map_err(|bytes: Vec<u8>| {
        format!(
            "invalid Ed25519 secret key length in `{}` (expected 32 bytes / 64 hex chars, found {} bytes)",
            path.display(),
            bytes.len()
        )
    })?;
    Ok(SigningKey::from_bytes(&secret_bytes))
}
