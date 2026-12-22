//! Digest conversion and path and archive checks through `oms-store-kernel`.

use oms_contracts::ArtifactDigest;
use oms_platform_fs_safe::{ExtractLimits, inspect_tar_gz_entries_bounded};
use oms_store_kernel::{
    ArchiveBudget, Digest256, StoreKernelError, component_norm_id, normalized_path_hash,
    validate_relative_components,
};
use sha2::{Digest, Sha256};

use crate::error::StoreError;

/// Convert an [`ArtifactDigest`] (64-char lowercase hex SHA-256) into a Verus-verified
/// [`oms_store_kernel::Digest256`].
pub(crate) fn artifact_digest_to_kernel(digest: &ArtifactDigest) -> Result<Digest256, StoreError> {
    let hex_str = digest.as_hex();
    let decoded = hex::decode(hex_str).map_err(|error| {
        StoreError::TufMetadataInvalid(format!("invalid SHA-256 hex '{hex_str}': {error}"))
    })?;
    let arr: [u8; 32] = decoded.try_into().map_err(|bytes: Vec<u8>| {
        StoreError::TufMetadataInvalid(format!(
            "SHA-256 digest must decode to 32 bytes, got {}",
            bytes.len()
        ))
    })?;
    Ok(Digest256::from_bytes(&arr))
}

/// Hash arbitrary raw bytes with SHA-256 into a [`oms_store_kernel::Digest256`].
pub(crate) fn sha256_bytes_to_kernel_digest(bytes: &[u8]) -> Digest256 {
    Digest256::from_bytes(&Sha256::digest(bytes).into())
}

/// Validate a relative path string through `oms_store_kernel::validate_relative_components`.
pub(crate) fn validate_relative_path_with_kernel(
    rel_path: &str,
    extra_reserved_names: &[String],
) -> Result<Vec<Vec<u8>>, StoreError> {
    let reserved_ids: Vec<u64> = extra_reserved_names
        .iter()
        .map(|name| component_norm_id(name.as_bytes()))
        .collect();
    let comps: Vec<Vec<u8>> = if rel_path.is_empty() {
        Vec::new()
    } else {
        rel_path
            .as_bytes()
            .split(|&byte| byte == b'/')
            .map(<[u8]>::to_vec)
            .collect()
    };
    validate_relative_components(&comps, &reserved_ids)?;
    Ok(comps)
}

/// Pre-validate every entry inside a `.tar.gz` archive against `oms-platform-fs-safe`'s
/// bounded streaming gzip + strict USTAR/PAX/GNU `LongName` parser (64 KiB PAX cap, hard
/// decompressed stream ceiling) and the Verus-verified
/// `oms_store_kernel::validate_relative_components`, `normalized_path_hash`, and
/// [`oms_store_kernel::ArchiveBudget`] BEFORE filesystem extraction.
pub(crate) fn validate_archive_with_kernel(
    archive_bytes: &[u8],
    limits: &ExtractLimits,
) -> Result<(), StoreError> {
    let reserved_ids: Vec<u64> = limits
        .extra_reserved_names
        .iter()
        .map(|name| component_norm_id(name.as_bytes()))
        .collect();

    let entries = inspect_tar_gz_entries_bounded(archive_bytes, limits)?;
    let mut budget = ArchiveBudget::new(limits.max_entries as u64, limits.max_total_bytes);

    for entry in entries {
        let path_bytes = entry.normalized_rel_path.as_bytes();
        if path_bytes.len() > limits.max_path_bytes {
            return Err(StoreError::StoreKernel(StoreKernelError::ComponentTooLong));
        }

        let comps: Vec<Vec<u8>> = if path_bytes.is_empty() {
            Vec::new()
        } else {
            path_bytes
                .split(|&byte| byte == b'/')
                .map(<[u8]>::to_vec)
                .collect()
        };

        if comps.len() > limits.max_path_depth {
            return Err(StoreError::StoreKernel(StoreKernelError::PathDepthExceeded));
        }

        validate_relative_components(&comps, &reserved_ids)?;

        if entry.size_bytes > limits.max_file_bytes {
            return Err(StoreError::StoreKernel(
                StoreKernelError::ArchiveByteBudgetExceeded,
            ));
        }

        let norm_hash = normalized_path_hash(&comps);
        budget.admit_entry(&comps, &reserved_ids, entry.size_bytes, norm_hash)?;
    }

    Ok(())
}
