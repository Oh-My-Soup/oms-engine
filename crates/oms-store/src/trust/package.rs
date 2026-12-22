//! Packs a module into a deterministic `.tar.gz` artifact.

use std::io::Write;

use flate2::{Compression, write::GzEncoder};
use oms_contracts::{
    ArtifactDigest, CapabilitySpec, ContentDigest, ModuleManifest, RelativeResourcePath,
    TargetTriple,
};
use oms_platform_fs_safe::{CaseCollisionTracker, is_reserved_metadata_component};

use crate::error::StoreError;

/// Return the compile-time host [`TargetTriple`] (e.g. `x86_64-unknown-linux-gnu`).
#[expect(
    clippy::expect_used,
    reason = "the build script sets this from Cargo's TARGET, which is a short non-empty triple"
)]
pub fn current_target_triple() -> TargetTriple {
    TargetTriple::new(env!("OMS_HOST_TARGET_TRIPLE"))
        .expect("compile-time TARGET triple must be a valid TargetTriple")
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
pub(crate) fn collect_manifest_capabilities(manifest: &ModuleManifest) -> Vec<CapabilitySpec> {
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
    let mut entries: Vec<(String, &[u8], u32)> =
        Vec::with_capacity(extra_files.len().saturating_add(2));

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
