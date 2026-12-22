//! Phase 3 Pinned & Attested OCI Distribution v1.1 Module Adapter
//! (RFC-0001 v5 §5.1–§5.3, §7 Phase 3, R20–R22, B5).
//!
//! # Security Guarantees
//! - **Strict Digest Pinning (`R20`, `R21`)**: Mutable tag references (`oci://.../repo:latest`,
//!   `oci://.../repo:0.1.0`, or bare repository URIs without `@sha256:<64-hex>`) fail closed
//!   with [`StoreError::OciMutableTagRejected`] unless explicitly resolved to an immutable
//!   `@sha256:<manifest_digest>` through a verified TUF `Targets` catalog.
//! - **Pre-Parse Manifest Hash Verification**: Raw bytes fetched from
//!   `/v2/<repo>/manifests/sha256:<manifest_digest>` are hashed with SHA-256 and compared against
//!   `<manifest_digest>` *before* JSON deserialization.
//! - **Authenticated Target & Layer Digest Binding**: The OCI module layer
//!   (`application/vnd.oms.module.layer.v1.tar+gzip`) digest must match an independently
//!   authenticated [`OciAuthAnchor`] (`VerifiedTufTarget` or `SignedTargetAttestation`), and the
//!   downloaded `/v2/<repo>/blobs/sha256:<layer_digest>` bytes are SHA-256 verified and checked
//!   through `oms-store-kernel` (`ArchiveBudget` + `validate_relative_components`) prior to
//!   confined `openat2` extraction.
//!
//! [`StoreError::OciMutableTagRejected`]: crate::error::StoreError::OciMutableTagRejected

mod attestation;
mod bundle;
mod client;
mod image_manifest;
mod reference;

pub use attestation::{
    OCI_ATTESTATION_SCHEMA_VERSION, OciAttestationEnvelope, OciAuthAnchor, OciTrustRoot,
};
pub use bundle::{OciModuleBundle, build_oci_module_bundle};
pub use client::{OciStoreClient, VerifiedOciModuleArtifact};
pub use image_manifest::{
    ANNOTATION_OMS_MANIFEST_SHA256, ANNOTATION_OMS_MODULE_ID, ANNOTATION_OMS_MODULE_VERSION,
    ANNOTATION_OMS_TARGET_TRIPLE, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_IMAGE_CONFIG_MEDIA_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE, OCI_MANIFEST_SCHEMA_VERSION, OMS_MODULE_CONFIG_MEDIA_TYPE,
    OMS_MODULE_LAYER_MEDIA_TYPE, OMS_MODULE_MANIFEST_MEDIA_TYPE, OciDescriptor, OciImageManifest,
    OciModuleConfig,
};
pub use reference::{OciArtifactRef, OciHttpScheme};
