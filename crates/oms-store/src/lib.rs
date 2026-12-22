//! `oms-store` — Independently bootstrapped signed local module store, context-bound
//! SQLite WAL Host Grant Store, resolution-only `oms.lock`, and transactional confined
//! installer for OMS v2 (RFC-0001 §5, R18, R20–R22, B5, Scenarios 13 & 14).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - **Phase 1 Policy (`R20`)**: Remote mutable stores (`StoreKind::RemoteTuf`, `http://`,
//!   `https://`, remote git) fail closed with [`StoreError::RemoteMutableStoreDisabledUntilTuf`].
//! - **Resolution vs. Authority (`R21`, `B5`, Scenario 14)**: `oms.lock` is strictly
//!   resolution-only and structurally cannot grant capabilities; local context-bound
//!   [`HostGrantStore`] enforces exact `(identity, execution_context_scope, policy_epoch)`
//!   matching with zero cross-project or cross-artifact grant inheritance.
//! - **Transactional Confined Installation (`R18`, `R22`, Scenario 13)**: Ed25519 signature
//!   check -> pre-extraction SHA-256 digest verification -> confined extraction ->
//!   manifest verification -> OS-confined zero-capability Protobuf RPC handshake smoke-test ->
//!   immutable read-only generation publication -> atomic activation pointer flip.

#![forbid(unsafe_code)]

mod clock;
mod data_location;
mod durable_files;
pub mod error;
pub mod grants;
pub mod installer;
pub mod lockfile;
pub mod marketplace;
pub mod multi_store;
pub mod oci;
pub mod trust;
pub mod tuf;

pub use data_location::default_data_dir;
pub use error::StoreError;
pub use grants::{
    GrantCheck, HostGrantRecord, HostGrantStore, capability_is_satisfied_by, execution_context_key,
    is_workspace_handle, limit_to_grant, project_context_scope, tools_exceeding_capabilities,
    with_workspace_handle,
};
pub use installer::{
    ActiveModulePointer, GenerationReceipt, InstalledModule, LockfileAuditEntry,
    ProfileModuleEntry, ProfileSummary, StoreManager, VerifyReport,
};
pub use lockfile::{LOCKFILE_SCHEMA_VERSION, LockedModuleEntry, ProjectLockfile};
pub use marketplace::{
    LegacyPluginFormat, MarketplaceRegistryPluginEntry, ParsedMarketplaceRegistry,
    QUARANTINE_BUNDLE_ENTRYPOINT, QuarantinedAssetFile, QuarantinedBundleDocument,
    QuarantinedMarketplacePackage, QuarantinedMcpServer, QuarantinedMcpTransport,
    import_all_from_marketplace_registry, import_legacy_marketplace_plugin,
    import_legacy_marketplace_plugin_tar_gz, import_legacy_marketplace_plugin_with_options,
    package_quarantined_plugin_to_store, parse_marketplace_registry_index,
    substitute_plugin_root_in_text,
};
pub use multi_store::{
    ConfiguredStore, ConfiguredStoreBackend, MultiStoreResolution, MultiStoreResolver,
    ProjectShadowingConfig, StoreTier, UserScopeConfig, build_kernel_grant_request,
    context_to_kernel_digest, project_host_grants_for_candidate, store_cap_flags_from_spec,
    store_cap_flags_from_specs,
};
pub use oci::{
    ANNOTATION_OMS_MANIFEST_SHA256, ANNOTATION_OMS_MODULE_ID, ANNOTATION_OMS_MODULE_VERSION,
    ANNOTATION_OMS_TARGET_TRIPLE, OCI_ATTESTATION_SCHEMA_VERSION, OCI_EMPTY_CONFIG_MEDIA_TYPE,
    OCI_IMAGE_CONFIG_MEDIA_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE, OCI_MANIFEST_SCHEMA_VERSION,
    OMS_MODULE_CONFIG_MEDIA_TYPE, OMS_MODULE_LAYER_MEDIA_TYPE, OMS_MODULE_MANIFEST_MEDIA_TYPE,
    OciArtifactRef, OciAttestationEnvelope, OciAuthAnchor, OciDescriptor, OciHttpScheme,
    OciImageManifest, OciModuleBundle, OciModuleConfig, OciStoreClient, OciTrustRoot,
    VerifiedOciModuleArtifact, build_oci_module_bundle,
};
pub use oms_store_kernel::{
    ActivatedTarget, ArchiveBudget, CandidateOrigin, Digest256, ProjectModuleState, ScopeDecision,
    ScopeDenyReason, StoreCapFlags, StoreKernelError, TufVerifierState,
};
pub use trust::{
    PackagedModuleArtifact, STORE_INDEX_FILENAME, STORE_INDEX_SCHEMA_VERSION,
    STORE_INDEX_SIG_FILENAME, SignedTargetEntry, StoreConfig, StoreIndex, StoreKeypair, StoreKind,
    TrustedStoreRoot, VerifiedStoreIndex, collect_manifest_capabilities, current_target_triple,
    decode_verifying_key, is_remote_store_uri, manifest_for_publishing, package_module_tar_gz,
    reject_remote_store_uri, sign_local_store, sign_store_index, verify_ed25519_signature,
    write_packaged_artifact_to_store,
};
pub use tuf::{
    DEFAULT_TUF_MAX_ARCHIVE_BYTES, DEFAULT_TUF_MAX_METADATA_BYTES, DEFAULT_TUF_REQUEST_TIMEOUT_MS,
    MAX_TUF_ROOT_ROTATIONS, PersistedTufRepoState, PublishedTufMetadata, SignedTufRole,
    TUF_SCHEMA_VERSION, TufBootstrapRoot, TufRemoteClient, TufRemoteStoreConfig,
    TufRepositoryPublisher, TufRoleKind, TufRootRole, TufSignature, TufSigningKey, TufSnapshotRole,
    TufStateStore, TufTargetsRole, TufTimestampRole, VerifiedTufCatalog, VerifiedTufTargetArtifact,
    artifact_digest_to_kernel, canonical_tuf_json_bytes, content_digest_to_kernel,
    sha256_bytes_to_kernel_digest, validate_archive_with_kernel,
    validate_relative_path_with_kernel,
};
