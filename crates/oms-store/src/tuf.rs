//! Phase 2 TUF Remote Repository Metadata, Publisher, SQLite WAL State Store, and
//! HTTP(S) / Offline Client backed directly by the Verus-verified `oms-store-kernel`
//! (`TufVerifierState`, `ArchiveBudget`, `validate_relative_components`)
//! (RFC-0001 v5 §3.2, §5.1–§5.3, R20–R22, B5).

mod bootstrap;
mod catalog;
mod client;
mod kernel_checks;
mod publisher;
mod remote_config;
mod roles;
mod signed_role;
mod state_store;

pub use bootstrap::TufBootstrapRoot;
pub use catalog::{VerifiedTufCatalog, VerifiedTufTargetArtifact};
pub use client::{DEFAULT_TUF_MAX_ARCHIVE_BYTES, MAX_TUF_ROOT_ROTATIONS, TufRemoteClient};
pub use kernel_checks::{
    artifact_digest_to_kernel, content_digest_to_kernel, sha256_bytes_to_kernel_digest,
    validate_archive_with_kernel, validate_relative_path_with_kernel,
};
pub use publisher::{PublishedTufMetadata, TufRepositoryPublisher};
pub use remote_config::{
    DEFAULT_TUF_MAX_METADATA_BYTES, DEFAULT_TUF_REQUEST_TIMEOUT_MS, TufRemoteStoreConfig,
};
pub use roles::{
    TUF_SCHEMA_VERSION, TufRootRole, TufSnapshotRole, TufTargetsRole, TufTimestampRole,
};
pub use signed_role::{
    SignedTufRole, TufRoleKind, TufSignature, TufSigningKey, canonical_tuf_json_bytes,
};
pub use state_store::{PersistedTufRepoState, TufStateStore};
