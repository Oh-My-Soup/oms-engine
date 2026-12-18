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
//!   check -> pre-extraction SHA-256 digest verification -> `openat2` confined extraction ->
//!   manifest verification -> OS-confined zero-capability Protobuf RPC handshake smoke-test ->
//!   immutable read-only generation publication -> atomic activation pointer flip.

#![forbid(unsafe_code)]

pub mod error;
mod fs_util;
pub mod grants;
pub mod installer;
pub mod lockfile;
pub mod trust;

pub use error::StoreError;
pub use grants::{
    capability_is_satisfied_by, execution_context_key, project_context_scope, GrantCheck,
    HostGrantRecord, HostGrantStore,
};
pub use installer::{
    ActiveModulePointer, GenerationReceipt, InstalledModule, LockfileAuditEntry,
    ProfileModuleEntry, ProfileSummary, StoreManager, VerifyReport,
};
pub use lockfile::{LockedModuleEntry, ProjectLockfile, LOCKFILE_SCHEMA_VERSION};
pub use trust::{
    collect_manifest_capabilities, current_target_triple, decode_verifying_key,
    is_remote_store_uri, package_module_tar_gz, reject_remote_store_uri, sign_local_store,
    sign_store_index, verify_ed25519_signature, write_packaged_artifact_to_store,
    PackagedModuleArtifact, SignedTargetEntry, StoreConfig, StoreIndex, StoreKeypair, StoreKind,
    TrustedStoreRoot, VerifiedStoreIndex, STORE_INDEX_FILENAME, STORE_INDEX_SCHEMA_VERSION,
    STORE_INDEX_SIG_FILENAME,
};
