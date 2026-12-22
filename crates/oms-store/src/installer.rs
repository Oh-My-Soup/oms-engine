//! Transactional, race-resistant, confined module installer, integrity verifier,
//! and profile inspector (RFC-0001 §5.3, R18, R20–R22, B5, Scenarios 13 & 14).
//!
//! # Installation Pipeline (RFC-0001 §5.3)
//! 1. Authenticate `store-index.json` against `TrustedStoreRoot.public_key_hex` via Ed25519 (`store-index.sig`).
//! 2. Resolve exact `SignedTargetEntry` for `(module_id, version, target_triple)` (rejecting case collisions).
//! 3. Evaluate context-bound `HostGrantStore` authorization (activation requires explicit local grant!).
//! 4. Read `.tar.gz` via `ConfinedRoot` and verify `SHA-256(bytes) == target.artifact_digest` BEFORE extraction.
//! 5. Extract into a private temporary staging dir via `oms_platform_fs_safe::extract_tar_gz_confined`.
//! 6. Validate staged `oms-module.toml` (`SHA-256 == target.manifest_sha256`), identity match, and entrypoint.
//! 7. Run **Confined Handshake Smoke-Test** (`oms_confinement::spawn_confined` with ZERO FS paths,
//!    `allow_network = false`, `allow_subprocess = false`, + `oms_sdk::RpcToolClient` with deny-all `HostCapProxy`).
//!    A WebAssembly component is compiled and asked for its tools instead. The install is refused if a tool
//!    asks for more than the grant.
//! 8. Publish immutable read-only generation `generations/<artifact_digest>/` + host receipt
//!    `manifests/<artifact_digest>.json`, and (iff authorized and activating) atomically update
//!    BOTH the single authoritative activation pointer `active/<context_hash>/<module_key>.json`
//!    AND the active context's resolution-only `oms.lock`. Staging without activation leaves both
//!    the active pointer and the active context lockfile completely untouched.

mod activation;
mod component_check;
mod executable_check;
mod handshake;
mod integrity;
mod layout;
mod module_stderr;
mod profile_summary;
mod publication;
mod receipts;
mod records;
mod sources;
mod staging;
mod store_locks;
#[cfg(test)]
mod test_installs;

pub use layout::StoreManager;
pub use records::{
    ActiveModulePointer, InstalledModule, LockfileAuditEntry, ProfileModuleEntry, ProfileSummary,
    VerifyReport,
};
pub(crate) use staging::{StagingGuard, unique_dir_name};
