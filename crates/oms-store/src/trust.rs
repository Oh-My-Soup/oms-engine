//! Independently bootstrapped trust roots, Phase 1 store policy (`R20`), Ed25519 signed
//! `store-index.json` + detached `store-index.sig`, and deterministic `.tar.gz` module
//! packaging helpers (RFC-0001 §5.1–§5.2, Scenario 13).

mod native_target;
mod package;
mod publish;
mod signed_index;
mod signing;
mod store_source;

#[cfg(windows)]
pub(crate) use native_target::check_native_executable;
pub use native_target::manifest_for_publishing;
pub(crate) use package::collect_manifest_capabilities;
pub use package::{PackagedModuleArtifact, current_target_triple, package_module_tar_gz};
pub use publish::{sign_local_store, write_packaged_artifact_to_store};
pub use signed_index::{
    STORE_INDEX_FILENAME, STORE_INDEX_SCHEMA_VERSION, STORE_INDEX_SIG_FILENAME, SignedTargetEntry,
    StoreIndex,
};
pub(crate) use signed_index::{find_pinned_target, newest_target_for};
pub use signing::StoreKeypair;
pub(crate) use signing::{decode_verifying_key, verify_ed25519_signature};
pub use store_source::{StoreConfig, StoreKind, TrustedStoreRoot, VerifiedStoreIndex};
