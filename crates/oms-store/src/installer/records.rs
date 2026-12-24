//! Receipts, activation pointers and reports of installed modules.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use oms_contracts::{
    CapabilitySpec, ContentDigest, ExecutionContextScope, ModuleIdentity, ModuleManifest,
    PolicyEpoch, RelativeResourcePath, ToolDescriptor, TrustClass,
};
use serde::{Deserialize, Serialize};

use crate::{
    grants::{GrantCheck, HostGrantRecord},
    marketplace::QUARANTINE_BUNDLE_ENTRYPOINT,
    trust::SignedTargetEntry,
};

/// Host-owned immutable generation metadata stored OUTSIDE `generations/<digest>/`
/// so archive contents can never collide with or overwrite integrity receipts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct GenerationReceipt {
    pub identity: ModuleIdentity,
    pub target: SignedTargetEntry,
    pub manifest: ModuleManifest,
    /// SHA-256 of every extracted regular file inside `generations/<artifact_digest>/`,
    /// keyed by normalized relative path.
    pub file_hashes: BTreeMap<String, ContentDigest>,
    pub discovered_tools: Vec<ToolDescriptor>,
    /// `true` iff this generation is a declarative quarantined legacy marketplace bundle rather
    /// than an executable native binary or WebAssembly component.
    #[serde(default)]
    pub is_quarantined_bundle: bool,
    pub published_at_unix_secs: u64,
}

/// Single authoritative activation pointer persisted atomically under
/// `active/<context_hash>/<module_key>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveModulePointer {
    pub identity: ModuleIdentity,
    pub trust_class: TrustClass,
    pub entrypoint_rel_path: RelativeResourcePath,
    pub manifest_sha256: ContentDigest,
    #[serde(default)]
    pub requested_capabilities: Vec<CapabilitySpec>,
    #[serde(default)]
    pub discovered_tools: Vec<ToolDescriptor>,
    pub policy_epoch: PolicyEpoch,
    pub activated_at_unix_secs: u64,
}

/// Result returned by [`StoreManager::install_from_local_store`] and
/// [`StoreManager::activate_installed`].
///
/// [`StoreManager::install_from_local_store`]: super::StoreManager::install_from_local_store
/// [`StoreManager::activate_installed`]: super::StoreManager::activate_installed
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstalledModule {
    pub identity: ModuleIdentity,
    pub trust_class: TrustClass,
    pub generation_dir: PathBuf,
    pub entrypoint_path: PathBuf,
    /// `true` iff the single authoritative activation pointer was flipped for this context.
    /// `false` when `allow_ungranted_install_without_activation = true` and no local host grant
    /// existed for this context.
    pub activated: bool,
    pub grant_check: GrantCheck,
    pub requested_capabilities: Vec<CapabilitySpec>,
    pub discovered_tools: Vec<ToolDescriptor>,
}

/// Integrity and authorization verification report returned by [`StoreManager::verify_installed`].
///
/// [`StoreManager::verify_installed`]: super::StoreManager::verify_installed
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub identity: ModuleIdentity,
    pub trust_class: TrustClass,
    pub generation_dir: PathBuf,
    pub entrypoint_path: PathBuf,
    pub verified_file_count: usize,
    pub manifest_sha256: ContentDigest,
    pub lockfile_verified: bool,
    pub grant_check: GrantCheck,
    pub discovered_tools: Vec<ToolDescriptor>,
}

impl VerifyReport {
    /// Returns `true` if this verified module's entrypoint is a quarantined legacy marketplace
    /// bundle rather than an executable binary or WebAssembly component.
    pub fn is_quarantined_bundle(&self) -> bool {
        self.entrypoint_path
            .strip_prefix(&self.generation_dir)
            .is_ok_and(|rel| rel == Path::new(QUARANTINE_BUNDLE_ENTRYPOINT))
    }
}

/// Summary entry for one active module in [`ProfileSummary`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileModuleEntry {
    pub identity: ModuleIdentity,
    pub trust_class: TrustClass,
    pub generation_dir: PathBuf,
    pub entrypoint_path: PathBuf,
    pub requested_capabilities: Vec<CapabilitySpec>,
    pub discovered_tools: Vec<ToolDescriptor>,
    pub grant_check: GrantCheck,
}

/// Profile inspection output for `oms profile show` ([`StoreManager::show_profile`]).
///
/// [`StoreManager::show_profile`]: super::StoreManager::show_profile
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub context: ExecutionContextScope,
    pub context_key: String,
    pub data_root: PathBuf,
    pub lockfile_path: PathBuf,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: oms_contracts::CapabilityEpoch,
    pub active_modules: Vec<ProfileModuleEntry>,
    pub context_grants: Vec<HostGrantRecord>,
}

/// Audit result for a single module referenced by a project `oms.lock` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockfileAuditEntry {
    pub identity: ModuleIdentity,
    pub installed_generation_present: bool,
    pub activated_in_context: bool,
    pub grant_check: GrantCheck,
}
