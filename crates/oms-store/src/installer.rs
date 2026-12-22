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
//! 8. Publish immutable read-only generation `generations/<artifact_digest>/` + host receipt
//!    `manifests/<artifact_digest>.json`, and (iff authorized and activating) atomically update
//!    BOTH the single authoritative activation pointer `active/<context_hash>/<module_key>.json`
//!    AND the active context's resolution-only `oms.lock`. Staging without activation leaves both
//!    the active pointer and the active context lockfile completely untouched.

use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{ConfinementPolicy, spawn_confined};
use oms_contracts::{
    ArtifactDigest, CapabilitySpec, ConnectionEpoch, ContentDigest, ContractSlot,
    ExecutionContextScope, ModuleIdentity, ModuleManifest, ModuleTransport, PolicyEpoch,
    RelativeResourcePath, ToolDescriptor, TrustClass,
};
use oms_platform_fs_safe::{ConfinedRoot, EntryKind, ExtractLimits, extract_tar_gz_confined};
use oms_sdk::{
    HostCapProxy, HostFsListRequest, HostFsListResponse, HostFsReadRequest, HostFsReadResponse,
    RpcToolClient, SdkError, default_handshake_info,
};
use oms_wire::{WireDeadlines, WireLimits, trust_class_to_wire};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::StoreError,
    fs_util::{
        atomic_write_file, ensure_private_dir, make_tree_readonly, now_unix_secs,
        remove_tree_best_effort, sync_dir, sync_tree,
    },
    grants::{GrantCheck, HostGrantRecord, HostGrantStore, execution_context_key},
    lockfile::{LockedModuleEntry, ProjectLockfile},
    oci::{OciArtifactRef, OciAuthAnchor, OciStoreClient},
    trust::{
        SignedTargetEntry, StoreConfig, TrustedStoreRoot, collect_manifest_capabilities,
        current_target_triple,
    },
    tuf::{TufRemoteClient, TufRemoteStoreConfig, TufStateStore},
};

/// Maximum accepted size of `oms-module.toml` inside an extracted archive (256 KiB).
const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Maximum directory entries listed per directory when auditing an extracted generation.
const MAX_GENERATION_DIR_ENTRIES: usize = 8192;

/// Default maximum compressed `.tar.gz` artifact size (256 MiB).
const DEFAULT_MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Default end-to-end timeout for the confined handshake smoke-test.
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Host-owned immutable generation metadata stored OUTSIDE `generations/<digest>/`
/// so archive contents can never collide with or overwrite integrity receipts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenerationReceipt {
    pub identity: ModuleIdentity,
    pub target: SignedTargetEntry,
    pub manifest: ModuleManifest,
    /// SHA-256 of every extracted regular file inside `generations/<artifact_digest>/`,
    /// keyed by normalized relative path.
    pub file_hashes: BTreeMap<String, ContentDigest>,
    pub discovered_tools: Vec<ToolDescriptor>,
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

/// Transactional confined module installer and local store manager (RFC-0001 §5.3).
#[derive(Debug, Clone)]
pub struct StoreManager {
    data_root: PathBuf,
    grant_store: HostGrantStore,
    extract_limits: ExtractLimits,
    max_archive_bytes: usize,
    handshake_timeout: Duration,
}

impl StoreManager {
    /// Construct a new [`StoreManager`] storing generations, receipts, activation pointers,
    /// and resolution-only lockfiles beneath `data_root`, backed by `grant_store`.
    pub fn new(data_root: PathBuf, grant_store: HostGrantStore) -> Self {
        let extract_limits = ExtractLimits {
            max_entries: 4096,
            max_file_bytes: 128 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_path_depth: 32,
            max_path_bytes: 1024,
            allow_executable_files: true,
            extra_reserved_names: Vec::new(),
        };
        Self {
            data_root,
            grant_store,
            extract_limits,
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Override archive extraction limits enforced by `oms-platform-fs-safe`.
    pub fn with_extract_limits(mut self, limits: ExtractLimits) -> Self {
        self.extract_limits = limits;
        self
    }

    /// Override the maximum `.tar.gz` compressed artifact byte size.
    pub fn with_max_archive_bytes(mut self, max_archive_bytes: usize) -> Self {
        self.max_archive_bytes = max_archive_bytes;
        self
    }

    /// Override the timeout for the confined zero-capability handshake smoke-test.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Root data directory managed by this [`StoreManager`].
    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    /// Reference to the backing context-bound [`HostGrantStore`].
    pub fn grant_store(&self) -> &HostGrantStore {
        &self.grant_store
    }

    /// Directory holding immutable content-addressed generations (`generations/`).
    pub fn generations_dir(&self) -> PathBuf {
        self.data_root.join("generations")
    }

    /// Path to a specific content-addressed generation directory (`generations/<digest>/`).
    pub fn generation_dir(&self, digest: &ArtifactDigest) -> PathBuf {
        self.generations_dir().join(digest.as_hex())
    }

    /// Directory holding host-owned generation integrity receipts (`manifests/`).
    pub fn manifests_dir(&self) -> PathBuf {
        self.data_root.join("manifests")
    }

    /// Path to the host-owned integrity receipt for `digest`.
    pub fn receipt_path(&self, digest: &ArtifactDigest) -> PathBuf {
        self.manifests_dir()
            .join(format!("{}.json", digest.as_hex()))
    }

    /// Directory holding temporary staging extractions (`staging/`).
    pub fn staging_dir(&self) -> PathBuf {
        self.data_root.join("staging")
    }

    /// Directory holding atomic activation pointers for `context`.
    pub fn active_dir_for_context(&self, context: &ExecutionContextScope) -> PathBuf {
        self.data_root
            .join("active")
            .join(context_dir_slug(context))
    }

    /// Path to the atomic activation pointer file for `(module_id, context)`.
    pub fn active_pointer_path(&self, module_id: &str, context: &ExecutionContextScope) -> PathBuf {
        self.active_dir_for_context(context)
            .join(format!("{}.json", safe_module_key(module_id)))
    }

    /// Path to the resolution-only `oms.lock` file maintained for `context`.
    pub fn lockfile_path_for_context(&self, context: &ExecutionContextScope) -> PathBuf {
        self.data_root
            .join("locks")
            .join(context_dir_slug(context))
            .join("oms.lock")
    }

    /// Resolve the executable entrypoint path inside the immutable generation referenced by `pointer`.
    pub fn entrypoint_path(&self, pointer: &ActiveModulePointer) -> PathBuf {
        self.generation_dir(&pointer.identity.artifact_digest)
            .join(pointer.entrypoint_rel_path.as_str())
    }

    /// Load the active module pointer for `(module_id, context)` if installed and activated.
    pub fn active_module(
        &self,
        module_id: &str,
        context: &ExecutionContextScope,
    ) -> Result<ActiveModulePointer, StoreError> {
        let pointer_path = self.active_pointer_path(module_id, context);
        if !pointer_path.exists() {
            return Err(StoreError::ModuleNotInstalled {
                module_id: module_id.to_owned(),
                context: execution_context_key(context),
            });
        }
        load_json_no_symlink(&pointer_path)
    }

    /// Crash-recovery garbage collection for abandoned staging directories under `staging/`.
    /// Returns the number of staging directories removed.
    pub fn gc_staging(&self) -> Result<usize, StoreError> {
        let staging_root = self.staging_dir();
        if !staging_root.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        let entries = fs::read_dir(&staging_root).map_err(|error| {
            StoreError::io(format!("read_dir '{}'", staging_root.display()), error)
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                StoreError::io(
                    format!("read_dir entry '{}'", staging_root.display()),
                    error,
                )
            })?;
            let path = entry.path();
            remove_tree_best_effort(&path)?;
            removed += 1;
        }
        Ok(removed)
    }

    /// Path to the default SQLite WAL TUF state store (`tuf_state.sqlite`) under `data_root`.
    pub fn tuf_state_path(&self) -> PathBuf {
        self.data_root.join("tuf_state.sqlite")
    }

    /// Open or initialize the default [`TufStateStore`] at `<data_root>/tuf_state.sqlite`.
    pub fn open_tuf_state_store(&self) -> Result<TufStateStore, StoreError> {
        TufStateStore::open(self.tuf_state_path())
    }

    /// Remove `data_root` cleanly even when immutable read-only generations (`0o500` / `0o400`)
    /// have been published inside it. Useful for clean teardown in tests and uninstall workflows.
    pub fn remove_all_managed_data(&self) -> Result<(), StoreError> {
        remove_tree_best_effort(&self.data_root)
    }

    /// Phase 2 Transactional Confined Installation from an HTTP(S) or offline TUF remote store
    /// backed by `oms_store_kernel::TufVerifierState`, `oms_store_kernel::ArchiveBudget`, and
    /// [`TufStateStore`] (RFC-0001 v5 §3.2, §5.1–§5.3, R20–R22, B5).
    #[expect(
        clippy::too_many_arguments,
        reason = "public API signature must stay stable; each argument is a separate install input"
    )]
    pub async fn install_from_tuf_remote(
        &self,
        config: &TufRemoteStoreConfig,
        tuf_state: &TufStateStore,
        module_id: &str,
        version: Option<&str>,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        self.install_from_tuf_remote_at(
            config,
            tuf_state,
            module_id,
            version,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
            now_unix_secs(),
        )
        .await
    }

    /// Same as [`Self::install_from_tuf_remote`], evaluating TUF metadata expiry/freshness
    /// (`now < expires_at`) against an explicit `now_unix_secs` timestamp.
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature used by other crates; adds an explicit clock to `install_from_tuf_remote`"
    )]
    pub async fn install_from_tuf_remote_at(
        &self,
        config: &TufRemoteStoreConfig,
        tuf_state: &TufStateStore,
        module_id: &str,
        version: Option<&str>,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
        now_unix_secs: u64,
    ) -> Result<InstalledModule, StoreError> {
        // ── Step 1: Full Verus-verified TUF update chain + bounded download + digest + ArchiveBudget ──
        let host_target = current_target_triple();
        let client = TufRemoteClient::new(config.clone(), tuf_state.clone())?
            .with_max_archive_bytes(self.max_archive_bytes)
            .with_extract_limits(self.extract_limits.clone());

        let verified_artifact = client
            .fetch_and_verify_target_at(module_id, version, &host_target, now_unix_secs)
            .await?;
        let target = verified_artifact.target;

        // ── Step 2: Trust-class & transport admission check ──
        enforce_store_trust_and_transport(target.trust_class, target.transport)?;

        // ── Step 3: Evaluate context-bound local Host Grant Store (R21, B5) ──
        let identity = target.module_identity();
        let (grant_check, should_activate) = self.evaluate_context_grant_for_install(
            &identity,
            &target.requested_capabilities,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )?;

        // ── Steps 5–8: Confined openat2 extraction + manifest verify + Landlock/seccomp handshake + atomic activation ──
        self.install_verified_target_archive(
            target,
            &verified_artifact.archive_bytes,
            context,
            policy_epoch,
            grant_check,
            should_activate,
        )
        .await
    }

    /// Phase 3 Transactional Confined Installation from a digest-pinned & attested OCI Registry v2
    /// (`oci://<host[:port]>/<namespace>/<repo>@sha256:<64-hex>`)
    /// (RFC-0001 v5 §5.1–§5.3, §7 Phase 3, R20–R22, B5).
    pub async fn install_from_oci(
        &self,
        oci_uri: &str,
        auth_anchor: &OciAuthAnchor,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        let client = OciStoreClient::new()
            .with_max_blob_bytes(self.max_archive_bytes)
            .with_extract_limits(self.extract_limits.clone());
        self.install_from_oci_with_client(
            &client,
            oci_uri,
            auth_anchor,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )
        .await
    }

    /// Same as [`Self::install_from_oci`], using an explicitly configured [`OciStoreClient`].
    pub async fn install_from_oci_with_client(
        &self,
        client: &OciStoreClient,
        oci_uri: &str,
        auth_anchor: &OciAuthAnchor,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        // Step 1: Reject mutable OCI tags immediately and authenticate the trust anchor.
        let oci_ref = OciArtifactRef::parse(oci_uri)?;
        let pre_target = auth_anchor.verify_for_ref(&oci_ref)?;
        enforce_store_trust_and_transport(pre_target.trust_class, pre_target.transport)?;

        // Step 2: Fetch & cryptographically verify OCI manifest + layer blob + kernel ArchiveBudget
        // BEFORE extraction!
        let host_target = current_target_triple();
        let verified_oci = client
            .fetch_and_verify(oci_uri, auth_anchor, &host_target)
            .await?;
        let target = verified_oci.target;
        enforce_store_trust_and_transport(target.trust_class, target.transport)?;

        // Step 3: Enforce context-bound local HostGrantStore check (R21, B5).
        let identity = target.module_identity();
        let (grant_check, should_activate) = self.evaluate_context_grant_for_install(
            &identity,
            &target.requested_capabilities,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )?;

        // Steps 5–8: Confined openat2 extraction + manifest verify + confined handshake / component verify + atomic activation.
        self.install_verified_target_archive(
            target,
            &verified_oci.archive_bytes,
            context,
            policy_epoch,
            grant_check,
            should_activate,
        )
        .await
    }

    /// Install a module from a [`StoreConfig`], enforcing Phase 1 policy (`R20`) first so
    /// any [`crate::trust::StoreKind::RemoteTuf`] or remote URL fails closed with
    /// [`StoreError::RemoteMutableStoreDisabledUntilTuf`].
    pub async fn install_from_store_config(
        &self,
        config: &StoreConfig,
        module_id: &str,
        version: Option<&str>,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        let root = config.admit_phase1()?;
        self.install_from_local_store(
            &root,
            module_id,
            version,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )
        .await
    }

    /// Transactional confined installation from an independently configured local signed store
    /// (RFC-0001 §5.3, R18, R20–R22, B5, Scenarios 13 & 14).
    pub async fn install_from_local_store(
        &self,
        root: &TrustedStoreRoot,
        module_id: &str,
        version: Option<&str>,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<InstalledModule, StoreError> {
        // ── Step 1: Authenticate `store-index.json` via detached Ed25519 `store-index.sig` ──
        let verified_index = root.load_verified_index()?;

        // ── Step 2: Resolve exact target for `(module_id, version, host_target_triple)` ──
        let host_target = current_target_triple();
        let target = verified_index
            .index
            .resolve_target(module_id, version, &host_target)?
            .clone();

        enforce_store_trust_and_transport(target.trust_class, target.transport)?;

        let identity = target.module_identity();

        // ── Step 3: Evaluate context-bound local Host Grant Store (R21, B5, Scenario 14) ──
        let (grant_check, should_activate) = self.evaluate_context_grant_for_install(
            &identity,
            &target.requested_capabilities,
            context,
            policy_epoch,
            allow_ungranted_install_without_activation,
        )?;

        // ── Step 4: Read `.tar.gz` via ConfinedRoot & verify SHA-256 BEFORE extraction ──
        let confined_store = ConfinedRoot::open(&root.root_path)?;
        let archive_read = confined_store
            .read_file_bounded(target.archive_rel_path.as_str(), self.max_archive_bytes)?;
        if archive_read.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "artifact '{}' exceeds maximum allowed archive size of {} bytes",
                target.archive_rel_path, self.max_archive_bytes
            )));
        }

        let actual_digest = ArtifactDigest::sha256_of(&archive_read.bytes);
        if actual_digest != target.artifact_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!(
                    "archive '{}' for module '{}'",
                    target.archive_rel_path, target.module_id
                ),
                expected: target.artifact_digest.as_hex().to_owned(),
                actual: actual_digest.as_hex().to_owned(),
            });
        }

        self.install_verified_target_archive(
            target,
            &archive_read.bytes,
            context,
            policy_epoch,
            grant_check,
            should_activate,
        )
        .await
    }

    fn evaluate_context_grant_for_install(
        &self,
        identity: &ModuleIdentity,
        requested_capabilities: &[CapabilitySpec],
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allow_ungranted_install_without_activation: bool,
    ) -> Result<(GrantCheck, bool), StoreError> {
        let grant_check = self.grant_store.is_authorized(
            identity,
            context,
            requested_capabilities,
            policy_epoch,
        )?;

        let should_activate = match &grant_check {
            GrantCheck::Authorized { .. } => true,
            GrantCheck::CrossContextGrantDenied {
                requested_context,
                granted_contexts,
            } => {
                if !allow_ungranted_install_without_activation {
                    return Err(StoreError::CrossContextGrantDenied {
                        module_id: identity.module_id.as_str().to_owned(),
                        requested_context: execution_context_key(requested_context),
                        granted_contexts: granted_contexts
                            .iter()
                            .map(execution_context_key)
                            .collect(),
                    });
                }
                false
            }
            GrantCheck::Denied { reason, .. } => {
                if !allow_ungranted_install_without_activation {
                    return Err(StoreError::GrantDenied {
                        module_id: identity.module_id.as_str().to_owned(),
                        reason: reason.clone(),
                    });
                }
                false
            }
        };

        Ok((grant_check, should_activate))
    }

    async fn install_verified_target_archive(
        &self,
        target: SignedTargetEntry,
        archive_bytes: &[u8],
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        grant_check: GrantCheck,
        should_activate: bool,
    ) -> Result<InstalledModule, StoreError> {
        let identity = target.module_identity();

        // ── Step 5: Extract into isolated staging directory via `oms-platform-fs-safe` ──
        ensure_private_dir(&self.data_root)?;
        ensure_private_dir(&self.staging_dir())?;
        ensure_private_dir(&self.generations_dir())?;
        ensure_private_dir(&self.manifests_dir())?;

        let stage_id = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = self
            .staging_dir()
            .join(format!("stage-{}-{stage_id}", std::process::id()));
        let mut stage_guard = StagingGuard::new(stage_dir.clone());

        let _extract_report =
            extract_tar_gz_confined(archive_bytes, &stage_dir, self.extract_limits.clone())?;

        // ── Step 6: Validate staged `oms-module.toml`, manifest SHA-256, & entrypoint ──
        let confined_stage = ConfinedRoot::open(&stage_dir)?;
        let manifest_read =
            confined_stage.read_file_bounded("oms-module.toml", MAX_MANIFEST_BYTES)?;
        if manifest_read.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "staged oms-module.toml exceeds {MAX_MANIFEST_BYTES} bytes"
            )));
        }

        let actual_manifest_sha256 = ContentDigest::sha256_of(&manifest_read.bytes);
        if actual_manifest_sha256 != target.manifest_sha256 {
            return Err(StoreError::DigestMismatch {
                subject: format!("oms-module.toml for module '{}'", target.module_id),
                expected: target.manifest_sha256.as_hex().to_owned(),
                actual: actual_manifest_sha256.as_hex().to_owned(),
            });
        }

        let manifest_str = std::str::from_utf8(&manifest_read.bytes).map_err(|_| {
            StoreError::InvalidStoreIndex("staged oms-module.toml is not valid UTF-8".to_owned())
        })?;
        let manifest = ModuleManifest::from_toml_str(manifest_str)?;
        validate_manifest_against_target(&manifest, &target)?;

        // Verify entrypoint exists cleanly as a regular non-symlink file inside staging.
        let entry_stat = confined_stage.stat_entry(target.entrypoint_rel_path.as_str())?;
        if entry_stat.kind != EntryKind::File {
            return Err(StoreError::InvalidStoreIndex(format!(
                "entrypoint '{}' is not a regular file (found {:?})",
                target.entrypoint_rel_path, entry_stat.kind
            )));
        }
        let staged_entrypoint_path = stage_dir.join(target.entrypoint_rel_path.as_str());
        let entry_fs_meta = fs::symlink_metadata(&staged_entrypoint_path).map_err(|error| {
            StoreError::io(
                format!(
                    "lstat staged entrypoint '{}'",
                    staged_entrypoint_path.display()
                ),
                error,
            )
        })?;
        if entry_fs_meta.file_type().is_symlink() {
            return Err(StoreError::InvalidStoreIndex(format!(
                "staged entrypoint '{}' must not be a symlink",
                target.entrypoint_rel_path
            )));
        }
        if target.trust_class == TrustClass::ConfinedNative
            && (entry_fs_meta.permissions().mode() & 0o100) == 0
        {
            return Err(StoreError::InvalidStoreIndex(format!(
                "staged ConfinedNative entrypoint '{}' must be an executable regular file",
                target.entrypoint_rel_path
            )));
        }

        // Hash every extracted file in staging so post-install verification can detect ANY tamper.
        let file_hashes = hash_confined_tree(&confined_stage)?;

        // ── Step 7: Confined zero-capability handshake smoke-test (ConfinedNative) or component manifest check ──
        let discovered_tools = if target.trust_class == TrustClass::ConfinedNative {
            self.run_confined_handshake_smoke_test(&staged_entrypoint_path, &target)
                .await?
        } else {
            Vec::new()
        };

        // ── Step 8: Publish immutable content-addressed generation + receipt + lockfile + pointer ──
        let receipt = GenerationReceipt {
            identity: identity.clone(),
            target: target.clone(),
            manifest,
            file_hashes,
            discovered_tools: discovered_tools.clone(),
            published_at_unix_secs: now_unix_secs(),
        };

        let generation_dir = self.generation_dir(&target.artifact_digest);
        let receipt_path = self.receipt_path(&target.artifact_digest);

        if generation_dir.exists() {
            // Content-addressed generation already published: verify its on-disk integrity
            // BEFORE trusting or reusing it!
            verify_generation_integrity(&generation_dir, &receipt)?;
            if !receipt_path.exists() {
                let receipt_bytes = serde_json::to_vec_pretty(&receipt)?;
                atomic_write_file(&receipt_path, &receipt_bytes, 0o600)?;
            }
            // Staging directory is no longer needed; `stage_guard` drops and cleans it up.
        } else {
            sync_tree(&stage_dir)?;
            let receipt_bytes = serde_json::to_vec_pretty(&receipt)?;
            atomic_write_file(&receipt_path, &receipt_bytes, 0o600)?;
            // Mark all children read-only prior to rename while leaving `stage_dir` itself
            // `0o700` so Linux `rename(2)` across parent directories can update `..`.
            make_tree_readonly(&stage_dir, false)?;

            match fs::rename(&stage_dir, &generation_dir) {
                Ok(()) => {
                    stage_guard.disarm();
                    fs::set_permissions(&generation_dir, fs::Permissions::from_mode(0o500))
                        .map_err(|error| {
                            StoreError::io(
                                format!(
                                    "chmod generation dir 0o500 '{}'",
                                    generation_dir.display()
                                ),
                                error,
                            )
                        })?;
                    sync_dir(&self.generations_dir())?;
                }
                Err(rename_err) => {
                    // Handle concurrent publish of the exact same content-addressed digest.
                    if generation_dir.exists() {
                        verify_generation_integrity(&generation_dir, &receipt)?;
                    } else {
                        return Err(StoreError::io(
                            format!(
                                "publish immutable generation '{}' -> '{}'",
                                stage_dir.display(),
                                generation_dir.display()
                            ),
                            rename_err,
                        ));
                    }
                }
            }
        }

        // Atomically update BOTH the single authoritative activation pointer AND the active
        // context's resolution-only `oms.lock` ONLY when activating (`should_activate == true`).
        // When staging without activation (`allow_ungranted == true`, `should_activate == false`),
        // the immutable generation + receipt stay cleanly under `generations/<digest>/` and
        // `manifests/<digest>.json`, leaving any currently active generation and its lockfile
        // completely untouched!
        if should_activate {
            self.activate_generation_in_context(&receipt, context, policy_epoch)?;
        }

        let entrypoint_path = generation_dir.join(target.entrypoint_rel_path.as_str());
        Ok(InstalledModule {
            identity,
            trust_class: target.trust_class,
            generation_dir,
            entrypoint_path,
            activated: should_activate,
            grant_check,
            requested_capabilities: target.requested_capabilities,
            discovered_tools,
        })
    }

    /// Activate a previously staged/published immutable generation (`generations/<digest>/`)
    /// in `context` after verifying both on-disk generation integrity AND an explicit
    /// context-bound grant in [`HostGrantStore`], updating BOTH the active pointer and the
    /// active context lockfile consistently.
    pub fn activate_installed(
        &self,
        artifact_digest: &ArtifactDigest,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<InstalledModule, StoreError> {
        let receipt_path = self.receipt_path(artifact_digest);
        let receipt: GenerationReceipt = load_json_no_symlink(&receipt_path)?;
        let generation_dir = self.generation_dir(artifact_digest);

        if receipt.identity != receipt.target.module_identity() {
            return Err(StoreError::TamperDetected {
                module_id: receipt.identity.module_id.as_str().to_owned(),
                reason: "generation receipt identity disagrees with signed target entry".to_owned(),
            });
        }
        validate_manifest_against_target(&receipt.manifest, &receipt.target)?;

        // Verify zero post-install tampering before activating.
        verify_generation_integrity(&generation_dir, &receipt)?;

        // Require explicit context-bound local grant (R21, B5).
        let _grant = self.grant_store.require_authorized(
            &receipt.identity,
            context,
            &receipt.target.requested_capabilities,
            policy_epoch,
        )?;
        let grant_check = self.grant_store.is_authorized(
            &receipt.identity,
            context,
            &receipt.target.requested_capabilities,
            policy_epoch,
        )?;

        self.activate_generation_in_context(&receipt, context, policy_epoch)?;

        let entrypoint_path = generation_dir.join(receipt.target.entrypoint_rel_path.as_str());
        Ok(InstalledModule {
            identity: receipt.identity,
            trust_class: receipt.target.trust_class,
            generation_dir,
            entrypoint_path,
            activated: true,
            grant_check,
            requested_capabilities: receipt.target.requested_capabilities,
            discovered_tools: receipt.discovered_tools,
        })
    }

    /// Re-hash every file inside the active immutable generation for `(module_id, context)`,
    /// cross-check against the host receipt and resolution-only lockfile, and report live
    /// context-bound [`HostGrantStore`] authorization status (RFC-0001 §5.3, Scenario 13).
    ///
    /// Returns [`StoreError::DigestMismatch`] or [`StoreError::TamperDetected`] immediately
    /// if ANY extracted file (including the binary or manifest) was modified, added, removed,
    /// or replaced with a symlink after installation.
    pub fn verify_installed(
        &self,
        module_id: &str,
        context: &ExecutionContextScope,
    ) -> Result<VerifyReport, StoreError> {
        let pointer = self.active_module(module_id, context)?;
        let store_policy_epoch = self.grant_store.current_policy_epoch()?;
        let effective_epoch = pointer.policy_epoch.max(store_policy_epoch);
        self.verify_installed_at_epoch(module_id, context, effective_epoch)
    }

    /// Same as [`Self::verify_installed`], evaluating [`HostGrantStore`] authorization at an
    /// explicit [`PolicyEpoch`].
    pub fn verify_installed_at_epoch(
        &self,
        module_id: &str,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<VerifyReport, StoreError> {
        let pointer = self.active_module(module_id, context)?;
        if pointer.identity.module_id.as_str() != module_id {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: format!(
                    "active pointer identity '{}' does not match requested module_id '{module_id}'",
                    pointer.identity.module_id
                ),
            });
        }

        let receipt_path = self.receipt_path(&pointer.identity.artifact_digest);
        if !receipt_path.exists() {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: format!(
                    "missing host generation receipt '{}'",
                    receipt_path.display()
                ),
            });
        }
        let receipt: GenerationReceipt = load_json_no_symlink(&receipt_path)?;

        if receipt.identity != pointer.identity {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: "active pointer cryptographic identity disagrees with generation receipt"
                    .to_owned(),
            });
        }
        if receipt.target.manifest_sha256 != pointer.manifest_sha256 {
            return Err(StoreError::DigestMismatch {
                subject: format!("manifest digest in active pointer for '{module_id}'"),
                expected: receipt.target.manifest_sha256.as_hex().to_owned(),
                actual: pointer.manifest_sha256.as_hex().to_owned(),
            });
        }

        let generation_dir = self.generation_dir(&pointer.identity.artifact_digest);
        let verified_file_count = verify_generation_integrity(&generation_dir, &receipt)?;

        // Cross-check against context lockfile (if present).
        let lockfile_path = self.lockfile_path_for_context(context);
        let lockfile_verified = if lockfile_path.exists() {
            let lockfile = ProjectLockfile::load_from_path(&lockfile_path)?;
            let Some(locked) = lockfile.find(module_id, &pointer.identity.target_triple) else {
                return Err(StoreError::TamperDetected {
                    module_id: module_id.to_owned(),
                    reason: "active module missing from context oms.lock".to_owned(),
                });
            };
            if locked.artifact_digest != pointer.identity.artifact_digest {
                return Err(StoreError::DigestMismatch {
                    subject: format!("oms.lock artifact_digest for '{module_id}'"),
                    expected: locked.artifact_digest.as_hex().to_owned(),
                    actual: pointer.identity.artifact_digest.as_hex().to_owned(),
                });
            }
            if locked.manifest_sha256 != pointer.manifest_sha256 {
                return Err(StoreError::DigestMismatch {
                    subject: format!("oms.lock manifest_sha256 for '{module_id}'"),
                    expected: locked.manifest_sha256.as_hex().to_owned(),
                    actual: pointer.manifest_sha256.as_hex().to_owned(),
                });
            }
            if locked.module_identity() != pointer.identity {
                return Err(StoreError::TamperDetected {
                    module_id: module_id.to_owned(),
                    reason: "oms.lock module identity disagrees with active generation".to_owned(),
                });
            }
            true
        } else {
            false
        };

        let grant_check = self.grant_store.is_authorized(
            &pointer.identity,
            context,
            &pointer.requested_capabilities,
            policy_epoch,
        )?;

        let entrypoint_path = self.entrypoint_path(&pointer);
        Ok(VerifyReport {
            identity: pointer.identity,
            trust_class: pointer.trust_class,
            generation_dir,
            entrypoint_path,
            verified_file_count,
            manifest_sha256: pointer.manifest_sha256,
            lockfile_verified,
            grant_check,
            discovered_tools: pointer.discovered_tools,
        })
    }

    /// Audit an untrusted project [`ProjectLockfile`] against the local `HostGrantStore`
    /// for `context` without granting ANY permissions from the lockfile (Scenario 14).
    pub fn audit_project_lockfile(
        &self,
        lockfile: &ProjectLockfile,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<Vec<LockfileAuditEntry>, StoreError> {
        lockfile.validate()?;
        let mut results = Vec::with_capacity(lockfile.modules.len());
        for entry in &lockfile.modules {
            let identity = entry.module_identity();
            let installed_generation_present = self.generation_dir(&entry.artifact_digest).exists();
            let activated_in_context = self
                .active_module(entry.module_id.as_str(), context)
                .is_ok_and(|ptr| ptr.identity == identity);
            let grant_check = self.grant_store.is_authorized(
                &identity,
                context,
                &entry.requested_capabilities,
                policy_epoch,
            )?;
            results.push(LockfileAuditEntry {
                identity,
                installed_generation_present,
                activated_in_context,
                grant_check,
            });
        }
        Ok(results)
    }

    /// Inspect all active modules and local host grants scoped strictly to `context`
    /// (`oms profile show`).
    pub fn show_profile(
        &self,
        context: &ExecutionContextScope,
    ) -> Result<ProfileSummary, StoreError> {
        let policy_epoch = self.grant_store.current_policy_epoch()?;
        let capability_epoch = self.grant_store.current_capability_epoch()?;
        let context_grants = self.grant_store.list_grants_for_context(context)?;
        let active_dir = self.active_dir_for_context(context);

        let mut active_modules = Vec::new();
        if active_dir.exists() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&active_dir)
                .map_err(|error| {
                    StoreError::io(format!("read_dir '{}'", active_dir.display()), error)
                })?
                .filter_map(|res| res.ok().map(|entry| entry.path()))
                .filter(|path| {
                    path.extension().is_some_and(|ext| ext == "json")
                        && path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| !n.starts_with(".tmp-"))
                })
                .collect();
            entries.sort();

            for path in entries {
                let ptr: ActiveModulePointer = load_json_no_symlink(&path)?;
                let effective_epoch = ptr.policy_epoch.max(policy_epoch);
                let grant_check = self.grant_store.is_authorized(
                    &ptr.identity,
                    context,
                    &ptr.requested_capabilities,
                    effective_epoch,
                )?;
                let generation_dir = self.generation_dir(&ptr.identity.artifact_digest);
                let entrypoint_path = self.entrypoint_path(&ptr);
                active_modules.push(ProfileModuleEntry {
                    identity: ptr.identity,
                    trust_class: ptr.trust_class,
                    generation_dir,
                    entrypoint_path,
                    requested_capabilities: ptr.requested_capabilities,
                    discovered_tools: ptr.discovered_tools,
                    grant_check,
                });
            }
        }

        active_modules
            .sort_by(|left, right| left.identity.module_id.cmp(&right.identity.module_id));

        Ok(ProfileSummary {
            context: context.clone(),
            context_key: execution_context_key(context),
            data_root: self.data_root.clone(),
            lockfile_path: self.lockfile_path_for_context(context),
            policy_epoch,
            capability_epoch,
            active_modules,
            context_grants,
        })
    }

    /// Consistently update BOTH the active module pointer and the active context's
    /// resolution-only `oms.lock` for a verified generation receipt.
    fn activate_generation_in_context(
        &self,
        receipt: &GenerationReceipt,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
    ) -> Result<(), StoreError> {
        // Prepare and validate the updated resolution-only `oms.lock` in memory BEFORE
        // mutating either on-disk state file.
        let lockfile_path = self.lockfile_path_for_context(context);
        let mut lockfile = ProjectLockfile::load_or_new(&lockfile_path)?;
        lockfile.upsert_entry(LockedModuleEntry::from_signed_target(&receipt.target));
        let lockfile_toml = lockfile.to_toml_string()?;

        let pointer = ActiveModulePointer {
            identity: receipt.identity.clone(),
            trust_class: receipt.target.trust_class,
            entrypoint_rel_path: receipt.target.entrypoint_rel_path.clone(),
            manifest_sha256: receipt.target.manifest_sha256.clone(),
            requested_capabilities: receipt.target.requested_capabilities.clone(),
            discovered_tools: receipt.discovered_tools.clone(),
            policy_epoch,
            activated_at_unix_secs: now_unix_secs(),
        };

        let active_dir = self.active_dir_for_context(context);
        ensure_private_dir(&active_dir)?;
        let pointer_path = self.active_pointer_path(pointer.identity.module_id.as_str(), context);
        let previous_pointer_bytes = match fs::symlink_metadata(&pointer_path) {
            Ok(meta) if !meta.file_type().is_symlink() => {
                Some(fs::read(&pointer_path).map_err(|error| {
                    StoreError::io(
                        format!("read previous active pointer '{}'", pointer_path.display()),
                        error,
                    )
                })?)
            }
            Ok(_) => {
                return Err(StoreError::TamperDetected {
                    module_id: pointer.identity.module_id.as_str().to_owned(),
                    reason: format!(
                        "refusing symlink active pointer '{}'",
                        pointer_path.display()
                    ),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(StoreError::io(
                    format!("lstat active pointer '{}'", pointer_path.display()),
                    error,
                ));
            }
        };

        self.write_active_pointer(&pointer, context)?;
        if let Err(lock_err) = atomic_write_file(&lockfile_path, lockfile_toml.as_bytes(), 0o600) {
            // Best-effort rollback of the active pointer if persisting the lockfile fails.
            let rollback = match previous_pointer_bytes {
                Some(prev) => atomic_write_file(&pointer_path, &prev, 0o600),
                None => fs::remove_file(&pointer_path).map_err(|error| {
                    StoreError::io(format!("remove '{}'", pointer_path.display()), error)
                }),
            };
            return Err(lockfile_write_error(lock_err, &pointer_path, rollback));
        }
        Ok(())
    }

    fn write_active_pointer(
        &self,
        pointer: &ActiveModulePointer,
        context: &ExecutionContextScope,
    ) -> Result<(), StoreError> {
        let active_dir = self.active_dir_for_context(context);
        ensure_private_dir(&active_dir)?;
        let pointer_path = self.active_pointer_path(pointer.identity.module_id.as_str(), context);
        let bytes = serde_json::to_vec_pretty(pointer)?;
        atomic_write_file(&pointer_path, &bytes, 0o600)
    }

    /// Step 7 (`R18`, `R22`): Spawn the staged binary under strict fail-closed OS confinement
    /// with ZERO `read_only_paths`, ZERO `read_write_paths`, `allow_network = false`,
    /// `allow_subprocess = false`, and a deny-all `HostCapProxy`, verify Protobuf `Hello` +
    /// `list_tools()`, then cleanly tear down and kill the process tree.
    async fn run_confined_handshake_smoke_test(
        &self,
        staged_entrypoint: &Path,
        target: &SignedTargetEntry,
    ) -> Result<Vec<ToolDescriptor>, StoreError> {
        let auth_domain = format!(
            "oms-store-smoke:{}:{}:{}",
            target.store_trust_root_id,
            target.module_id,
            target.artifact_digest.as_hex()
        );

        let policy = ConfinementPolicy::new(staged_entrypoint, auth_domain)
            .with_allow_network(false)
            .with_allow_subprocess(false);

        debug_assert_eq!(policy.read_only_paths, [] as [PathBuf; 0]);
        debug_assert_eq!(policy.read_write_paths, [] as [PathBuf; 0]);
        debug_assert!(!policy.allow_network);
        debug_assert!(!policy.allow_subprocess);

        let mut child = spawn_confined(&policy, std::iter::empty::<&str>())?;

        let limits = WireLimits::default();
        let deadlines = WireDeadlines {
            handshake_deadline: self.handshake_timeout,
            write_deadline: Duration::from_secs(5),
            invocation_deadline: self.handshake_timeout,
            callback_deadline: Duration::from_secs(2),
            cancel_deadline: Duration::from_secs(2),
        };
        let host_info = default_handshake_info(
            "oms-store-installer",
            env!("CARGO_PKG_VERSION"),
            TrustClass::TrustedStatic,
            &[ContractSlot::Tool],
            &limits,
        );

        let smoke_result: Result<Vec<ToolDescriptor>, StoreError> =
            match tokio::time::timeout(self.handshake_timeout, async {
                let client = RpcToolClient::from_child(
                    child.inner_mut(),
                    ConnectionEpoch::initial(),
                    host_info,
                    Arc::new(DenyAllHostCapProxy),
                    limits,
                    deadlines,
                )
                .await
                .map_err(|error| {
                    StoreError::ConfinementHandshakeFailed(format!("RPC handshake failed: {error}"))
                })?;

                let peer = client.peer_info().clone();
                if peer.module_id != target.module_id.as_str() {
                    client.shutdown();
                    return Err(StoreError::ConfinementHandshakeFailed(format!(
                        "peer module_id '{}' does not match signed target '{}'",
                        peer.module_id, target.module_id
                    )));
                }
                if peer.module_version != target.version.to_string() {
                    client.shutdown();
                    return Err(StoreError::ConfinementHandshakeFailed(format!(
                        "peer module_version '{}' does not match signed target '{}'",
                        peer.module_version, target.version
                    )));
                }
                let expected_trust_wire = trust_class_to_wire(target.trust_class) as i32;
                if peer.trust_class != expected_trust_wire {
                    client.shutdown();
                    return Err(StoreError::ConfinementHandshakeFailed(format!(
                        "peer trust_class {} does not match signed target {:?}",
                        peer.trust_class, target.trust_class
                    )));
                }

                let tools = client.list_tools().await.map_err(|error| {
                    StoreError::ConfinementHandshakeFailed(format!("tool.list RPC failed: {error}"))
                })?;

                client.shutdown();
                drop(client);

                // Validate tool descriptors (non-empty unique IDs).
                let mut seen_ids = HashSet::new();
                for tool in &tools {
                    if tool.tool_id.trim().is_empty() {
                        return Err(StoreError::ConfinementHandshakeFailed(
                            "tool descriptor reported empty tool_id".to_owned(),
                        ));
                    }
                    if !seen_ids.insert(tool.tool_id.clone()) {
                        return Err(StoreError::ConfinementHandshakeFailed(format!(
                            "duplicate tool_id '{}' reported during handshake",
                            tool.tool_id
                        )));
                    }
                }

                Ok(tools)
            })
            .await
            {
                Ok(res) => res,
                Err(_) => Err(StoreError::ConfinementHandshakeFailed(format!(
                    "confined handshake exceeded timeout of {:?}",
                    self.handshake_timeout
                ))),
            };

        // Always terminate the entire confined process group and reap cleanly.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort teardown; the smoke-test result is what decides the install, and dropping `child` retries an unfinished kill"
        )]
        let _ = child.kill_tree().await;
        smoke_result
    }
}

/// Deny-all [`HostCapProxy`] supplied during Step 7 install-time confined handshake smoke-tests.
struct DenyAllHostCapProxy;

#[async_trait]
impl HostCapProxy for DenyAllHostCapProxy {
    async fn fs_read(&self, _req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "host filesystem reads are unconditionally denied during confined install smoke-test"
                .to_owned(),
        ))
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "host directory listings are unconditionally denied during confined install smoke-test"
                .to_owned(),
        ))
    }
}

/// RAII staging directory cleaner: deletes temporary staging trees on error or panic unless
/// explicitly disarmed after atomic publication into `generations/<digest>/`.
pub(crate) struct StagingGuard {
    dir: PathBuf,
    armed: bool,
}

impl StagingGuard {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "`drop` cannot return an error; a leftover directory stays under `staging/` until a caller runs `gc_staging`"
            )]
            let _ = remove_tree_best_effort(&self.dir);
        }
    }
}

fn enforce_store_trust_and_transport(
    trust_class: TrustClass,
    transport: ModuleTransport,
) -> Result<(), StoreError> {
    match trust_class {
        TrustClass::ConfinedNative => match transport {
            ModuleTransport::NativeRpcStdio => Ok(()),
            ModuleTransport::StaticRust => Err(StoreError::UnsupportedTransport {
                transport,
                reason: "store packages cannot install static_rust binaries".to_owned(),
            }),
            ModuleTransport::NativeRpcSocket => Err(StoreError::UnsupportedTransport {
                transport,
                reason: "native_rpc_socket transport is not supported for store installation"
                    .to_owned(),
            }),
            ModuleTransport::WasmComponent => Err(StoreError::UnsupportedTransport {
                transport,
                reason: "ConfinedNative modules cannot declare wasm_component transport".to_owned(),
            }),
            ModuleTransport::ServiceEndpoint => Err(StoreError::UnsupportedTransport {
                transport,
                reason: "service_endpoint is configured via trusted local config only".to_owned(),
            }),
        },
        TrustClass::ConfinedComponent => match transport {
            ModuleTransport::WasmComponent => Ok(()),
            other => Err(StoreError::UnsupportedTransport {
                transport: other,
                reason: "ConfinedComponent store packages must declare wasm_component transport"
                    .to_owned(),
            }),
        },
        TrustClass::TrustedStatic => Err(StoreError::UnsupportedTrustClass {
            trust_class,
            reason: "untrusted store packages cannot claim TrustedStatic (runtime TCB)".to_owned(),
        }),
        TrustClass::PrivilegedService => Err(StoreError::UnsupportedTrustClass {
            trust_class,
            reason: "PrivilegedService endpoints are configured via trusted local config only"
                .to_owned(),
        }),
    }
}

fn validate_manifest_against_target(
    manifest: &ModuleManifest,
    target: &SignedTargetEntry,
) -> Result<(), StoreError> {
    if manifest.module_id != target.module_id {
        return Err(StoreError::ManifestMismatch {
            field: "module_id",
            expected: target.module_id.as_str().to_owned(),
            actual: manifest.module_id.as_str().to_owned(),
        });
    }
    if manifest.publisher_id != target.publisher_id {
        return Err(StoreError::ManifestMismatch {
            field: "publisher_id",
            expected: target.publisher_id.as_str().to_owned(),
            actual: manifest.publisher_id.as_str().to_owned(),
        });
    }
    if manifest.module_package_version != target.version {
        return Err(StoreError::ManifestMismatch {
            field: "module_package_version",
            expected: target.version.to_string(),
            actual: manifest.module_package_version.to_string(),
        });
    }
    if manifest.target_triple != target.target_triple {
        return Err(StoreError::ManifestMismatch {
            field: "target_triple",
            expected: target.target_triple.as_str().to_owned(),
            actual: manifest.target_triple.as_str().to_owned(),
        });
    }
    if manifest.transport != target.transport {
        return Err(StoreError::ManifestMismatch {
            field: "transport",
            expected: format!("{:?}", target.transport),
            actual: format!("{:?}", manifest.transport),
        });
    }
    if manifest.trust_class != target.trust_class {
        return Err(StoreError::ManifestMismatch {
            field: "trust_class",
            expected: format!("{:?}", target.trust_class),
            actual: format!("{:?}", manifest.trust_class),
        });
    }
    match &manifest.entrypoint {
        Some(ep) if ep == &target.entrypoint_rel_path => {}
        other => {
            return Err(StoreError::ManifestMismatch {
                field: "entrypoint",
                expected: target.entrypoint_rel_path.as_str().to_owned(),
                actual: other
                    .as_ref()
                    .map_or_else(|| "<none>".to_owned(), |path| path.as_str().to_owned()),
            });
        }
    }

    let manifest_caps = collect_manifest_capabilities(manifest);
    for cap in &manifest_caps {
        if !target.requested_capabilities.contains(cap) {
            return Err(StoreError::ManifestMismatch {
                field: "requested_capabilities",
                expected: format!("{:?}", target.requested_capabilities),
                actual: format!("{manifest_caps:?}"),
            });
        }
    }
    for cap in &target.requested_capabilities {
        if !manifest_caps.contains(cap) {
            return Err(StoreError::ManifestMismatch {
                field: "requested_capabilities",
                expected: format!("{:?}", target.requested_capabilities),
                actual: format!("{manifest_caps:?}"),
            });
        }
    }

    Ok(())
}

/// Walk a directory tree strictly through [`ConfinedRoot`] (rejecting any symlinks or
/// non-regular/non-directory entries) and compute SHA-256 digests of every regular file.
fn hash_confined_tree(root: &ConfinedRoot) -> Result<BTreeMap<String, ContentDigest>, StoreError> {
    let mut hashes = BTreeMap::new();
    let mut pending_dirs = vec![String::new()];

    while let Some(dir_rel) = pending_dirs.pop() {
        let listing = root.list_dir_page_bounded(&dir_rel, MAX_GENERATION_DIR_ENTRIES)?;
        if listing.truncated {
            return Err(StoreError::InvalidStoreIndex(format!(
                "directory '{dir_rel}' exceeds maximum audited entries ({MAX_GENERATION_DIR_ENTRIES})"
            )));
        }
        for entry in listing.entries {
            let child_rel = if dir_rel.is_empty() {
                entry.name
            } else {
                format!("{dir_rel}/{}", entry.name)
            };
            match entry.kind {
                EntryKind::Directory => pending_dirs.push(child_rel),
                EntryKind::File => {
                    let digest = sha256_confined_file(root, &child_rel)?;
                    hashes.insert(child_rel, digest);
                }
                EntryKind::Symlink | EntryKind::Other => {
                    return Err(StoreError::TamperDetected {
                        module_id: "<generation>".to_owned(),
                        reason: format!(
                            "unexpected non-regular entry {:?} at '{child_rel}' inside generation",
                            entry.kind
                        ),
                    });
                }
            }
        }
    }

    Ok(hashes)
}

fn sha256_confined_file(root: &ConfinedRoot, rel: &str) -> Result<ContentDigest, StoreError> {
    let mut file = root.open_file_readonly(rel)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|error| StoreError::io(format!("read '{rel}' for sha256"), error))?;
        if n == 0 {
            break;
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "`File::read` returns at most `buf.len()` bytes"
        )]
        hasher.update(&buf[..n]);
    }
    let hex_str = hex::encode(hasher.finalize());
    Ok(ContentDigest::from_hex(hex_str)?)
}

/// Re-hash every file inside `generation_dir` via [`ConfinedRoot`] and assert exact
/// file-set and cryptographic digest equality with `receipt`.
fn verify_generation_integrity(
    generation_dir: &Path,
    receipt: &GenerationReceipt,
) -> Result<usize, StoreError> {
    let module_id = receipt.identity.module_id.as_str();
    let confined =
        ConfinedRoot::open(generation_dir).map_err(|error| StoreError::TamperDetected {
            module_id: module_id.to_owned(),
            reason: format!("cannot open generation directory safely: {error}"),
        })?;

    let observed_hashes = hash_confined_tree(&confined).map_err(|err| match err {
        StoreError::TamperDetected { reason, .. } => StoreError::TamperDetected {
            module_id: module_id.to_owned(),
            reason,
        },
        other => other,
    })?;

    // Check for missing or tampered files.
    for (rel_path, expected_digest) in &receipt.file_hashes {
        let Some(actual_digest) = observed_hashes.get(rel_path) else {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: format!("missing file '{rel_path}' in installed generation"),
            });
        };
        if actual_digest != expected_digest {
            return Err(StoreError::DigestMismatch {
                subject: format!("installed file '{rel_path}' of module '{module_id}'"),
                expected: expected_digest.as_hex().to_owned(),
                actual: actual_digest.as_hex().to_owned(),
            });
        }
    }

    // Check for unexpected injected files.
    for rel_path in observed_hashes.keys() {
        if !receipt.file_hashes.contains_key(rel_path) {
            return Err(StoreError::TamperDetected {
                module_id: module_id.to_owned(),
                reason: format!("unexpected extra file '{rel_path}' injected into generation"),
            });
        }
    }

    // Explicitly cross-check oms-module.toml against signed target's manifest_sha256.
    let Some(observed_manifest_digest) = observed_hashes.get("oms-module.toml") else {
        return Err(StoreError::TamperDetected {
            module_id: module_id.to_owned(),
            reason: "oms-module.toml missing from installed generation".to_owned(),
        });
    };
    if observed_manifest_digest != &receipt.target.manifest_sha256 {
        return Err(StoreError::DigestMismatch {
            subject: format!("oms-module.toml of module '{module_id}'"),
            expected: receipt.target.manifest_sha256.as_hex().to_owned(),
            actual: observed_manifest_digest.as_hex().to_owned(),
        });
    }

    Ok(observed_hashes.len())
}

fn load_json_no_symlink<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, StoreError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| StoreError::io(format!("lstat '{}'", path.display()), error))?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::TamperDetected {
            module_id: path.display().to_string(),
            reason: format!("refusing symlink metadata file '{}'", path.display()),
        });
    }
    let bytes = fs::read(path)
        .map_err(|error| StoreError::io(format!("read '{}'", path.display()), error))?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Choose the error to return when `oms.lock` could not be written. A failed rollback of the
/// active pointer is reported together with the lockfile error.
fn lockfile_write_error(
    lock_err: StoreError,
    pointer_path: &Path,
    rollback: Result<(), StoreError>,
) -> StoreError {
    match rollback {
        Ok(()) => lock_err,
        Err(rollback_err) => StoreError::io(
            format!(
                "{lock_err}; restoring active pointer '{}' also failed, so the new version may still be active",
                pointer_path.display()
            ),
            std::io::Error::other(rollback_err.to_string()),
        ),
    }
}

fn context_dir_slug(context: &ExecutionContextScope) -> String {
    let key = execution_context_key(context);
    let digest = ContentDigest::sha256_of(key.as_bytes());
    format!("ctx-{:.24}", digest.as_hex())
}

fn safe_module_key(module_id: &str) -> String {
    let digest = ContentDigest::sha256_of(module_id.as_bytes());
    let slug: String = module_id
        .chars()
        .take(32)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    format!("{slug}-{:.16}", digest.as_hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk_full(context: &str) -> StoreError {
        StoreError::io(
            context,
            std::io::Error::new(std::io::ErrorKind::StorageFull, "disk full"),
        )
    }

    #[test]
    fn failed_pointer_rollback_is_reported_with_the_lockfile_error() {
        let pointer_path = Path::new("/data/active/ctx/module.json");

        let restored = lockfile_write_error(disk_full("write oms.lock"), pointer_path, Ok(()));
        assert_eq!(
            restored.to_string(),
            disk_full("write oms.lock").to_string()
        );

        let not_restored = lockfile_write_error(
            disk_full("write oms.lock"),
            pointer_path,
            Err(disk_full("write module.json")),
        )
        .to_string();
        assert!(not_restored.contains("write oms.lock"), "{not_restored}");
        assert!(not_restored.contains("write module.json"), "{not_restored}");
        assert!(
            not_restored.contains("/data/active/ctx/module.json"),
            "{not_restored}"
        );
    }
}
