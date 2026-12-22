//! Phase 2 Multi-Store Priority & Project Shadowing Resolver backed directly by the
//! Verus-verified `oms_store_kernel::resolve_project_shadowing`
//! (RFC-0001 v5 §5.1–§5.2, R20–R21, B5).
//!
//! # Security Guarantees
//! - **Trust & Exact-Context Grant Precedence**: Project shadowing NEVER bypasses TUF / Ed25519
//!   signature verification or context-bound [`HostGrantStore`] authorization. An enabled
//!   project module that fails trust verification or lacks an exact-context grant fails closed
//!   and NEVER silently falls back to a user-scope module.
//! - **Disabled Project Non-Escalation**: When a project disables a module
//!   ([`ProjectModuleState::Disabled`]), resolution fails closed by default
//!   ([`ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback`]), and even when attenuated
//!   fallback is explicitly enabled, NEVER falls back to a user module requesting capabilities
//!   outside `project_allowed_policy`.
//! - **Fail-Closed Priority Chain**: Across configured stores (`official`, `soup`, `local`),
//!   cryptographic verification failure in a higher-priority store surfaces
//!   [`ScopeDenyReason::TrustVerificationFailed`] rather than silently downgrading to a
//!   lower-priority store.

use oms_contracts::{
    CapabilitySpec, ExecutionContextScope, ModuleIdentity, PolicyEpoch, StoreTrustRootId,
    TargetTriple,
};
use oms_store_kernel::{
    CandidateOrigin, Digest256, GrantAdmissionRequest, HostGrant, ModuleCandidate,
    ProjectModuleState, ScopeDecision, ScopeDenyReason, StoreCapFlags, resolve_project_shadowing,
};
use serde::{Deserialize, Serialize};

use crate::{
    error::StoreError,
    fs_util::{now_unix_ms, now_unix_secs},
    grants::{HostGrantStore, capability_is_satisfied_by, execution_context_key},
    installer::{InstalledModule, StoreManager},
    trust::{SignedTargetEntry, TrustedStoreRoot, current_target_triple},
    tuf::{
        TufRemoteClient, TufRemoteStoreConfig, TufStateStore, artifact_digest_to_kernel,
        sha256_bytes_to_kernel_digest,
    },
};

const AUTO_PRIORITY_SENTINEL: u32 = u32::MAX;

/// Priority tier category of a configured store (`local`, `official`, `soup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreTier {
    /// Local pinned & Ed25519-signed store (`local`).
    Local,
    /// Official curated TUF remote repository (`official`).
    Official,
    /// Community / third-party ecosystem TUF remote repository (`soup`).
    Soup,
}

/// Concrete verification backend for a [`ConfiguredStore`].
#[derive(Debug, Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "public variant fields; boxing them would break callers that build or match them"
)]
pub enum ConfiguredStoreBackend {
    /// Local Ed25519-signed store directory (`store-index.json` + `store-index.sig`).
    LocalSigned(TrustedStoreRoot),
    /// Phase 2 HTTP(S) / offline TUF remote repository backed by [`TufStateStore`].
    RemoteTuf {
        config: TufRemoteStoreConfig,
        state_store: TufStateStore,
    },
    /// Pre-evaluated or static target catalog (supports deterministic multi-store policy tests,
    /// including `trust_verified: false` adversarial trust-failure simulations).
    StaticCatalog {
        trust_root_id: StoreTrustRootId,
        trust_verified: bool,
        targets: Vec<SignedTargetEntry>,
    },
}

/// Named store entry registered inside [`MultiStoreResolver`].
#[derive(Debug, Clone)]
pub struct ConfiguredStore {
    pub alias: String,
    pub tier: StoreTier,
    pub priority: u32,
    pub backend: ConfiguredStoreBackend,
}

impl ConfiguredStore {
    /// Construct an `official` tier TUF remote store entry.
    pub fn official_tuf(
        alias: impl Into<String>,
        config: TufRemoteStoreConfig,
        state_store: TufStateStore,
    ) -> Self {
        Self {
            alias: alias.into(),
            tier: StoreTier::Official,
            priority: AUTO_PRIORITY_SENTINEL,
            backend: ConfiguredStoreBackend::RemoteTuf {
                config,
                state_store,
            },
        }
    }

    /// Construct a `soup` (community / third-party) tier TUF remote store entry.
    pub fn soup_tuf(
        alias: impl Into<String>,
        config: TufRemoteStoreConfig,
        state_store: TufStateStore,
    ) -> Self {
        Self {
            alias: alias.into(),
            tier: StoreTier::Soup,
            priority: AUTO_PRIORITY_SENTINEL,
            backend: ConfiguredStoreBackend::RemoteTuf {
                config,
                state_store,
            },
        }
    }

    /// Construct a `local` tier Ed25519-signed store entry.
    pub fn local_signed(alias: impl Into<String>, root: TrustedStoreRoot) -> Self {
        Self {
            alias: alias.into(),
            tier: StoreTier::Local,
            priority: AUTO_PRIORITY_SENTINEL,
            backend: ConfiguredStoreBackend::LocalSigned(root),
        }
    }

    /// Construct a static / pre-evaluated store catalog entry.
    pub fn static_catalog(
        alias: impl Into<String>,
        tier: StoreTier,
        trust_root_id: StoreTrustRootId,
        trust_verified: bool,
        targets: Vec<SignedTargetEntry>,
    ) -> Self {
        Self {
            alias: alias.into(),
            tier,
            priority: AUTO_PRIORITY_SENTINEL,
            backend: ConfiguredStoreBackend::StaticCatalog {
                trust_root_id,
                trust_verified,
                targets,
            },
        }
    }

    /// Assign an explicit numeric priority (`0` = highest precedence).
    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }
}

/// Project-level shadowing directive and capability policy ceiling for a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectShadowingConfig {
    pub state: ProjectModuleState,
    pub pinned_store_alias: Option<String>,
    pub pinned_version: Option<String>,
    pub project_allowed_policy: StoreCapFlags,
    pub candidate_policy_caps: StoreCapFlags,
    pub allow_attenuated_fallback_on_disable: bool,
}

impl ProjectShadowingConfig {
    /// Project does not configure or override this module (`NotConfigured`).
    pub fn not_configured(project_allowed_policy: StoreCapFlags) -> Self {
        Self {
            state: ProjectModuleState::NotConfigured,
            pinned_store_alias: None,
            pinned_version: None,
            project_allowed_policy,
            candidate_policy_caps: project_allowed_policy,
            allow_attenuated_fallback_on_disable: false,
        }
    }

    /// Project declares an active module candidate (`Enabled`) that shadows user scope
    /// ONLY if it passes cryptographic trust + exact-context host grant + policy ceiling checks.
    pub fn enabled(project_allowed_policy: StoreCapFlags) -> Self {
        Self {
            state: ProjectModuleState::Enabled,
            pinned_store_alias: None,
            pinned_version: None,
            project_allowed_policy,
            candidate_policy_caps: project_allowed_policy,
            allow_attenuated_fallback_on_disable: false,
        }
    }

    /// Project explicitly disables this module (`Disabled`), fail-closed against silent
    /// fallback to privileged user-scope modules.
    pub fn disabled(project_allowed_policy: StoreCapFlags) -> Self {
        Self {
            state: ProjectModuleState::Disabled,
            pinned_store_alias: None,
            pinned_version: None,
            project_allowed_policy,
            candidate_policy_caps: StoreCapFlags::empty(),
            allow_attenuated_fallback_on_disable: false,
        }
    }

    /// Pin project candidate lookup to a specific configured store alias.
    pub fn with_pinned_store(mut self, alias: impl Into<String>) -> Self {
        self.pinned_store_alias = Some(alias.into());
        self
    }

    /// Pin project candidate lookup to a specific semantic version string.
    pub fn with_pinned_version(mut self, version: impl Into<String>) -> Self {
        self.pinned_version = Some(version.into());
        self
    }

    /// Set the candidate-specific capability ceiling (`ModuleCandidate::allowed_policy_caps`).
    pub fn with_candidate_policy_caps(mut self, caps: StoreCapFlags) -> Self {
        self.candidate_policy_caps = caps;
        self
    }

    /// Configure whether attenuated user-scope fallback (`requested_caps ⊆ project_allowed_policy`)
    /// is permitted when `state == ProjectModuleState::Disabled`. Even when `true`, any user
    /// module requesting capabilities outside `project_allowed_policy` is strictly denied with
    /// [`ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback`].
    pub fn with_allow_attenuated_fallback_on_disable(mut self, allow: bool) -> Self {
        self.allow_attenuated_fallback_on_disable = allow;
        self
    }
}

/// User-scope resolution preferences and capability ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserScopeConfig {
    pub pinned_store_alias: Option<String>,
    pub pinned_version: Option<String>,
    pub allowed_policy_caps: StoreCapFlags,
}

impl Default for UserScopeConfig {
    fn default() -> Self {
        Self {
            pinned_store_alias: None,
            pinned_version: None,
            allowed_policy_caps: StoreCapFlags::all(),
        }
    }
}

impl UserScopeConfig {
    pub fn new(allowed_policy_caps: StoreCapFlags) -> Self {
        Self {
            pinned_store_alias: None,
            pinned_version: None,
            allowed_policy_caps,
        }
    }

    pub fn with_pinned_store(mut self, alias: impl Into<String>) -> Self {
        self.pinned_store_alias = Some(alias.into());
        self
    }

    pub fn with_pinned_version(mut self, version: impl Into<String>) -> Self {
        self.pinned_version = Some(version.into());
        self
    }
}

/// Admitted multi-store resolution result produced when `oms_store_kernel::resolve_project_shadowing`
/// returns [`ScopeDecision::Admitted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiStoreResolution {
    pub store_alias: String,
    pub store_tier: StoreTier,
    pub origin: CandidateOrigin,
    pub target: SignedTargetEntry,
    pub effective_caps: StoreCapFlags,
    pub decision: ScopeDecision,
}

// ============================================================================
// Capability & Context Projections into `oms-store-kernel`
// ============================================================================

/// Map a single [`CapabilitySpec`] onto the 9-bit [`oms_store_kernel::StoreCapFlags`] lattice.
pub fn store_cap_flags_from_spec(spec: &CapabilitySpec) -> StoreCapFlags {
    let mut flags = StoreCapFlags::empty();
    match spec {
        CapabilitySpec::FsRead { .. } => flags.fs_read = true,
        CapabilitySpec::FsWrite { .. } => flags.fs_write = true,
        CapabilitySpec::ProcessSpawn { allow_network, .. } => {
            flags.process_spawn = true;
            if *allow_network {
                flags.network_connect = true;
            }
        }
        CapabilitySpec::NetworkConnect { .. } => flags.network_connect = true,
        CapabilitySpec::SecretUse { .. } => flags.secret_use = true,
        CapabilitySpec::SessionRead { .. } => flags.session_read = true,
        CapabilitySpec::SessionAppend { .. } => flags.session_append = true,
        CapabilitySpec::ArtifactRead { .. } => flags.artifact_read = true,
        CapabilitySpec::Delegate { delegatable, .. } => {
            flags.delegate = true;
            let nested = store_cap_flags_from_specs(delegatable);
            flags = union_store_cap_flags(flags, nested);
        }
    }
    flags
}

/// Map a slice of [`CapabilitySpec`]s onto [`oms_store_kernel::StoreCapFlags`].
pub fn store_cap_flags_from_specs(specs: &[CapabilitySpec]) -> StoreCapFlags {
    let mut acc = StoreCapFlags::empty();
    for spec in specs {
        acc = union_store_cap_flags(acc, store_cap_flags_from_spec(spec));
    }
    acc
}

fn union_store_cap_flags(left: StoreCapFlags, right: StoreCapFlags) -> StoreCapFlags {
    StoreCapFlags::from_bitmask(left.to_bitmask() | right.to_bitmask())
}

/// Deterministically hash an [`ExecutionContextScope`] into a [`Digest256`].
pub fn context_to_kernel_digest(context: &ExecutionContextScope) -> Digest256 {
    let key = execution_context_key(context);
    sha256_bytes_to_kernel_digest(key.as_bytes())
}

fn module_identity_discriminator_digest(identity: &ModuleIdentity) -> Digest256 {
    let composite = format!(
        "{}\0{}\0{}\0{:?}",
        identity.module_id.as_str(),
        identity.version,
        identity.target_triple.as_str(),
        identity.transport,
    );
    sha256_bytes_to_kernel_digest(composite.as_bytes())
}

/// Build a Verus-verified [`GrantAdmissionRequest`] binding the exact cryptographic
/// [`ModuleIdentity`], `active_context`, `policy_epoch`, and requested capabilities.
pub fn build_kernel_grant_request(
    identity: &ModuleIdentity,
    active_context: &ExecutionContextScope,
    policy_epoch: PolicyEpoch,
    requested_caps: &[CapabilitySpec],
) -> Result<GrantAdmissionRequest, StoreError> {
    Ok(GrantAdmissionRequest {
        store_trust_root_id: sha256_bytes_to_kernel_digest(
            identity.store_trust_root_id.as_str().as_bytes(),
        ),
        publisher_id: sha256_bytes_to_kernel_digest(identity.publisher_id.as_str().as_bytes()),
        module_id: module_identity_discriminator_digest(identity),
        artifact_digest: artifact_digest_to_kernel(&identity.artifact_digest)?,
        execution_context_id: context_to_kernel_digest(active_context),
        policy_epoch: policy_epoch.as_u64(),
        requested_caps: store_cap_flags_from_specs(requested_caps),
    })
}

/// Project all persisted [`HostGrantStore`] records into [`oms_store_kernel::HostGrant`]
/// entries for `oms_store_kernel::resolve_project_shadowing`, preserving both coarse
/// 9-permission [`StoreCapFlags`] and fine-grained [`CapabilitySpec`] handle/subpath/expiry rules.
pub fn project_host_grants_for_candidate(
    grant_store: &HostGrantStore,
    requested_caps: &[CapabilitySpec],
) -> Result<Vec<HostGrant>, StoreError> {
    let records = grant_store.list_all_grants()?;
    let now_ms = now_unix_ms();
    let mut out = Vec::with_capacity(records.len());

    for rec in records {
        let expired = rec.expires_at_unix_ms.is_some_and(|exp| now_ms >= exp);
        let revoked = rec.revoked_at_unix_secs.is_some() || expired;

        // Enforce fine-grained resource handle / subpath / byte-limit containment:
        // if a grant has matching coarse permission kind (e.g. `FsRead`) on a DIFFERENT root
        // handle, mask out the unsatisfied permission bit so `oms-store-kernel` denies with
        // `InsufficientCapabilities`.
        let all_fine_grained_satisfied = requested_caps
            .iter()
            .all(|req| capability_is_satisfied_by(req, &rec.capabilities));

        let granted_caps = if all_fine_grained_satisfied {
            store_cap_flags_from_specs(&rec.capabilities)
        } else {
            let mut satisfied_specs = Vec::new();
            for req in requested_caps {
                if capability_is_satisfied_by(req, &rec.capabilities) {
                    satisfied_specs.push(req.clone());
                }
            }
            store_cap_flags_from_specs(&satisfied_specs)
        };

        out.push(HostGrant {
            store_trust_root_id: sha256_bytes_to_kernel_digest(
                rec.identity.store_trust_root_id.as_str().as_bytes(),
            ),
            publisher_id: sha256_bytes_to_kernel_digest(
                rec.identity.publisher_id.as_str().as_bytes(),
            ),
            module_id: module_identity_discriminator_digest(&rec.identity),
            artifact_digest: artifact_digest_to_kernel(&rec.identity.artifact_digest)?,
            execution_context_id: context_to_kernel_digest(&rec.execution_context_scope),
            policy_epoch: rec.policy_epoch.as_u64(),
            granted_caps,
            revoked,
        });
    }

    Ok(out)
}

// ============================================================================
// Multi-Store Priority & Project Shadowing Resolver (`MultiStoreResolver`)
// ============================================================================

/// Multi-store priority and project shadowing resolver wrapping
/// `oms_store_kernel::resolve_project_shadowing` across `official`, `soup`, and `local` stores.
#[derive(Debug, Clone)]
pub struct MultiStoreResolver {
    grant_store: HostGrantStore,
    stores: Vec<ConfiguredStore>,
    next_auto_priority: u32,
}

impl MultiStoreResolver {
    /// Create a new [`MultiStoreResolver`] backed by `grant_store`.
    pub fn new(grant_store: HostGrantStore) -> Self {
        Self {
            grant_store,
            stores: Vec::new(),
            next_auto_priority: 0,
        }
    }

    /// Register a [`ConfiguredStore`]. Stores without an explicit `.with_priority(...)`
    /// receive deterministic priority in registration order (`0, 1, 2, ...`).
    pub fn add_store(&mut self, mut store: ConfiguredStore) -> &mut Self {
        if store.priority == AUTO_PRIORITY_SENTINEL {
            store.priority = self.next_auto_priority;
            self.next_auto_priority = self.next_auto_priority.saturating_add(1);
        }
        self.stores.retain(|existing| existing.alias != store.alias);
        self.stores.push(store);
        self.stores.sort_by_key(|entry| entry.priority);
        self
    }

    /// Builder-style store registration.
    pub fn with_store(mut self, store: ConfiguredStore) -> Self {
        self.add_store(store);
        self
    }

    /// Configured stores ordered from highest priority to lowest priority.
    pub fn stores(&self) -> &[ConfiguredStore] {
        &self.stores
    }

    /// Backing context-bound [`HostGrantStore`].
    pub fn grant_store(&self) -> &HostGrantStore {
        &self.grant_store
    }

    /// Evaluate multi-store lookup and Verus-verified project shadowing at current wall-clock time.
    pub async fn evaluate_module(
        &self,
        module_id: &str,
        active_context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        project_cfg: &ProjectShadowingConfig,
        user_cfg: &UserScopeConfig,
    ) -> Result<(ScopeDecision, Option<MultiStoreResolution>), StoreError> {
        self.evaluate_module_at(
            module_id,
            active_context,
            policy_epoch,
            project_cfg,
            user_cfg,
            now_unix_secs(),
        )
        .await
    }

    /// Evaluate multi-store lookup and Verus-verified project shadowing at an explicit
    /// `now_unix_secs` timestamp.
    pub async fn evaluate_module_at(
        &self,
        module_id: &str,
        active_context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        project_cfg: &ProjectShadowingConfig,
        user_cfg: &UserScopeConfig,
        now_unix_secs: u64,
    ) -> Result<(ScopeDecision, Option<MultiStoreResolution>), StoreError> {
        let host_target = current_target_triple();
        let active_context_id = context_to_kernel_digest(active_context);

        let project_lookup = match project_cfg.state {
            ProjectModuleState::Enabled => {
                self.lookup_candidate(
                    module_id,
                    project_cfg.pinned_store_alias.as_deref(),
                    project_cfg.pinned_version.as_deref(),
                    &host_target,
                    active_context,
                    policy_epoch,
                    project_cfg.candidate_policy_caps,
                    now_unix_secs,
                )
                .await?
            }
            ProjectModuleState::Disabled | ProjectModuleState::NotConfigured => None,
        };

        let user_lookup = self
            .lookup_candidate(
                module_id,
                user_cfg.pinned_store_alias.as_deref(),
                user_cfg.pinned_version.as_deref(),
                &host_target,
                active_context,
                policy_epoch,
                user_cfg.allowed_policy_caps,
                now_unix_secs,
            )
            .await?;

        let project_grants = match &project_lookup {
            Some(found) => match &found.target {
                Some(target) => project_host_grants_for_candidate(
                    &self.grant_store,
                    &target.requested_capabilities,
                )?,
                None => Vec::new(),
            },
            None => Vec::new(),
        };

        let user_grants = match &user_lookup {
            Some(found) => match &found.target {
                Some(target) => project_host_grants_for_candidate(
                    &self.grant_store,
                    &target.requested_capabilities,
                )?,
                None => Vec::new(),
            },
            None => Vec::new(),
        };

        let project_kernel_candidate = project_lookup
            .as_ref()
            .map(|candidate| candidate.kernel_candidate);
        let user_kernel_candidate = user_lookup
            .as_ref()
            .map(|candidate| candidate.kernel_candidate);

        // Authoritative Verus-verified project shadowing & non-escalation check!
        let decision = resolve_project_shadowing(
            active_context_id,
            project_cfg.state,
            project_kernel_candidate,
            &project_grants,
            project_cfg.project_allowed_policy,
            user_kernel_candidate,
            &user_grants,
            project_cfg.allow_attenuated_fallback_on_disable,
        );

        let resolution = match decision {
            ScopeDecision::Admitted {
                source: CandidateOrigin::ProjectScope,
                effective_caps,
                ..
            } => {
                let found = project_lookup.ok_or_else(|| {
                    StoreError::TufMetadataInvalid(
                        "kernel admitted ProjectScope without project lookup".to_owned(),
                    )
                })?;
                let target = found.target.ok_or_else(|| {
                    StoreError::TufMetadataInvalid(
                        "kernel admitted ProjectScope without verified target".to_owned(),
                    )
                })?;
                Some(MultiStoreResolution {
                    store_alias: found.store_alias,
                    store_tier: found.store_tier,
                    origin: CandidateOrigin::ProjectScope,
                    target,
                    effective_caps,
                    decision,
                })
            }
            ScopeDecision::Admitted {
                source: CandidateOrigin::UserScope,
                effective_caps,
                ..
            } => {
                let found = user_lookup.ok_or_else(|| {
                    StoreError::TufMetadataInvalid(
                        "kernel admitted UserScope without user lookup".to_owned(),
                    )
                })?;
                let target = found.target.ok_or_else(|| {
                    StoreError::TufMetadataInvalid(
                        "kernel admitted UserScope without verified target".to_owned(),
                    )
                })?;
                Some(MultiStoreResolution {
                    store_alias: found.store_alias,
                    store_tier: found.store_tier,
                    origin: CandidateOrigin::UserScope,
                    target,
                    effective_caps,
                    decision,
                })
            }
            ScopeDecision::Denied { .. } => None,
        };

        Ok((decision, resolution))
    }

    /// Resolve an admitted module candidate across configured stores or fail closed with
    /// [`StoreError::ShadowingDenied`].
    pub async fn resolve_module(
        &self,
        module_id: &str,
        active_context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        project_cfg: &ProjectShadowingConfig,
        user_cfg: &UserScopeConfig,
    ) -> Result<MultiStoreResolution, StoreError> {
        self.resolve_module_at(
            module_id,
            active_context,
            policy_epoch,
            project_cfg,
            user_cfg,
            now_unix_secs(),
        )
        .await
    }

    /// Resolve an admitted module candidate across configured stores at `now_unix_secs`
    /// or fail closed with [`StoreError::ShadowingDenied`].
    pub async fn resolve_module_at(
        &self,
        module_id: &str,
        active_context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        project_cfg: &ProjectShadowingConfig,
        user_cfg: &UserScopeConfig,
        now_unix_secs: u64,
    ) -> Result<MultiStoreResolution, StoreError> {
        let (decision, resolution) = self
            .evaluate_module_at(
                module_id,
                active_context,
                policy_epoch,
                project_cfg,
                user_cfg,
                now_unix_secs,
            )
            .await?;

        match (decision, resolution) {
            (ScopeDecision::Admitted { .. }, Some(res)) => Ok(res),
            (ScopeDecision::Denied { reason }, _) => Err(StoreError::ShadowingDenied {
                module_id: module_id.to_owned(),
                reason,
                detail: format!(
                    "multi-store shadowing resolution denied in context '{}'",
                    execution_context_key(active_context)
                ),
            }),
            _ => Err(StoreError::ShadowingDenied {
                module_id: module_id.to_owned(),
                reason: ScopeDenyReason::NoEligibleCandidate,
                detail: "no eligible verified candidate resolved".to_owned(),
            }),
        }
    }

    /// Resolve a module via `oms_store_kernel::resolve_project_shadowing` and immediately
    /// install & activate the admitted target through `store_manager`.
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature that other crates may call"
    )]
    pub async fn install_resolved_module_at(
        &self,
        store_manager: &StoreManager,
        module_id: &str,
        active_context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        project_cfg: &ProjectShadowingConfig,
        user_cfg: &UserScopeConfig,
        now_unix_secs: u64,
    ) -> Result<(MultiStoreResolution, InstalledModule), StoreError> {
        let resolved = self
            .resolve_module_at(
                module_id,
                active_context,
                policy_epoch,
                project_cfg,
                user_cfg,
                now_unix_secs,
            )
            .await?;

        let store = self
            .stores
            .iter()
            .find(|entry| entry.alias == resolved.store_alias)
            .ok_or_else(|| {
                StoreError::TufMetadataInvalid(format!(
                    "resolved store alias '{}' missing from resolver",
                    resolved.store_alias
                ))
            })?;

        let version_str = resolved.target.version.to_string();
        let installed = match &store.backend {
            ConfiguredStoreBackend::LocalSigned(root) => {
                store_manager
                    .install_from_local_store(
                        root,
                        module_id,
                        Some(&version_str),
                        active_context,
                        policy_epoch,
                        false,
                    )
                    .await?
            }
            ConfiguredStoreBackend::RemoteTuf {
                config,
                state_store,
            } => {
                store_manager
                    .install_from_tuf_remote_at(
                        config,
                        state_store,
                        module_id,
                        Some(&version_str),
                        active_context,
                        policy_epoch,
                        false,
                        now_unix_secs,
                    )
                    .await?
            }
            ConfiguredStoreBackend::StaticCatalog { .. } => {
                return Err(StoreError::TufMetadataInvalid(
                    "StaticCatalog backend is resolution-only and has no artifact backing store"
                        .to_owned(),
                ));
            }
        };

        Ok((resolved, installed))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "private lookup whose separate inputs keep project and user scope policy explicit"
    )]
    async fn lookup_candidate(
        &self,
        module_id: &str,
        pinned_store_alias: Option<&str>,
        pinned_version: Option<&str>,
        host_target: &TargetTriple,
        active_context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        allowed_policy_caps: StoreCapFlags,
        now_unix_secs: u64,
    ) -> Result<Option<LookupCandidate>, StoreError> {
        for store in &self.stores {
            if let Some(wanted_alias) = pinned_store_alias {
                if store.alias != wanted_alias {
                    continue;
                }
            }

            match &store.backend {
                ConfiguredStoreBackend::LocalSigned(root) => match root.load_verified_index() {
                    Ok(verified) => {
                        match verified
                            .index
                            .resolve_target(module_id, pinned_version, host_target)
                        {
                            Ok(target) => {
                                let req = build_kernel_grant_request(
                                    &target.module_identity(),
                                    active_context,
                                    policy_epoch,
                                    &target.requested_capabilities,
                                )?;
                                return Ok(Some(LookupCandidate {
                                    store_alias: store.alias.clone(),
                                    store_tier: store.tier,
                                    target: Some(target.clone()),
                                    kernel_candidate: ModuleCandidate {
                                        trust_verified: true,
                                        request: req,
                                        allowed_policy_caps,
                                    },
                                }));
                            }
                            Err(StoreError::TargetNotFound { .. }) => {}
                            Err(other) => return Err(other),
                        }
                    }
                    Err(
                        StoreError::InvalidSignature { .. }
                        | StoreError::DigestMismatch { .. }
                        | StoreError::InvalidStoreIndex(_),
                    ) => {
                        // Fail-closed: tampered higher-priority store surfaces TrustVerificationFailed
                        // rather than silently downgrading to a lower-priority store.
                        return Ok(Some(untrusted_failure_candidate(
                            &store.alias,
                            store.tier,
                            &root.trust_root_id,
                            active_context,
                            policy_epoch,
                            allowed_policy_caps,
                        )));
                    }
                    Err(other) => return Err(other),
                },
                ConfiguredStoreBackend::RemoteTuf {
                    config,
                    state_store,
                } => {
                    let client = TufRemoteClient::new(config.clone(), state_store.clone())?;
                    match client.sync_verified_targets_at(now_unix_secs).await {
                        Ok(catalog) => {
                            match catalog.targets.signed.resolve_target(
                                module_id,
                                pinned_version,
                                host_target,
                            ) {
                                Ok(target) => {
                                    let req = build_kernel_grant_request(
                                        &target.module_identity(),
                                        active_context,
                                        policy_epoch,
                                        &target.requested_capabilities,
                                    )?;
                                    return Ok(Some(LookupCandidate {
                                        store_alias: store.alias.clone(),
                                        store_tier: store.tier,
                                        target: Some(target.clone()),
                                        kernel_candidate: ModuleCandidate {
                                            trust_verified: true,
                                            request: req,
                                            allowed_policy_caps,
                                        },
                                    }));
                                }
                                Err(StoreError::TargetNotFound { .. }) => {}
                                Err(other) => return Err(other),
                            }
                        }
                        Err(
                            StoreError::StoreKernel(_)
                            | StoreError::InvalidSignature { .. }
                            | StoreError::DigestMismatch { .. }
                            | StoreError::TufMetadataInvalid(_),
                        ) => {
                            return Ok(Some(untrusted_failure_candidate(
                                &store.alias,
                                store.tier,
                                &config.trust_root_id,
                                active_context,
                                policy_epoch,
                                allowed_policy_caps,
                            )));
                        }
                        Err(other) => return Err(other),
                    }
                }
                ConfiguredStoreBackend::StaticCatalog {
                    trust_root_id,
                    trust_verified,
                    targets,
                } => {
                    let requested_ver = match pinned_version {
                        Some(version) => {
                            Some(semver::Version::parse(version).map_err(|error| {
                                StoreError::TufMetadataInvalid(format!(
                                    "invalid pinned version '{version}': {error}"
                                ))
                            })?)
                        }
                        None => None,
                    };
                    let mut matching: Vec<&SignedTargetEntry> = targets
                        .iter()
                        .filter(|target| {
                            target.module_id.as_str() == module_id
                                && &target.target_triple == host_target
                                && requested_ver
                                    .as_ref()
                                    .is_none_or(|wanted| &target.version == wanted)
                        })
                        .collect();
                    matching.sort_by(|left, right| left.version.cmp(&right.version));

                    if let Some(target) = matching.pop() {
                        let req = build_kernel_grant_request(
                            &target.module_identity(),
                            active_context,
                            policy_epoch,
                            &target.requested_capabilities,
                        )?;
                        return Ok(Some(LookupCandidate {
                            store_alias: store.alias.clone(),
                            store_tier: store.tier,
                            target: Some(target.clone()),
                            kernel_candidate: ModuleCandidate {
                                trust_verified: *trust_verified,
                                request: req,
                                allowed_policy_caps,
                            },
                        }));
                    } else if !trust_verified {
                        return Ok(Some(untrusted_failure_candidate(
                            &store.alias,
                            store.tier,
                            trust_root_id,
                            active_context,
                            policy_epoch,
                            allowed_policy_caps,
                        )));
                    }
                }
            }
        }

        Ok(None)
    }
}

struct LookupCandidate {
    store_alias: String,
    store_tier: StoreTier,
    target: Option<SignedTargetEntry>,
    kernel_candidate: ModuleCandidate,
}

fn untrusted_failure_candidate(
    store_alias: &str,
    store_tier: StoreTier,
    trust_root_id: &StoreTrustRootId,
    active_context: &ExecutionContextScope,
    policy_epoch: PolicyEpoch,
    allowed_policy_caps: StoreCapFlags,
) -> LookupCandidate {
    LookupCandidate {
        store_alias: store_alias.to_owned(),
        store_tier,
        target: None,
        kernel_candidate: ModuleCandidate {
            trust_verified: false,
            request: GrantAdmissionRequest {
                store_trust_root_id: sha256_bytes_to_kernel_digest(
                    trust_root_id.as_str().as_bytes(),
                ),
                publisher_id: Digest256::zero(),
                module_id: Digest256::zero(),
                artifact_digest: Digest256::zero(),
                execution_context_id: context_to_kernel_digest(active_context),
                policy_epoch: policy_epoch.as_u64(),
                requested_caps: StoreCapFlags::empty(),
            },
            allowed_policy_caps,
        },
    }
}
