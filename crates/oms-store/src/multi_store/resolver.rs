//! Looks a module up in the configured stores and lets the kernel decide which one is admitted.

use oms_contracts::{ExecutionContextScope, PolicyEpoch, StoreTrustRootId, TargetTriple};
use oms_store_kernel::{
    CandidateOrigin, Digest256, GrantAdmissionRequest, ModuleCandidate, ProjectModuleState,
    ScopeDecision, ScopeDenyReason, StoreCapFlags, resolve_project_shadowing,
};

use super::{
    configured_store::{
        AUTO_PRIORITY_SENTINEL, ConfiguredStore, ConfiguredStoreBackend, StoreTier,
    },
    kernel_projection::{
        build_kernel_grant_request, context_to_kernel_digest, project_host_grants_for_candidate,
    },
    scope_config::{ProjectShadowingConfig, UserScopeConfig},
};
use crate::{
    clock::now_unix_secs,
    error::StoreError,
    grants::{HostGrantStore, execution_context_key},
    installer::{InstalledModule, StoreManager},
    trust::{SignedTargetEntry, current_target_triple, newest_target_for},
    tuf::{TufRemoteClient, sha256_bytes_to_kernel_digest},
};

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
                    let newest =
                        newest_target_for(targets, module_id, requested_ver.as_ref(), host_target);
                    if let Some(target) = newest {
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
