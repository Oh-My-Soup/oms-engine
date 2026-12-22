//! What a project and the user allow for a module.

use oms_store_kernel::{ProjectModuleState, StoreCapFlags};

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
    ///
    /// [`ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback`]: oms_store_kernel::ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback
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
