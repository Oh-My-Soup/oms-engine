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
//!
//! [`HostGrantStore`]: crate::grants::HostGrantStore
//! [`ProjectModuleState::Disabled`]: oms_store_kernel::ProjectModuleState::Disabled
//! [`ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback`]: oms_store_kernel::ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback
//! [`ScopeDenyReason::TrustVerificationFailed`]: oms_store_kernel::ScopeDenyReason::TrustVerificationFailed

mod configured_store;
mod kernel_projection;
mod resolver;
mod scope_config;

pub use configured_store::{ConfiguredStore, ConfiguredStoreBackend, StoreTier};
pub use kernel_projection::{
    build_kernel_grant_request, context_to_kernel_digest, project_host_grants_for_candidate,
    store_cap_flags_from_spec, store_cap_flags_from_specs,
};
pub use resolver::{MultiStoreResolution, MultiStoreResolver};
pub use scope_config::{ProjectShadowingConfig, UserScopeConfig};
