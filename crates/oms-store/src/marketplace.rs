//! Phase 3 Legacy `oh-my-soup` & Claude Code Marketplace Quarantine Adapter
//! (RFC-0001 v5 §4.3, §5.2, §7 Phase 3, R18, R20–R22, B5).
//!
//! # Zero-Ambient-Authority Quarantine Guarantees
//! - **Never `TrustedStatic`**: Legacy plugins (`oms-plugin.json`, `package.json` `"oms"`,
//!   `.claude-plugin/plugin.json`, `marketplace.json`, `registry.json`) are strictly untrusted
//!   and NEVER receive [`TrustClass::TrustedStatic`] or [`TrustClass::PrivilegedService`]. Any
//!   manifest attempting `trust_class = "trusted_static"` (or injecting `grants` / `trust_roots`)
//!   is rejected fail-closed.
//! - **Default-Deny Capability Synthesis**:
//!   - Purely declarative assets (`skills/**/SKILL.md`, `commands/*.md`, `rules/*.{md,mdc}`,
//!     `prompts/*.md`) convert into a confined/declarative OMS v2 package
//!     (`TrustClass::ConfinedComponent`, `ModuleTransport::WasmComponent`) with
//!     `required_capabilities = []`.
//!   - Declared `.mcp.json` / `mcp.json` / inline `mcpServers` entries are never auto-spawned or
//!     auto-connected; stdio servers map to explicit [`CapabilitySpec::ProcessSpawn`] and remote
//!     HTTPS/WSS/loopback-HTTP servers map to explicit [`CapabilitySpec::NetworkConnect`]
//!     (`RedirectPolicy::DenyAll`), remaining denied until explicitly granted in [`HostGrantStore`]
//!     for the exact execution context.
//! - **Strict Placeholder & Lexical Containment**: `${CLAUDE_PLUGIN_ROOT}` and
//!   `${OMS_PLUGIN_ROOT}` substitutions are validated through `oms-store-kernel`'s Verus-verified
//!   `validate_relative_components`, rejecting `..` traversal, absolute escapes, symlinks
//!   (enforced by [`ConfinedRoot`]), dangerous env overrides, and shell
//!   metacharacter injection.
//!
//! [`TrustClass::TrustedStatic`]: oms_contracts::TrustClass::TrustedStatic
//! [`TrustClass::PrivilegedService`]: oms_contracts::TrustClass::PrivilegedService
//! [`CapabilitySpec::ProcessSpawn`]: oms_contracts::CapabilitySpec::ProcessSpawn
//! [`CapabilitySpec::NetworkConnect`]: oms_contracts::CapabilitySpec::NetworkConnect
//! [`HostGrantStore`]: crate::grants::HostGrantStore
//! [`ConfinedRoot`]: oms_platform_fs_safe::ConfinedRoot

mod assets;
mod confined_files;
mod identifiers;
mod import;
mod mcp_servers;
mod plugin_manifest;
mod plugin_root;
mod privilege_scan;
mod quarantine;
mod registry;

pub use import::{
    import_legacy_marketplace_plugin, import_legacy_marketplace_plugin_tar_gz,
    import_legacy_marketplace_plugin_with_options, package_quarantined_plugin_to_store,
};
pub use quarantine::{
    LegacyPluginFormat, QuarantinedAssetFile, QuarantinedBundleDocument,
    QuarantinedMarketplacePackage, QuarantinedMcpServer, QuarantinedMcpTransport,
};
pub(crate) use quarantine::{QUARANTINE_BUNDLE_ENTRYPOINT, QUARANTINE_BUNDLE_FEATURE};
pub use registry::{
    MarketplaceRegistryPluginEntry, ParsedMarketplaceRegistry, parse_marketplace_registry_index,
};
