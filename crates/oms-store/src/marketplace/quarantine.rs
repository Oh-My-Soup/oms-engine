//! The result of an import: quarantined assets, MCP servers and the bundle document.

use std::collections::BTreeMap;

use oms_contracts::{CapabilitySpec, ContentDigest, ModuleManifest, TrustClass};
use serde::{Deserialize, Serialize};

use crate::trust::PackagedModuleArtifact;

/// Entrypoint path inside every quarantined legacy marketplace OMS v2 `.tar.gz` package.
pub(crate) const QUARANTINE_BUNDLE_ENTRYPOINT: &str = "assets/quarantine-bundle.json";

/// Negotiated tool interface feature marking a quarantined legacy marketplace bundle.
pub(crate) const QUARANTINE_BUNDLE_FEATURE: &str = "quarantined-legacy-marketplace";

/// Detected legacy marketplace or plugin package format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyPluginFormat {
    /// Legacy `oh-my-soup` plugin (`oms-plugin.json`, `.oms-plugin/plugin.json`, or `package.json` `"oms"`).
    OhMySoupPlugin,
    /// Legacy Claude Code plugin (`.claude-plugin/plugin.json` or `.claude-plugin/marketplace.json`).
    ClaudeCodePlugin,
    /// Legacy marketplace catalog / registry index (`registry.json` + plugin manifests).
    MarketplaceRegistryIndex,
}

/// Sanitized declarative text asset (`SKILL.md`, `commands/*.md`, `rules/*.md`, `prompts/*.md`)
/// packaged inside a [`QuarantinedMarketplacePackage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedAssetFile {
    pub name: String,
    pub original_rel_path: String,
    pub quarantined_rel_path: String,
    pub content: String,
    pub content_sha256: ContentDigest,
}

/// Transport category of a quarantined legacy MCP server declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantinedMcpTransport {
    Stdio,
    Https,
    HttpLoopback,
    Wss,
}

/// Sanitized MCP server descriptor extracted from `.mcp.json` / `mcp.json` / `mcpServers`
/// and bound to an explicit default-deny OMS v2 [`CapabilitySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedMcpServer {
    pub name: String,
    pub transport: QuarantinedMcpTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    pub required_capability: CapabilitySpec,
}

/// Deterministic JSON inventory written to `assets/quarantine-bundle.json` inside the
/// converted OMS v2 `.tar.gz` artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedBundleDocument {
    pub schema_version: u32,
    pub source_format: LegacyPluginFormat,
    pub legacy_plugin_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marketplace_name: Option<String>,
    pub module_id: String,
    pub publisher_id: String,
    pub version: semver::Version,
    pub trust_class: TrustClass,
    pub skills: Vec<QuarantinedAssetFile>,
    pub commands: Vec<QuarantinedAssetFile>,
    pub rules: Vec<QuarantinedAssetFile>,
    pub prompts: Vec<QuarantinedAssetFile>,
    pub mcp_servers: Vec<QuarantinedMcpServer>,
    pub bundled_helper_files: Vec<String>,
}

/// Quarantined OMS v2 package converted from a legacy `oh-my-soup` or Claude Code plugin.
///
/// Guaranteed NEVER to carry [`TrustClass::TrustedStatic`] or [`TrustClass::PrivilegedService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedMarketplacePackage {
    pub source_format: LegacyPluginFormat,
    pub legacy_plugin_name: String,
    pub marketplace_name: Option<String>,
    pub manifest: ModuleManifest,
    pub required_capabilities: Vec<CapabilitySpec>,
    pub skills: Vec<QuarantinedAssetFile>,
    pub commands: Vec<QuarantinedAssetFile>,
    pub rules: Vec<QuarantinedAssetFile>,
    pub prompts: Vec<QuarantinedAssetFile>,
    pub mcp_servers: Vec<QuarantinedMcpServer>,
    pub bundle_document: QuarantinedBundleDocument,
    pub packaged_artifact: PackagedModuleArtifact,
}
