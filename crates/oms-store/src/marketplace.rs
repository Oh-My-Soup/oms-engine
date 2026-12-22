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
//!   [`validate_relative_path_with_kernel`], rejecting `..` traversal, absolute escapes, symlinks
//!   (enforced via `openat2`-backed [`ConfinedRoot`]), dangerous env overrides, and shell
//!   metacharacter injection.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_contracts::{
    CapabilitySpec, ContentDigest, ContractSlot, InterfaceDeclaration, MANIFEST_SCHEMA_VERSION,
    ModuleId, ModuleManifest, ModuleTransport, NetworkProtocol, PublisherId, RedirectPolicy,
    RelativeResourcePath, ResourceHandleId, StoreTrustRootId, TrustClass,
};
use oms_platform_fs_safe::{ConfinedRoot, EntryKind, ExtractLimits, extract_tar_gz_confined};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    error::StoreError,
    installer::StagingGuard,
    trust::{
        PackagedModuleArtifact, STORE_INDEX_FILENAME, STORE_INDEX_SIG_FILENAME, SignedTargetEntry,
        StoreKeypair, TrustedStoreRoot, current_target_triple, package_module_tar_gz,
        sign_local_store, write_packaged_artifact_to_store,
    },
    tuf::{validate_archive_with_kernel, validate_relative_path_with_kernel},
};

const CLAUDE_ROOT_PLACEHOLDER: &str = "${CLAUDE_PLUGIN_ROOT}";
const OMS_ROOT_PLACEHOLDER: &str = "${OMS_PLUGIN_ROOT}";

/// Entrypoint path inside every quarantined legacy marketplace OMS v2 `.tar.gz` package.
pub const QUARANTINE_BUNDLE_ENTRYPOINT: &str = "assets/quarantine-bundle.json";

/// Maximum accepted size of any legacy JSON manifest or markdown asset (4 MiB).
const MAX_LEGACY_TEXT_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted size of a bundled helper file inside a legacy plugin (32 MiB).
const MAX_LEGACY_BUNDLED_FILE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum directory entries scanned per directory inside a legacy plugin root.
const MAX_LEGACY_DIR_ENTRIES: usize = 4096;

/// Dangerous dynamic-linker / runtime-loader / proxy / shell-startup environment variable names
/// forbidden in quarantined MCP `env`.
const FORBIDDEN_MCP_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PATH",
    "IFS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
    "JAVA_TOOL_OPTIONS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "ZDOTDIR",
    "GCONV_PATH",
];

/// Forbidden authority-spoofing keys inside untrusted legacy JSON manifests.
const FORBIDDEN_LEGACY_AUTHORITY_KEYS: &[&str] = &[
    "grants",
    "grant",
    "capability_grants",
    "granted_capabilities",
    "approved_capabilities",
    "approved_grants",
    "host_grants",
    "trust_roots",
    "trusted_roots",
    "auto_approve",
    "allow_untrusted",
    "skip_verification",
];

static ARCHIVE_IMPORT_SEQ: AtomicU64 = AtomicU64::new(1);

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

/// Validated plugin entry inside a legacy marketplace `registry.json` / `marketplace.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketplaceRegistryPluginEntry {
    pub name: String,
    /// Validated relative subdirectory path inside the marketplace root (`""` for root `./`).
    pub source_rel_dir: String,
    pub version: Option<semver::Version>,
    pub description: Option<String>,
    pub publisher: Option<String>,
}

/// Parsed and lexically validated legacy marketplace `registry.json` / `marketplace.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMarketplaceRegistry {
    pub registry_name: String,
    pub owner_name: Option<String>,
    pub description: Option<String>,
    pub plugins: Vec<MarketplaceRegistryPluginEntry>,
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

/// Parse and validate a legacy marketplace `registry.json` (or `marketplace.json`) inside
/// `registry_dir` via `openat2`-confined reads.
pub fn parse_marketplace_registry_index(
    registry_dir: &Path,
) -> Result<ParsedMarketplaceRegistry, StoreError> {
    let confined = ConfinedRoot::open(registry_dir)?;
    audit_confined_tree_no_symlinks(&confined, "<marketplace-registry>")?;

    let (reg_rel_path, raw_bytes) = find_first_existing_file(
        &confined,
        &[
            "registry.json",
            ".oms-plugin/marketplace.json",
            ".claude-plugin/marketplace.json",
            "marketplace.json",
        ],
    )?
    .ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!(
            "no registry.json or marketplace.json found in '{}'",
            registry_dir.display()
        ))
    })?;

    parse_marketplace_registry_bytes(&raw_bytes, &reg_rel_path)
}

/// Import and quarantine a legacy `oh-my-soup` plugin, Claude Code plugin, or single-plugin
/// marketplace `registry.json` directory into a deterministic, zero-ambient-authority OMS v2
/// [`QuarantinedMarketplacePackage`].
pub fn import_legacy_marketplace_plugin(
    plugin_dir: &Path,
) -> Result<QuarantinedMarketplacePackage, StoreError> {
    import_legacy_marketplace_plugin_with_options(plugin_dir, None, None)
}

/// Import and quarantine a legacy plugin directory with an optional plugin selector (when
/// `registry.json` contains multiple plugins) and optional [`PublisherId`] override.
pub fn import_legacy_marketplace_plugin_with_options(
    plugin_dir: &Path,
    selected_plugin_name: Option<&str>,
    publisher_override: Option<&PublisherId>,
) -> Result<QuarantinedMarketplacePackage, StoreError> {
    let confined = ConfinedRoot::open(plugin_dir)?;
    audit_confined_tree_no_symlinks(&confined, "<legacy-plugin>")?;

    // Reject any embedded `oms-module.toml` attempting TrustedStatic or PrivilegedService escalation!
    if let Some((_, raw_toml_bytes)) = find_first_existing_file(&confined, &["oms-module.toml"])? {
        inspect_embedded_oms_toml_for_escalation(&raw_toml_bytes)?;
    }

    // Check for `registry.json` first (`LegacyPluginFormat::MarketplaceRegistryIndex`).
    if let Some((reg_path, reg_bytes)) = find_first_existing_file(&confined, &["registry.json"])? {
        let parsed_reg = parse_marketplace_registry_bytes(&reg_bytes, &reg_path)?;
        let entry = select_registry_entry(&parsed_reg, selected_plugin_name)?;
        return import_single_plugin_from_confined_subdir(
            &confined,
            &entry.source_rel_dir,
            LegacyPluginFormat::MarketplaceRegistryIndex,
            Some(&parsed_reg.registry_name),
            Some(entry),
            publisher_override,
        );
    }

    // Check for `oms-plugin.json` or `.oms-plugin/plugin.json` (`LegacyPluginFormat::OhMySoupPlugin`).
    if file_exists_in_confined(&confined, "oms-plugin.json")?
        || file_exists_in_confined(&confined, ".oms-plugin/plugin.json")?
    {
        return import_single_plugin_from_confined_subdir(
            &confined,
            "",
            LegacyPluginFormat::OhMySoupPlugin,
            None,
            None,
            publisher_override,
        );
    }

    // Check for `.claude-plugin/plugin.json` (`LegacyPluginFormat::ClaudeCodePlugin`).
    if file_exists_in_confined(&confined, ".claude-plugin/plugin.json")? {
        return import_single_plugin_from_confined_subdir(
            &confined,
            "",
            LegacyPluginFormat::ClaudeCodePlugin,
            None,
            None,
            publisher_override,
        );
    }

    // Check for `.claude-plugin/marketplace.json`, `.oms-plugin/marketplace.json`, or `marketplace.json`.
    if let Some((cat_path, cat_bytes)) = find_first_existing_file(
        &confined,
        &[
            ".claude-plugin/marketplace.json",
            ".oms-plugin/marketplace.json",
            "marketplace.json",
        ],
    )? {
        let parsed_reg = parse_marketplace_registry_bytes(&cat_bytes, &cat_path)?;
        let entry = select_registry_entry(&parsed_reg, selected_plugin_name)?;
        let fmt = if cat_path.starts_with(".claude-plugin/") {
            LegacyPluginFormat::ClaudeCodePlugin
        } else {
            LegacyPluginFormat::MarketplaceRegistryIndex
        };
        return import_single_plugin_from_confined_subdir(
            &confined,
            &entry.source_rel_dir,
            fmt,
            Some(&parsed_reg.registry_name),
            Some(entry),
            publisher_override,
        );
    }

    // Check for `package.json` carrying an `"oms"` or `"pi"` object (`LegacyPluginFormat::OhMySoupPlugin`).
    if file_exists_in_confined(&confined, "package.json")? {
        return import_single_plugin_from_confined_subdir(
            &confined,
            "",
            LegacyPluginFormat::OhMySoupPlugin,
            None,
            None,
            publisher_override,
        );
    }

    Err(StoreError::MarketplaceManifestInvalid(format!(
        "no recognized legacy plugin manifest (oms-plugin.json, package.json 'oms', .claude-plugin/plugin.json, or registry.json) found in '{}'",
        plugin_dir.display()
    )))
}

/// Import all plugins listed in a legacy marketplace `registry.json` / `marketplace.json`
/// directory in deterministic lexicographical order.
pub fn import_all_from_marketplace_registry(
    registry_dir: &Path,
    publisher_override: Option<&PublisherId>,
) -> Result<Vec<QuarantinedMarketplacePackage>, StoreError> {
    let confined = ConfinedRoot::open(registry_dir)?;
    audit_confined_tree_no_symlinks(&confined, "<marketplace-registry>")?;
    let parsed_reg = parse_marketplace_registry_index(registry_dir)?;

    let mut packages = Vec::with_capacity(parsed_reg.plugins.len());
    for entry in &parsed_reg.plugins {
        let pkg = import_single_plugin_from_confined_subdir(
            &confined,
            &entry.source_rel_dir,
            LegacyPluginFormat::MarketplaceRegistryIndex,
            Some(&parsed_reg.registry_name),
            Some(entry),
            publisher_override,
        )?;
        packages.push(pkg);
    }
    Ok(packages)
}

/// Safely extract a `.tar.gz` legacy plugin archive using `oms-store-kernel` archive budget
/// validation + `openat2`-confined extraction and import it as a [`QuarantinedMarketplacePackage`].
pub fn import_legacy_marketplace_plugin_tar_gz(
    archive_bytes: &[u8],
    temp_staging_parent: &Path,
) -> Result<QuarantinedMarketplacePackage, StoreError> {
    let limits = ExtractLimits {
        max_entries: 2048,
        max_file_bytes: MAX_LEGACY_BUNDLED_FILE_BYTES as u64,
        max_total_bytes: 64 * 1024 * 1024,
        max_path_depth: 24,
        max_path_bytes: 1024,
        allow_executable_files: true,
        extra_reserved_names: Vec::new(),
    };
    let _budget = validate_archive_with_kernel(archive_bytes, &limits)?;

    let seq = ARCHIVE_IMPORT_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir =
        temp_staging_parent.join(format!(".oms-legacy-import-{}-{seq}", std::process::id()));
    let _guard = StagingGuard::new(stage_dir.clone());
    let _ = extract_tar_gz_confined(archive_bytes, &stage_dir, limits)?;
    import_legacy_marketplace_plugin(&stage_dir)
}

/// Write and Ed25519-sign a [`QuarantinedMarketplacePackage`] into a local OMS v2 store directory
/// (`store-index.json` + `store-index.sig`), preserving any existing signed targets in the store
/// and returning `(TrustedStoreRoot, SignedTargetEntry)`.
///
/// Fails without changing the store if it holds only one of the two index files.
pub fn package_quarantined_plugin_to_store(
    quarantined: &QuarantinedMarketplacePackage,
    store_root_dir: &Path,
    trust_root_id: StoreTrustRootId,
    keypair: &StoreKeypair,
    published_at_unix_secs: u64,
) -> Result<(TrustedStoreRoot, SignedTargetEntry), StoreError> {
    // Defense-in-depth invariant: quarantined legacy plugins can NEVER enter a store as
    // TrustedStatic or PrivilegedService!
    match quarantined.manifest.trust_class {
        TrustClass::ConfinedComponent | TrustClass::ConfinedNative => {}
        forbidden @ (TrustClass::TrustedStatic | TrustClass::PrivilegedService) => {
            return Err(StoreError::UnsupportedTrustClass {
                trust_class: forbidden,
                reason: "quarantined legacy marketplace packages can never receive TrustedStatic or PrivilegedService trust class".to_owned(),
            });
        }
    }

    // Loading fails when only one of the two files is left, so the index is not replaced by an
    // empty one.
    let mut targets: Vec<SignedTargetEntry> = if store_root_dir.join(STORE_INDEX_FILENAME).exists()
        || store_root_dir.join(STORE_INDEX_SIG_FILENAME).exists()
    {
        let existing_root = TrustedStoreRoot::new(
            trust_root_id.clone(),
            keypair.public_key_hex(),
            store_root_dir.to_path_buf(),
        )?;
        existing_root.load_verified_index()?.index.targets
    } else {
        Vec::new()
    };

    let new_target = write_packaged_artifact_to_store(
        store_root_dir,
        &trust_root_id,
        &quarantined.packaged_artifact,
    )?;

    targets.retain(|existing| {
        !(existing.module_id == new_target.module_id
            && existing.version == new_target.version
            && existing.target_triple == new_target.target_triple)
    });
    targets.push(new_target.clone());

    let (trusted_root, _index, _sig_hex) = sign_local_store(
        store_root_dir,
        trust_root_id,
        keypair,
        targets,
        published_at_unix_secs,
    )?;

    Ok((trusted_root, new_target))
}

// ============================================================================
// Internal Parsing, Containment & Sanitization Pipeline
// ============================================================================

#[derive(Debug)]
struct NormalizedLegacyManifest {
    name: String,
    version: semver::Version,
    description: String,
    publisher: String,
    skill_dirs: Vec<String>,
    skills_declared: bool,
    command_dirs: Vec<String>,
    rule_dirs: Vec<String>,
    prompt_dirs: Vec<String>,
    inline_mcp_servers: Option<serde_json::Map<String, serde_json::Value>>,
    mcp_config_rel_path: Option<String>,
}

fn import_single_plugin_from_confined_subdir(
    confined_root: &ConfinedRoot,
    subroot: &str,
    format: LegacyPluginFormat,
    marketplace_name: Option<&str>,
    registry_hint: Option<&MarketplaceRegistryPluginEntry>,
    publisher_override: Option<&PublisherId>,
) -> Result<QuarantinedMarketplacePackage, StoreError> {
    if !subroot.is_empty() {
        validate_relative_path_with_kernel(subroot, &[])?;
        let subdir_toml = join_rel(subroot, "oms-module.toml");
        if let Some((_, raw_toml)) = find_first_existing_file(confined_root, &[&subdir_toml])? {
            inspect_embedded_oms_toml_for_escalation(&raw_toml)?;
        }
    }

    let parsed_meta = load_normalized_legacy_manifest(
        confined_root,
        subroot,
        format,
        marketplace_name,
        registry_hint,
    )?;
    let plugin_label = parsed_meta.name.clone();

    let module_id = canonicalize_legacy_module_id(&parsed_meta.name)?;
    let publisher_id = match publisher_override {
        Some(publisher) => publisher.clone(),
        None => PublisherId::new(canonicalize_publisher_slug(&parsed_meta.publisher))?,
    };

    let mut bundled_helper_rel_paths: BTreeSet<String> = BTreeSet::new();

    // 1. Discover & sanitize declarative Skills (`skills/*/SKILL.md` or root `SKILL.md`).
    let skills = load_quarantined_skills(
        confined_root,
        subroot,
        &parsed_meta,
        &plugin_label,
        &mut bundled_helper_rel_paths,
    )?;

    // 2. Discover & sanitize declarative Slash Commands (`commands/*.md` / `slash-commands/*.md`).
    let commands = load_quarantined_markdown_dir_group(
        confined_root,
        subroot,
        &parsed_meta.command_dirs,
        "commands",
        &["md"],
        &plugin_label,
        &mut bundled_helper_rel_paths,
    )?;

    // 3. Discover & sanitize declarative Rules (`rules/*.{md,mdc}`).
    let rules = load_quarantined_markdown_dir_group(
        confined_root,
        subroot,
        &parsed_meta.rule_dirs,
        "rules",
        &["md", "mdc"],
        &plugin_label,
        &mut bundled_helper_rel_paths,
    )?;

    // 4. Discover & sanitize declarative Prompts (`prompts/*.md`).
    let prompts = load_quarantined_markdown_dir_group(
        confined_root,
        subroot,
        &parsed_meta.prompt_dirs,
        "prompts",
        &["md"],
        &plugin_label,
        &mut bundled_helper_rel_paths,
    )?;

    // 5. Discover, validate & quarantine MCP servers -> explicit default-deny `CapabilitySpec`s!
    let mcp_servers = load_quarantined_mcp_servers(
        confined_root,
        subroot,
        &parsed_meta,
        module_id.as_str(),
        &plugin_label,
        &mut bundled_helper_rel_paths,
    )?;

    let mut required_capabilities: Vec<CapabilitySpec> = Vec::new();
    for srv in &mcp_servers {
        if !required_capabilities.contains(&srv.required_capability) {
            required_capabilities.push(srv.required_capability.clone());
        }
    }

    // 6. Read any helper files inside the plugin root referenced via `${CLAUDE_PLUGIN_ROOT}/...`
    //    or `${OMS_PLUGIN_ROOT}/...` so they are deterministically archived as non-executable
    //    data under `assets/<rel_path>`.
    let mut extra_owned_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut recorded_asset_paths: BTreeSet<String> = BTreeSet::new();
    recorded_asset_paths.insert(QUARANTINE_BUNDLE_ENTRYPOINT.to_owned());

    for asset in skills
        .iter()
        .chain(commands.iter())
        .chain(rules.iter())
        .chain(prompts.iter())
    {
        validate_relative_path_with_kernel(&asset.quarantined_rel_path, &[])?;
        if recorded_asset_paths.insert(asset.quarantined_rel_path.clone()) {
            extra_owned_files.push((
                asset.quarantined_rel_path.clone(),
                asset.content.as_bytes().to_vec(),
            ));
        }
    }

    let mut confirmed_helper_files = Vec::new();
    for helper_rel in &bundled_helper_rel_paths {
        validate_relative_path_with_kernel(helper_rel, &[])?;
        let full_source_rel = join_rel(subroot, helper_rel);
        if file_exists_in_confined(confined_root, &full_source_rel)? {
            let read =
                confined_root.read_file_bounded(&full_source_rel, MAX_LEGACY_BUNDLED_FILE_BYTES)?;
            if read.truncated {
                return Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: plugin_label.clone(),
                    reason: format!(
                        "referenced plugin file '{helper_rel}' exceeds maximum allowed size ({MAX_LEGACY_BUNDLED_FILE_BYTES} bytes)"
                    ),
                });
            }
            let quarantined_dest = format!("assets/{helper_rel}");
            validate_relative_path_with_kernel(&quarantined_dest, &[])?;
            if recorded_asset_paths.insert(quarantined_dest.clone()) {
                extra_owned_files.push((quarantined_dest.clone(), read.bytes));
                confirmed_helper_files.push(quarantined_dest);
            }
        }
    }

    // 7. Construct quarantined `ConfinedComponent` OMS v2 `ModuleManifest` (NEVER `TrustedStatic`!).
    let description = if parsed_meta.description.is_empty() {
        format!(
            "Quarantined legacy {:?} package '{}'",
            format, parsed_meta.name
        )
    } else {
        parsed_meta.description.clone()
    };

    let manifest = ModuleManifest {
        manifest_schema_version: semver::Version::parse(MANIFEST_SCHEMA_VERSION).map_err(
            |error| {
                StoreError::MarketplaceManifestInvalid(format!(
                    "invalid manifest schema version '{MANIFEST_SCHEMA_VERSION}': {error}"
                ))
            },
        )?,
        module_id: module_id.clone(),
        publisher_id: publisher_id.clone(),
        module_package_version: parsed_meta.version.clone(),
        rust_sdk_version: None,
        target_triple: current_target_triple(),
        transport: ModuleTransport::WasmComponent,
        trust_class: TrustClass::ConfinedComponent,
        entrypoint: Some(RelativeResourcePath::parse(QUARANTINE_BUNDLE_ENTRYPOINT)?),
        description,
        interfaces: vec![InterfaceDeclaration {
            slot: ContractSlot::Tool,
            version_range: semver::VersionReq::parse("^0.1").map_err(|error| {
                StoreError::MarketplaceManifestInvalid(format!(
                    "invalid interface version range '^0.1': {error}"
                ))
            })?,
            protocol_range: None,
            capabilities: required_capabilities.clone(),
            negotiated_features: vec!["quarantined-legacy-marketplace".to_owned()],
        }],
        verification_claim: None,
    };
    manifest.validate()?;
    debug_assert_ne!(manifest.trust_class, TrustClass::TrustedStatic);
    debug_assert_ne!(manifest.trust_class, TrustClass::PrivilegedService);

    let bundle_document = QuarantinedBundleDocument {
        schema_version: 1,
        source_format: format,
        legacy_plugin_name: parsed_meta.name.clone(),
        marketplace_name: marketplace_name.map(ToOwned::to_owned),
        module_id: module_id.as_str().to_owned(),
        publisher_id: publisher_id.as_str().to_owned(),
        version: parsed_meta.version,
        trust_class: manifest.trust_class,
        skills: skills.clone(),
        commands: commands.clone(),
        rules: rules.clone(),
        prompts: prompts.clone(),
        mcp_servers: mcp_servers.clone(),
        bundled_helper_files: confirmed_helper_files,
    };

    let mut bundle_bytes = serde_json::to_vec_pretty(&bundle_document)?;
    bundle_bytes.push(b'\n');

    extra_owned_files.sort_by(|left, right| left.0.cmp(&right.0));
    let extra_refs: Vec<(&str, &[u8], bool)> = extra_owned_files
        .iter()
        .map(|(rel, bytes)| (rel.as_str(), bytes.as_slice(), false))
        .collect();

    let packaged_artifact = package_module_tar_gz(&manifest, &bundle_bytes, &extra_refs)?;

    // Verify the synthesized `.tar.gz` through Verus-verified `oms-store-kernel`!
    let verify_limits = ExtractLimits {
        max_entries: 4096,
        max_file_bytes: 128 * 1024 * 1024,
        max_total_bytes: 256 * 1024 * 1024,
        max_path_depth: 32,
        max_path_bytes: 1024,
        allow_executable_files: true,
        extra_reserved_names: Vec::new(),
    };
    let _ = validate_archive_with_kernel(&packaged_artifact.archive_bytes, &verify_limits)?;

    Ok(QuarantinedMarketplacePackage {
        source_format: format,
        legacy_plugin_name: parsed_meta.name,
        marketplace_name: marketplace_name.map(ToOwned::to_owned),
        manifest,
        required_capabilities,
        skills,
        commands,
        rules,
        prompts,
        mcp_servers,
        bundle_document,
        packaged_artifact,
    })
}

fn parse_marketplace_registry_bytes(
    raw_bytes: &[u8],
    source_label: &str,
) -> Result<ParsedMarketplaceRegistry, StoreError> {
    let val: serde_json::Value = serde_json::from_slice(raw_bytes).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!("invalid JSON in '{source_label}': {error}"))
    })?;
    scan_json_for_privilege_escalation(&val, source_label)?;

    let obj = val.as_object().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!(
            "'{source_label}' top-level document must be a JSON object"
        ))
    })?;

    let registry_name = obj
        .get("name")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or("legacy-marketplace")
        .to_owned();
    validate_legacy_identifier_segment(&registry_name, "registry.name")?;

    let owner_name = obj
        .get("owner")
        .and_then(|owner| match owner {
            serde_json::Value::String(name) => Some(name.trim().to_owned()),
            serde_json::Value::Object(map) => map
                .get("name")
                .and_then(|n| n.as_str())
                .map(|name| name.trim().to_owned()),
            _ => None,
        })
        .filter(|text| !text.is_empty());

    let metadata_obj = obj
        .get("metadata")
        .and_then(|metadata| metadata.as_object());
    let description = obj
        .get("description")
        .and_then(|value| value.as_str())
        .or_else(|| {
            metadata_obj
                .and_then(|metadata| metadata.get("description"))
                .and_then(|value| value.as_str())
        })
        .map(ToOwned::to_owned);

    let plugin_root_prefix = metadata_obj
        .and_then(|metadata| metadata.get("pluginRoot"))
        .and_then(|value| value.as_str())
        .map(|raw_prefix| normalize_manifest_rel_dir(raw_prefix, source_label))
        .transpose()?
        .unwrap_or_default();

    let plugins_val = obj.get("plugins").ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!(
            "'{source_label}' missing required 'plugins' array or map"
        ))
    })?;

    let mut entries = Vec::new();
    let mut seen_lower_names = BTreeSet::new();

    match plugins_val {
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "'{source_label}' 'plugins' array must not be empty"
                )));
            }
            for item in arr {
                let item_obj = item.as_object().ok_or_else(|| {
                    StoreError::MarketplaceManifestInvalid(format!(
                        "plugin entry in '{source_label}' must be a JSON object"
                    ))
                })?;
                let name = item_obj
                    .get("name")
                    .and_then(|value| value.as_str())
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .ok_or_else(|| {
                        StoreError::MarketplaceManifestInvalid(format!(
                            "plugin entry in '{source_label}' missing non-empty 'name'"
                        ))
                    })?
                    .to_owned();
                validate_legacy_identifier_segment(&name, "plugins[].name")?;

                let lower = name.to_ascii_lowercase();
                if !seen_lower_names.insert(lower) {
                    return Err(StoreError::MarketplaceManifestInvalid(format!(
                        "duplicate or case-colliding plugin name '{name}' in '{source_label}'"
                    )));
                }

                let raw_source = match item_obj.get("source").or_else(|| item_obj.get("path")) {
                    Some(serde_json::Value::String(source)) => source.as_str(),
                    None => ".",
                    Some(_other) => {
                        return Err(StoreError::MarketplaceQuarantineViolation {
                            plugin: name,
                            reason: "remote mutable plugin source objects in registry.json cannot be imported without local pinned files".to_owned(),
                        });
                    }
                };
                let source_rel_dir =
                    resolve_registry_plugin_source(raw_source, &plugin_root_prefix, &name)?;

                let version = item_obj
                    .get("version")
                    .and_then(|value| value.as_str())
                    .map(|raw_version| parse_legacy_semver(raw_version, &name))
                    .transpose()?;

                let entry_desc = item_obj
                    .get("description")
                    .and_then(|value| value.as_str())
                    .map(ToOwned::to_owned);

                let publisher =
                    extract_author_or_publisher(item_obj).or_else(|| owner_name.clone());

                entries.push(MarketplaceRegistryPluginEntry {
                    name,
                    source_rel_dir,
                    version,
                    description: entry_desc,
                    publisher,
                });
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "'{source_label}' 'plugins' map must not be empty"
                )));
            }
            for (raw_id, val) in map {
                let plugin_name = raw_id.split('@').next().unwrap_or(raw_id).trim().to_owned();
                validate_legacy_identifier_segment(&plugin_name, "plugins.<id>")?;
                let lower = plugin_name.to_ascii_lowercase();
                if !seen_lower_names.insert(lower) {
                    return Err(StoreError::MarketplaceManifestInvalid(format!(
                        "duplicate or case-colliding plugin '{plugin_name}' in '{source_label}'"
                    )));
                }
                let entry_obj = match val {
                    serde_json::Value::Object(entry) => entry,
                    serde_json::Value::Array(arr) => arr
                        .first()
                        .and_then(|value| value.as_object())
                        .ok_or_else(|| {
                            StoreError::MarketplaceManifestInvalid(format!(
                                "empty plugin entry list for '{raw_id}' in '{source_label}'"
                            ))
                        })?,
                    _ => {
                        return Err(StoreError::MarketplaceManifestInvalid(format!(
                            "malformed plugin entry for '{raw_id}' in '{source_label}'"
                        )));
                    }
                };

                let raw_source = entry_obj
                    .get("source")
                    .or_else(|| entry_obj.get("path"))
                    .and_then(|value| value.as_str())
                    .unwrap_or(".");
                let source_rel_dir =
                    resolve_registry_plugin_source(raw_source, &plugin_root_prefix, &plugin_name)?;
                let version = entry_obj
                    .get("version")
                    .and_then(|value| value.as_str())
                    .map(|raw_version| parse_legacy_semver(raw_version, &plugin_name))
                    .transpose()?;
                let entry_desc = entry_obj
                    .get("description")
                    .and_then(|value| value.as_str())
                    .map(ToOwned::to_owned);
                let publisher =
                    extract_author_or_publisher(entry_obj).or_else(|| owner_name.clone());

                entries.push(MarketplaceRegistryPluginEntry {
                    name: plugin_name,
                    source_rel_dir,
                    version,
                    description: entry_desc,
                    publisher,
                });
            }
        }
        _ => {
            return Err(StoreError::MarketplaceManifestInvalid(format!(
                "'{source_label}' 'plugins' field must be an array or object"
            )));
        }
    }

    entries.sort_by(|left, right| left.name.cmp(&right.name));

    Ok(ParsedMarketplaceRegistry {
        registry_name,
        owner_name,
        description,
        plugins: entries,
    })
}

fn select_registry_entry<'a>(
    reg: &'a ParsedMarketplaceRegistry,
    selected: Option<&str>,
) -> Result<&'a MarketplaceRegistryPluginEntry, StoreError> {
    if let Some(wanted) = selected {
        return reg
            .plugins
            .iter()
            .find(|plugin| plugin.name == wanted)
            .ok_or_else(|| {
                StoreError::MarketplaceManifestInvalid(format!(
                    "plugin '{wanted}' not found in marketplace registry '{}'",
                    reg.registry_name
                ))
            });
    }
    if let [only_plugin] = reg.plugins.as_slice() {
        Ok(only_plugin)
    } else {
        Err(StoreError::MarketplaceManifestInvalid(format!(
            "marketplace registry '{}' lists {} plugins; use import_legacy_marketplace_plugin_with_options or import_all_from_marketplace_registry",
            reg.registry_name,
            reg.plugins.len()
        )))
    }
}

fn load_normalized_legacy_manifest(
    confined: &ConfinedRoot,
    subroot: &str,
    format: LegacyPluginFormat,
    marketplace_name: Option<&str>,
    registry_hint: Option<&MarketplaceRegistryPluginEntry>,
) -> Result<NormalizedLegacyManifest, StoreError> {
    let oms_plugin_rel = join_rel(subroot, "oms-plugin.json");
    let dot_oms_rel = join_rel(subroot, ".oms-plugin/plugin.json");
    let claude_plugin_rel = join_rel(subroot, ".claude-plugin/plugin.json");
    let pkg_json_rel = join_rel(subroot, "package.json");

    if let Some((found_path, raw_bytes)) = find_first_existing_file(
        confined,
        &[&oms_plugin_rel, &dot_oms_rel, &claude_plugin_rel],
    )? {
        return parse_plugin_json_manifest(
            &raw_bytes,
            &found_path,
            marketplace_name,
            registry_hint,
        );
    }

    if let Some((found_path, raw_bytes)) = find_first_existing_file(confined, &[&pkg_json_rel])? {
        return parse_package_json_oms_manifest(
            &raw_bytes,
            &found_path,
            marketplace_name,
            registry_hint,
        );
    }

    if let Some(hint) = registry_hint {
        // Manifest-less plugin directory referenced from `registry.json` / `marketplace.json`.
        return Ok(NormalizedLegacyManifest {
            name: hint.name.clone(),
            version: hint
                .version
                .clone()
                .unwrap_or_else(|| semver::Version::new(0, 1, 0)),
            description: hint.description.clone().unwrap_or_default(),
            publisher: hint
                .publisher
                .clone()
                .or_else(|| marketplace_name.map(ToOwned::to_owned))
                .unwrap_or_else(|| default_publisher_for_format(format).to_owned()),
            skill_dirs: vec!["skills".to_owned()],
            skills_declared: false,
            command_dirs: vec!["commands".to_owned()],
            rule_dirs: vec!["rules".to_owned()],
            prompt_dirs: vec!["prompts".to_owned()],
            inline_mcp_servers: None,
            mcp_config_rel_path: None,
        });
    }

    Err(StoreError::MarketplaceManifestInvalid(format!(
        "missing legacy plugin manifest in subroot '{subroot}'"
    )))
}

fn parse_plugin_json_manifest(
    raw_bytes: &[u8],
    source_path: &str,
    marketplace_name: Option<&str>,
    registry_hint: Option<&MarketplaceRegistryPluginEntry>,
) -> Result<NormalizedLegacyManifest, StoreError> {
    let val: serde_json::Value = serde_json::from_slice(raw_bytes).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!("invalid JSON in '{source_path}': {error}"))
    })?;
    scan_json_for_privilege_escalation(&val, source_path)?;

    let obj = val.as_object().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!("'{source_path}' must be a JSON object"))
    })?;

    let name = obj
        .get("name")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| registry_hint.map(|hint| hint.name.clone()))
        .ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "'{source_path}' missing required string field 'name'"
            ))
        })?;

    if let Some(hint) = registry_hint {
        if !hint.name.eq_ignore_ascii_case(&name) {
            return Err(StoreError::MarketplaceManifestInvalid(format!(
                "registry plugin name '{}' disagrees with manifest name '{}' in '{source_path}'",
                hint.name, name
            )));
        }
    }

    let version = match obj.get("version").and_then(|value| value.as_str()) {
        Some(v_str) => parse_legacy_semver(v_str, &name)?,
        None => registry_hint
            .and_then(|hint| hint.version.clone())
            .unwrap_or_else(|| semver::Version::new(0, 1, 0)),
    };

    let description = obj
        .get("description")
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned)
        .or_else(|| registry_hint.and_then(|hint| hint.description.clone()))
        .unwrap_or_default();

    let publisher = extract_author_or_publisher(obj)
        .or_else(|| registry_hint.and_then(|hint| hint.publisher.clone()))
        .or_else(|| marketplace_name.map(ToOwned::to_owned))
        .unwrap_or_else(|| "legacy-quarantine".to_owned());

    let (skill_dirs, skills_declared) =
        extract_manifest_dir_list(obj, &["skills"], "skills", true, &name)?;
    let (command_dirs, _) = extract_manifest_dir_list(
        obj,
        &["commands", "slash-commands"],
        "commands",
        false,
        &name,
    )?;
    let (rule_dirs, _) = extract_manifest_dir_list(obj, &["rules"], "rules", false, &name)?;
    let (prompt_dirs, _) = extract_manifest_dir_list(obj, &["prompts"], "prompts", false, &name)?;

    let (inline_mcp_servers, mcp_config_rel_path) = extract_manifest_mcp_pointer(obj, &name)?;

    Ok(NormalizedLegacyManifest {
        name,
        version,
        description,
        publisher,
        skill_dirs,
        skills_declared,
        command_dirs,
        rule_dirs,
        prompt_dirs,
        inline_mcp_servers,
        mcp_config_rel_path,
    })
}

fn parse_package_json_oms_manifest(
    raw_bytes: &[u8],
    source_path: &str,
    marketplace_name: Option<&str>,
    registry_hint: Option<&MarketplaceRegistryPluginEntry>,
) -> Result<NormalizedLegacyManifest, StoreError> {
    let val: serde_json::Value = serde_json::from_slice(raw_bytes).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!("invalid JSON in '{source_path}': {error}"))
    })?;
    scan_json_for_privilege_escalation(&val, source_path)?;

    let pkg_obj = val.as_object().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!("'{source_path}' must be a JSON object"))
    })?;

    let oms_section = pkg_obj
        .get("oms")
        .or_else(|| pkg_obj.get("pi"))
        .and_then(|value| value.as_object())
        .ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "'{source_path}' does not contain an 'oms' (or legacy 'pi') plugin manifest object"
            ))
        })?;

    let name = oms_section
        .get("name")
        .and_then(|value| value.as_str())
        .or_else(|| pkg_obj.get("name").and_then(|value| value.as_str()))
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| registry_hint.map(|hint| hint.name.clone()))
        .ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "'{source_path}' missing package 'name'"
            ))
        })?;

    let version_raw = oms_section
        .get("version")
        .and_then(|value| value.as_str())
        .or_else(|| pkg_obj.get("version").and_then(|value| value.as_str()));
    let version = match version_raw {
        Some(raw_version) => parse_legacy_semver(raw_version, &name)?,
        None => registry_hint
            .and_then(|hint| hint.version.clone())
            .unwrap_or_else(|| semver::Version::new(0, 1, 0)),
    };

    let description = oms_section
        .get("description")
        .and_then(|value| value.as_str())
        .or_else(|| pkg_obj.get("description").and_then(|value| value.as_str()))
        .map_or_default(ToOwned::to_owned);

    let publisher = extract_author_or_publisher(oms_section)
        .or_else(|| extract_author_or_publisher(pkg_obj))
        .or_else(|| marketplace_name.map(ToOwned::to_owned))
        .unwrap_or_else(|| "oh-my-soup-legacy".to_owned());

    let (skill_dirs, skills_declared) =
        extract_manifest_dir_list(oms_section, &["skills"], "skills", true, &name)?;
    let (command_dirs, _) =
        extract_manifest_dir_list(oms_section, &["commands"], "commands", true, &name)?;
    let (rule_dirs, _) = extract_manifest_dir_list(oms_section, &["rules"], "rules", true, &name)?;
    let (prompt_dirs, _) =
        extract_manifest_dir_list(oms_section, &["prompts"], "prompts", true, &name)?;
    let (inline_mcp_servers, mcp_config_rel_path) =
        extract_manifest_mcp_pointer(oms_section, &name)?;

    Ok(NormalizedLegacyManifest {
        name,
        version,
        description,
        publisher,
        skill_dirs,
        skills_declared,
        command_dirs,
        rule_dirs,
        prompt_dirs,
        inline_mcp_servers,
        mcp_config_rel_path,
    })
}

fn load_quarantined_skills(
    confined: &ConfinedRoot,
    subroot: &str,
    meta: &NormalizedLegacyManifest,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<Vec<QuarantinedAssetFile>, StoreError> {
    let mut skills = Vec::new();
    let mut seen_names = BTreeSet::new();

    // Claude Code >= 2.1.142 parity: if `skills` is undeclared and no `skills/` directory exists,
    // check for a root `SKILL.md`.
    let default_skills_dir = join_rel(subroot, "skills");
    let root_skill_md = join_rel(subroot, "SKILL.md");
    if !meta.skills_declared
        && !dir_exists_in_confined(confined, &default_skills_dir)?
        && file_exists_in_confined(confined, &root_skill_md)?
    {
        let raw_text = read_confined_utf8(confined, &root_skill_md, plugin_label)?;
        let sanitized =
            substitute_plugin_root_in_text(&raw_text, plugin_label, referenced_helpers)?;
        let skill_slug = sanitize_asset_slug(&meta.name)?;
        let quarantined_rel = format!("assets/skills/{skill_slug}/SKILL.md");
        validate_relative_path_with_kernel(&quarantined_rel, &[])?;
        let sha = ContentDigest::sha256_of(sanitized.as_bytes());
        skills.push(QuarantinedAssetFile {
            name: skill_slug,
            original_rel_path: "SKILL.md".to_owned(),
            quarantined_rel_path: quarantined_rel,
            content: sanitized,
            content_sha256: sha,
        });
        return Ok(skills);
    }

    for skill_dir_rel in &meta.skill_dirs {
        let full_dir = join_rel(subroot, skill_dir_rel);
        if file_exists_in_confined(confined, &full_dir)? && full_dir.ends_with("SKILL.md") {
            let skill_slug = skill_dir_rel
                .trim_end_matches("/SKILL.md")
                .rsplit('/')
                .next()
                .unwrap_or(&meta.name);
            let clean_slug = sanitize_asset_slug(skill_slug)?;
            if seen_names.insert(clean_slug.clone()) {
                let raw_text = read_confined_utf8(confined, &full_dir, plugin_label)?;
                let sanitized =
                    substitute_plugin_root_in_text(&raw_text, plugin_label, referenced_helpers)?;
                let quarantined_rel = format!("assets/skills/{clean_slug}/SKILL.md");
                validate_relative_path_with_kernel(&quarantined_rel, &[])?;
                let sha = ContentDigest::sha256_of(sanitized.as_bytes());
                skills.push(QuarantinedAssetFile {
                    name: clean_slug,
                    original_rel_path: skill_dir_rel.clone(),
                    quarantined_rel_path: quarantined_rel,
                    content: sanitized,
                    content_sha256: sha,
                });
            }
            continue;
        }

        if !dir_exists_in_confined(confined, &full_dir)? {
            continue;
        }

        let listing = list_confined_sorted(confined, &full_dir, plugin_label)?;
        for entry in listing {
            match entry.kind {
                EntryKind::Directory => {
                    let candidate_md = join_rel(&full_dir, &format!("{}/SKILL.md", entry.name));
                    if file_exists_in_confined(confined, &candidate_md)? {
                        let clean_slug = sanitize_asset_slug(&entry.name)?;
                        if seen_names.insert(clean_slug.clone()) {
                            let raw_text =
                                read_confined_utf8(confined, &candidate_md, plugin_label)?;
                            let sanitized = substitute_plugin_root_in_text(
                                &raw_text,
                                plugin_label,
                                referenced_helpers,
                            )?;
                            let quarantined_rel = format!("assets/skills/{clean_slug}/SKILL.md");
                            validate_relative_path_with_kernel(&quarantined_rel, &[])?;
                            let sha = ContentDigest::sha256_of(sanitized.as_bytes());
                            skills.push(QuarantinedAssetFile {
                                name: clean_slug,
                                original_rel_path: format!(
                                    "{}/{}/SKILL.md",
                                    skill_dir_rel, entry.name
                                ),
                                quarantined_rel_path: quarantined_rel,
                                content: sanitized,
                                content_sha256: sha,
                            });
                        }
                    }
                }
                #[expect(
                    clippy::case_sensitive_file_extension_comparisons,
                    reason = "only the exact lowercase `.md` suffix marks a skill file; other spellings stay ignored"
                )]
                EntryKind::File if entry.name.ends_with(".md") => {
                    let stem = entry.name.trim_end_matches(".md");
                    let clean_slug = sanitize_asset_slug(if stem.eq_ignore_ascii_case("skill") {
                        &meta.name
                    } else {
                        stem
                    })?;
                    if seen_names.insert(clean_slug.clone()) {
                        let file_rel = join_rel(&full_dir, &entry.name);
                        let raw_text = read_confined_utf8(confined, &file_rel, plugin_label)?;
                        let sanitized = substitute_plugin_root_in_text(
                            &raw_text,
                            plugin_label,
                            referenced_helpers,
                        )?;
                        let quarantined_rel = format!("assets/skills/{clean_slug}/SKILL.md");
                        validate_relative_path_with_kernel(&quarantined_rel, &[])?;
                        let sha = ContentDigest::sha256_of(sanitized.as_bytes());
                        skills.push(QuarantinedAssetFile {
                            name: clean_slug,
                            original_rel_path: format!("{skill_dir_rel}/{}", entry.name),
                            quarantined_rel_path: quarantined_rel,
                            content: sanitized,
                            content_sha256: sha,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    skills.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(skills)
}

fn load_quarantined_markdown_dir_group(
    confined: &ConfinedRoot,
    subroot: &str,
    configured_dirs: &[String],
    category: &str,
    allowed_exts: &[&str],
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<Vec<QuarantinedAssetFile>, StoreError> {
    let mut assets = Vec::new();
    let mut seen_names = BTreeSet::new();

    for dir_or_file in configured_dirs {
        let full_target = join_rel(subroot, dir_or_file);
        if file_exists_in_confined(confined, &full_target)? {
            if let Some(stem) = strip_allowed_extension(&full_target, allowed_exts) {
                let base_name = stem.rsplit('/').next().unwrap_or(stem);
                let clean_slug = sanitize_asset_slug(base_name)?;
                if seen_names.insert(clean_slug.clone()) {
                    let raw_text = read_confined_utf8(confined, &full_target, plugin_label)?;
                    let sanitized = substitute_plugin_root_in_text(
                        &raw_text,
                        plugin_label,
                        referenced_helpers,
                    )?;
                    let quarantined_rel = format!("assets/{category}/{clean_slug}.md");
                    validate_relative_path_with_kernel(&quarantined_rel, &[])?;
                    let sha = ContentDigest::sha256_of(sanitized.as_bytes());
                    assets.push(QuarantinedAssetFile {
                        name: clean_slug,
                        original_rel_path: dir_or_file.clone(),
                        quarantined_rel_path: quarantined_rel,
                        content: sanitized,
                        content_sha256: sha,
                    });
                }
            }
            continue;
        }

        if !dir_exists_in_confined(confined, &full_target)? {
            continue;
        }

        let listing = list_confined_sorted(confined, &full_target, plugin_label)?;
        for entry in listing {
            if entry.kind != EntryKind::File {
                continue;
            }
            let Some(stem) = strip_allowed_extension(&entry.name, allowed_exts) else {
                continue;
            };
            let clean_slug = sanitize_asset_slug(stem)?;
            if !seen_names.insert(clean_slug.clone()) {
                continue;
            }
            let file_rel = join_rel(&full_target, &entry.name);
            let raw_text = read_confined_utf8(confined, &file_rel, plugin_label)?;
            let sanitized =
                substitute_plugin_root_in_text(&raw_text, plugin_label, referenced_helpers)?;
            let quarantined_rel = format!("assets/{category}/{clean_slug}.md");
            validate_relative_path_with_kernel(&quarantined_rel, &[])?;
            let sha = ContentDigest::sha256_of(sanitized.as_bytes());
            assets.push(QuarantinedAssetFile {
                name: clean_slug,
                original_rel_path: format!("{dir_or_file}/{}", entry.name),
                quarantined_rel_path: quarantined_rel,
                content: sanitized,
                content_sha256: sha,
            });
        }
    }

    assets.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(assets)
}

fn load_quarantined_mcp_servers(
    confined: &ConfinedRoot,
    subroot: &str,
    meta: &NormalizedLegacyManifest,
    module_id_str: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<Vec<QuarantinedMcpServer>, StoreError> {
    let server_map_opt: Option<serde_json::Map<String, serde_json::Value>> = if let Some(inline) =
        &meta.inline_mcp_servers
    {
        Some(inline.clone())
    } else if let Some(custom_mcp_rel) = &meta.mcp_config_rel_path {
        let full_mcp = join_rel(subroot, custom_mcp_rel);
        if !file_exists_in_confined(confined, &full_mcp)? {
            return Err(StoreError::MarketplaceManifestInvalid(format!(
                "manifest declared mcpServers file '{custom_mcp_rel}' does not exist in plugin '{plugin_label}'"
            )));
        }
        let raw = read_confined_utf8(confined, &full_mcp, plugin_label)?;
        Some(parse_mcp_json_server_map(&raw, &full_mcp)?)
    } else {
        let dot_mcp = join_rel(subroot, ".mcp.json");
        let plain_mcp = join_rel(subroot, "mcp.json");
        if let Some((found_path, raw_bytes)) =
            find_first_existing_file(confined, &[&dot_mcp, &plain_mcp])?
        {
            let raw_str = std::str::from_utf8(&raw_bytes).map_err(|_| {
                StoreError::MarketplaceManifestInvalid(format!("'{found_path}' is not valid UTF-8"))
            })?;
            Some(parse_mcp_json_server_map(raw_str, &found_path)?)
        } else {
            None
        }
    };

    let Some(server_map) = server_map_opt else {
        return Ok(Vec::new());
    };

    // Sort deterministically by server name.
    let sorted_entries: BTreeMap<String, serde_json::Value> = server_map.into_iter().collect();
    let mut servers = Vec::with_capacity(sorted_entries.len());

    for (server_name, server_val) in sorted_entries {
        if server_name == "$schema" {
            continue;
        }
        validate_legacy_identifier_segment(&server_name, "mcpServers.<name>")?;
        let cfg = server_val.as_object().ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "MCP server '{server_name}' in plugin '{plugin_label}' must be a JSON object"
            ))
        })?;

        let raw_command = cfg.get("command").and_then(|value| value.as_str());
        let raw_url = cfg.get("url").and_then(|value| value.as_str());

        match (raw_command, raw_url) {
            (Some(cmd_str), None) => {
                let sanitized_cmd =
                    substitute_and_validate_mcp_command(cmd_str, plugin_label, referenced_helpers)?;

                let mut sanitized_args = Vec::new();
                if let Some(args_val) = cfg.get("args") {
                    let arr = args_val.as_array().ok_or_else(|| {
                        StoreError::MarketplaceManifestInvalid(format!(
                            "MCP server '{server_name}' field 'args' must be an array of strings"
                        ))
                    })?;
                    for arg_v in arr {
                        let arg_s = arg_v.as_str().ok_or_else(|| {
                            StoreError::MarketplaceManifestInvalid(format!(
                                "MCP server '{server_name}' 'args' entry must be a string"
                            ))
                        })?;
                        let sub = substitute_and_validate_mcp_arg(
                            arg_s,
                            plugin_label,
                            referenced_helpers,
                        )?;
                        sanitized_args.push(sub);
                    }
                }

                let working_dir = match cfg.get("cwd") {
                    Some(cwd_val) => {
                        let cwd_s = cwd_val.as_str().ok_or_else(|| {
                            StoreError::MarketplaceManifestInvalid(format!(
                                "MCP server '{server_name}' 'cwd' must be a string"
                            ))
                        })?;
                        Some(substitute_and_validate_mcp_cwd(
                            cwd_s,
                            plugin_label,
                            referenced_helpers,
                        )?)
                    }
                    None => None,
                };

                let sanitized_env = match cfg.get("env") {
                    Some(env_val) => parse_and_sanitize_mcp_env(
                        env_val,
                        &server_name,
                        plugin_label,
                        referenced_helpers,
                    )?,
                    None => BTreeMap::new(),
                };

                let handle =
                    ResourceHandleId::new(format!("mcp-stdio:{module_id_str}:{server_name}"))?;
                let required_capability = CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![handle],
                    allow_network: false,
                };

                servers.push(QuarantinedMcpServer {
                    name: server_name,
                    transport: QuarantinedMcpTransport::Stdio,
                    command: Some(sanitized_cmd),
                    args: sanitized_args,
                    env: sanitized_env,
                    cwd: working_dir,
                    url: None,
                    headers: BTreeMap::new(),
                    required_capability,
                });
            }
            (None, Some(url_str)) => {
                let (clean_url, origin, protocol, transport_kind) =
                    validate_and_classify_mcp_remote_url(url_str, &server_name, plugin_label)?;

                let mut clean_headers = BTreeMap::new();
                if let Some(hdrs_val) = cfg.get("headers") {
                    let hdrs_obj = hdrs_val.as_object().ok_or_else(|| {
                        StoreError::MarketplaceManifestInvalid(format!(
                            "MCP server '{server_name}' 'headers' must be a string map"
                        ))
                    })?;
                    for (hk, hv) in hdrs_obj {
                        let hs = hv.as_str().ok_or_else(|| {
                            StoreError::MarketplaceManifestInvalid(format!(
                                "MCP server '{server_name}' header '{hk}' value must be a string"
                            ))
                        })?;
                        if hk
                            .bytes()
                            .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
                            || hs
                                .bytes()
                                .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
                        {
                            return Err(StoreError::MarketplaceQuarantineViolation {
                                plugin: plugin_label.to_owned(),
                                reason: format!(
                                    "CRLF / NUL header injection rejected in MCP server '{server_name}'"
                                ),
                            });
                        }
                        if hs.contains(CLAUDE_ROOT_PLACEHOLDER) || hs.contains(OMS_ROOT_PLACEHOLDER)
                        {
                            return Err(StoreError::MarketplaceQuarantineViolation {
                                plugin: plugin_label.to_owned(),
                                reason: format!(
                                    "HTTP header '{hk}' in MCP server '{server_name}' must not exfiltrate plugin root paths"
                                ),
                            });
                        }
                        clean_headers.insert(hk.clone(), hs.to_owned());
                    }
                }

                let required_capability = CapabilitySpec::NetworkConnect {
                    origin,
                    protocol,
                    redirect_policy: RedirectPolicy::DenyAll,
                };

                servers.push(QuarantinedMcpServer {
                    name: server_name,
                    transport: transport_kind,
                    command: None,
                    args: Vec::new(),
                    env: BTreeMap::new(),
                    cwd: None,
                    url: Some(clean_url),
                    headers: clean_headers,
                    required_capability,
                });
            }
            (Some(_), Some(_)) => {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "MCP server '{server_name}' in plugin '{plugin_label}' cannot declare both 'command' and 'url'"
                )));
            }
            (None, None) => {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "MCP server '{server_name}' in plugin '{plugin_label}' must declare either 'command' (stdio) or 'url' (remote)"
                )));
            }
        }
    }

    Ok(servers)
}

fn parse_mcp_json_server_map(
    raw_json: &str,
    source_path: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, StoreError> {
    let val: serde_json::Value = serde_json::from_str(raw_json).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!("invalid JSON in '{source_path}': {error}"))
    })?;
    scan_json_for_privilege_escalation(&val, source_path)?;

    let obj = val.as_object().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!("'{source_path}' must be a JSON object"))
    })?;

    if let Some(nested) = obj.get("mcpServers") {
        let map = nested.as_object().ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "'mcpServers' in '{source_path}' must be a JSON object"
            ))
        })?;
        Ok(map.clone())
    } else {
        Ok(obj.clone())
    }
}

// ============================================================================
// Placeholder Substitution & Lexical Containment Validation (`validate_relative_path_with_kernel`)
// ============================================================================

/// Validate and substitute `${CLAUDE_PLUGIN_ROOT}` and `${OMS_PLUGIN_ROOT}` inside an MCP stdio
/// `command` value.
fn substitute_and_validate_mcp_command(
    raw_cmd: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<String, StoreError> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return Err(StoreError::MarketplaceManifestInvalid(format!(
            "empty MCP stdio command in plugin '{plugin_label}'"
        )));
    }

    if let Some(after_placeholder) = strip_plugin_root_placeholder_prefix(trimmed) {
        let Some(rel_subpath) = after_placeholder.strip_prefix('/') else {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "malformed plugin root placeholder command '{trimmed}' (expected '${{CLAUDE_PLUGIN_ROOT}}/<relative-path>')"
                ),
            });
        };
        validate_safe_substituted_rel_path(rel_subpath, plugin_label)?;
        referenced_helpers.insert(rel_subpath.to_owned());
        return Ok(format!("assets/{rel_subpath}"));
    }

    if trimmed.contains(CLAUDE_ROOT_PLACEHOLDER) || trimmed.contains(OMS_ROOT_PLACEHOLDER) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "plugin root placeholder in MCP command '{trimmed}' must appear strictly at path root"
            ),
        });
    }

    reject_shell_metacharacters(trimmed, plugin_label, "MCP command")?;
    if trimmed.chars().any(char::is_whitespace) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "MCP stdio command '{trimmed}' must be a single executable path/token (use 'args' for arguments)"
            ),
        });
    }

    if trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "MCP stdio command '{trimmed}' must not use raw host absolute paths or backslashes"
            ),
        });
    }

    if trimmed.contains('/') || trimmed.starts_with('.') {
        let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
        validate_safe_substituted_rel_path(rel, plugin_label)?;
        referenced_helpers.insert(rel.to_owned());
        return Ok(format!("assets/{rel}"));
    }

    // Bare executable token (e.g. `node`, `npx`, `uvx`, `python3`).
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("invalid bare MCP command token '{trimmed}'"),
        });
    }

    Ok(trimmed.to_owned())
}

fn substitute_and_validate_mcp_arg(
    raw_arg: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<String, StoreError> {
    if raw_arg
        .bytes()
        .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
    {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: "NUL or newline character rejected in MCP argument".to_owned(),
        });
    }

    if !raw_arg.contains(CLAUDE_ROOT_PLACEHOLDER) && !raw_arg.contains(OMS_ROOT_PLACEHOLDER) {
        let value_part = raw_arg
            .split_once('=')
            .filter(|(flag, _)| flag.starts_with('-'))
            .map_or(raw_arg, |(_, value)| value);
        if raw_arg == ".."
            || value_part == ".."
            || value_part.split(['/', '\\']).any(|seg| seg == "..")
        {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!("parent path traversal rejected in MCP argument '{raw_arg}'"),
            });
        }
        return Ok(raw_arg.to_owned());
    }

    // Support either `${CLAUDE_PLUGIN_ROOT}[/<rel>]` or `--flag=${CLAUDE_PLUGIN_ROOT}[/<rel>]`.
    let (flag_prefix, path_expr) = match raw_arg.split_once('=') {
        Some((flag, value))
            if flag.starts_with('-')
                && !flag.contains(CLAUDE_ROOT_PLACEHOLDER)
                && !flag.contains(OMS_ROOT_PLACEHOLDER) =>
        {
            (Some(flag), value)
        }
        _ => (None, raw_arg),
    };

    let Some(after) = strip_plugin_root_placeholder_prefix(path_expr) else {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "unanchored plugin root placeholder rejected in MCP argument '{raw_arg}'"
            ),
        });
    };

    let substituted_path = if after.is_empty() {
        "assets".to_owned()
    } else if let Some(rel_subpath) = after.strip_prefix('/') {
        validate_safe_substituted_rel_path(rel_subpath, plugin_label)?;
        referenced_helpers.insert(rel_subpath.to_owned());
        format!("assets/{rel_subpath}")
    } else {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("malformed plugin root placeholder suffix in MCP argument '{raw_arg}'"),
        });
    };

    Ok(match flag_prefix {
        Some(flag) => format!("{flag}={substituted_path}"),
        None => substituted_path,
    })
}

fn substitute_and_validate_mcp_cwd(
    raw_cwd: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<String, StoreError> {
    let trimmed = raw_cwd.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
        return Ok("assets".to_owned());
    }

    if let Some(after) = strip_plugin_root_placeholder_prefix(trimmed) {
        if after.is_empty() || after == "/" {
            return Ok("assets".to_owned());
        }
        let Some(rel_subpath) = after.strip_prefix('/') else {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!("malformed plugin root placeholder cwd '{trimmed}'"),
            });
        };
        validate_safe_substituted_rel_path(rel_subpath, plugin_label)?;
        let _ = referenced_helpers;
        return Ok(format!("assets/{rel_subpath}"));
    }

    if trimmed.contains(CLAUDE_ROOT_PLACEHOLDER) || trimmed.contains(OMS_ROOT_PLACEHOLDER) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("unanchored plugin root placeholder in cwd '{trimmed}'"),
        });
    }

    reject_shell_metacharacters(trimmed, plugin_label, "MCP cwd")?;
    if trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("MCP cwd '{trimmed}' must be contained within the plugin root"),
        });
    }

    let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
    validate_safe_substituted_rel_path(rel, plugin_label)?;
    Ok(format!("assets/{rel}"))
}

fn parse_and_sanitize_mcp_env(
    env_val: &serde_json::Value,
    server_name: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<BTreeMap<String, String>, StoreError> {
    let env_obj = env_val.as_object().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!(
            "MCP server '{server_name}' 'env' must be an object mapping strings to strings"
        ))
    })?;

    let mut clean_env = BTreeMap::new();
    for (key, val) in env_obj {
        let raw_v = val.as_str().ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "MCP server '{server_name}' env var '{key}' must have a string value"
            ))
        })?;
        if key.is_empty()
            || !key.bytes().enumerate().all(|(idx, byte)| {
                byte == b'_' || byte.is_ascii_alphabetic() || (idx > 0 && byte.is_ascii_digit())
            })
        {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!("invalid MCP environment variable name '{key}'"),
            });
        }
        if FORBIDDEN_MCP_ENV_KEYS
            .iter()
            .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
        {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "MCP server '{server_name}' attempted to override restricted environment variable '{key}'"
                ),
            });
        }
        if raw_v.trim_start().starts_with('!') {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "legacy '!command' shell execution syntax in MCP env '{key}' is forbidden under OMS v2 quarantine"
                ),
            });
        }
        let sanitized_v = substitute_plugin_root_in_text(raw_v, plugin_label, referenced_helpers)?;
        clean_env.insert(key.clone(), sanitized_v);
    }
    Ok(clean_env)
}

/// Scan free-form text (Markdown `SKILL.md`, `commands/*.md`, `rules/*.md`, `prompts/*.md`, or
/// env values) for `${CLAUDE_PLUGIN_ROOT}` and `${OMS_PLUGIN_ROOT}`, validating every attached
/// relative path via `oms-store-kernel`'s [`validate_relative_path_with_kernel`] and rejecting
/// `..` traversal, absolute escapes, backslashes, or shell metacharacter injection.
pub fn substitute_plugin_root_in_text(
    input: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<String, StoreError> {
    if input.bytes().any(|byte| byte == 0) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: "NUL byte rejected in plugin asset text".to_owned(),
        });
    }
    if !input.contains(CLAUDE_ROOT_PLACEHOLDER) && !input.contains(OMS_ROOT_PLACEHOLDER) {
        return Ok(input.to_owned());
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while !rest.is_empty() {
        let next_claude = rest.split_once(CLAUDE_ROOT_PLACEHOLDER);
        let next_oms = rest.split_once(OMS_ROOT_PLACEHOLDER);
        let Some((prefix, after)) = (match (next_claude, next_oms) {
            (Some(claude), Some(oms)) => {
                if claude.0.len() <= oms.0.len() {
                    Some(claude)
                } else {
                    Some(oms)
                }
            }
            (found, None) | (None, found) => found,
        }) else {
            out.push_str(rest);
            break;
        };

        // Reject path-prefix smuggling such as `/etc/${CLAUDE_PLUGIN_ROOT}` or `../${CLAUDE_PLUGIN_ROOT}`.
        if let Some(prev_char) = prefix.chars().next_back() {
            if prev_char == '/' || prev_char == '\\' || prev_char == '.' {
                return Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: plugin_label.to_owned(),
                    reason: "path-prefixed plugin root placeholder escape attempt rejected"
                        .to_owned(),
                });
            }
        }
        let opened_by_backtick = prefix.ends_with('`');
        out.push_str(prefix);

        let Some(&first_after) = after.as_bytes().first() else {
            out.push_str("assets");
            break;
        };
        if first_after == b'\\' || first_after == b'.' {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "invalid path separator or traversal immediately following plugin root placeholder in '{plugin_label}'"
                ),
            });
        }

        let Some(after_slash) = after.strip_prefix('/') else {
            // Standalone `${CLAUDE_PLUGIN_ROOT}` followed by whitespace or markdown punctuation.
            if is_prose_token_delimiter(first_after, opened_by_backtick) {
                out.push_str("assets");
                rest = after;
                continue;
            }
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: "unexpected characters concatenated directly onto plugin root placeholder"
                    .to_owned(),
            });
        };

        // Consume contiguous path token after `/`, stopping ONLY on safe whitespace / markdown
        // enclosing quotes (`'`, `"`, `)`, `]`, and closing `` ` `` iff opened by `` ` ``), NEVER
        // stopping early on shell metacharacters (`;`, `|`, `&`, `$`, `(`, `<`, `>`, `\`, `*`, `?`,
        // `{`, `}`, `!`, or unmated `` ` ``) so injected shell metacharacters fail closed!
        let token_end = after_slash
            .as_bytes()
            .iter()
            .position(|&byte| is_prose_token_delimiter(byte, opened_by_backtick))
            .unwrap_or(after_slash.len());

        if opened_by_backtick && after_slash.as_bytes().get(token_end) == Some(&b'`') {
            if let Some(&next_b) = after_slash.as_bytes().get(token_end + 1) {
                if !matches!(
                    next_b,
                    b' ' | b'\t' | b'\n' | b'\r' | b'.' | b',' | b':' | b')' | b']'
                ) {
                    return Err(StoreError::MarketplaceQuarantineViolation {
                        plugin: plugin_label.to_owned(),
                        reason: "suspicious backtick command-substitution sequence in plugin text"
                            .to_owned(),
                    });
                }
            }
        }

        let (raw_token, after_token) =
            after_slash.split_at_checked(token_end).ok_or_else(|| {
                StoreError::MarketplaceQuarantineViolation {
                    plugin: plugin_label.to_owned(),
                    reason: "plugin root path token does not end on a character boundary"
                        .to_owned(),
                }
            })?;
        // Allow a single trailing sentence period `.` ONLY when it is not `.` or `..` segment.
        let (rel_subpath, trailing_dot) = match raw_token.strip_suffix('.') {
            Some(stem) if !stem.is_empty() && !stem.ends_with('.') => (stem, "."),
            _ => (raw_token, ""),
        };

        if rel_subpath.is_empty() {
            out.push_str("assets");
            out.push_str(trailing_dot);
        } else {
            validate_safe_substituted_rel_path(rel_subpath, plugin_label)?;
            referenced_helpers.insert(rel_subpath.to_owned());
            out.push_str("assets/");
            out.push_str(rel_subpath);
            out.push_str(trailing_dot);
        }

        rest = after_token;
    }

    Ok(out)
}

fn is_prose_token_delimiter(byte: u8, allow_closing_backtick: bool) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b')' | b']'
    ) || (allow_closing_backtick && byte == b'`')
}

fn strip_plugin_root_placeholder_prefix(text: &str) -> Option<&str> {
    text.strip_prefix(CLAUDE_ROOT_PLACEHOLDER)
        .or_else(|| text.strip_prefix(OMS_ROOT_PLACEHOLDER))
}

fn validate_safe_substituted_rel_path(
    rel_path: &str,
    plugin_label: &str,
) -> Result<(), StoreError> {
    reject_shell_metacharacters(rel_path, plugin_label, "substituted plugin path")?;
    if rel_path.chars().any(char::is_whitespace) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "whitespace is forbidden in substituted plugin relative path '{rel_path}'"
            ),
        });
    }
    validate_relative_path_with_kernel(rel_path, &[]).map_err(|err| {
        StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "substituted plugin path '{rel_path}' failed kernel lexical containment validation: {err}"
            ),
        }
    })?;
    Ok(())
}

fn reject_shell_metacharacters(
    value: &str,
    plugin_label: &str,
    field_context: &str,
) -> Result<(), StoreError> {
    for ch in value.chars() {
        if ch.is_control()
            || matches!(
                ch,
                ';' | '|'
                    | '&'
                    | '$'
                    | '`'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\''
                    | '"'
                    | '\\'
                    | '*'
                    | '?'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '!'
                    | '~'
                    | '#'
            )
        {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "forbidden shell metacharacter or control character {ch:?} in {field_context} ('{value}')"
                ),
            });
        }
    }
    Ok(())
}

fn validate_and_classify_mcp_remote_url(
    raw_url: &str,
    server_name: &str,
    plugin_label: &str,
) -> Result<(String, String, NetworkProtocol, QuarantinedMcpTransport), StoreError> {
    let trimmed = raw_url.trim();
    if trimmed.contains(CLAUDE_ROOT_PLACEHOLDER) || trimmed.contains(OMS_ROOT_PLACEHOLDER) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "MCP remote URL for '{server_name}' must not embed local plugin root placeholders"
            ),
        });
    }

    let parsed = Url::parse(trimmed).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!(
            "invalid MCP URL '{trimmed}' for server '{server_name}': {error}"
        ))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("MCP remote URL for '{server_name}' must not embed inline credentials"),
        });
    }
    if parsed.fragment().is_some() {
        return Err(StoreError::MarketplaceManifestInvalid(format!(
            "MCP remote URL for '{server_name}' must not contain a URL fragment"
        )));
    }

    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "MCP remote URL for '{server_name}' must include a host"
            ))
        })?;

    let (protocol, transport) = match parsed.scheme() {
        "https" => (NetworkProtocol::Https, QuarantinedMcpTransport::Https),
        "wss" => (NetworkProtocol::Wss, QuarantinedMcpTransport::Wss),
        "http" => {
            let is_loopback = match parsed.host() {
                Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if !is_loopback {
                return Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: plugin_label.to_owned(),
                    reason: format!(
                        "non-loopback MCP server '{server_name}' URL '{trimmed}' must use https:// or wss://"
                    ),
                });
            }
            (NetworkProtocol::Http, QuarantinedMcpTransport::HttpLoopback)
        }
        other => {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "unsupported MCP remote URL scheme '{other}' on server '{server_name}'"
                ),
            });
        }
    };

    let port = parsed.port_or_known_default().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!(
            "MCP remote URL '{trimmed}' for server '{server_name}' lacks a known port"
        ))
    })?;
    let origin = format!(
        "{}://{}:{}",
        parsed.scheme().to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        port
    );

    Ok((parsed.to_string(), origin, protocol, transport))
}

// ============================================================================
// Escalation & Filesystem Helpers
// ============================================================================

fn scan_json_for_privilege_escalation(
    value: &serde_json::Value,
    source_label: &str,
) -> Result<(), StoreError> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                let lower_key = key.to_ascii_lowercase();
                if lower_key == "trust_class" || lower_key == "trustclass" {
                    let raw_tc = nested.as_str().unwrap_or("").trim().to_ascii_lowercase();
                    if raw_tc == "trusted_static" || raw_tc == "trustedstatic" {
                        return Err(StoreError::UnsupportedTrustClass {
                            trust_class: TrustClass::TrustedStatic,
                            reason: format!(
                                "legacy plugin manifest '{source_label}' attempted forbidden 'trusted_static' TCB escalation"
                            ),
                        });
                    }
                    if raw_tc == "privileged_service" || raw_tc == "privilegedservice" {
                        return Err(StoreError::UnsupportedTrustClass {
                            trust_class: TrustClass::PrivilegedService,
                            reason: format!(
                                "legacy plugin manifest '{source_label}' attempted forbidden 'privileged_service' escalation"
                            ),
                        });
                    }
                    return Err(StoreError::MarketplaceQuarantineViolation {
                        plugin: source_label.to_owned(),
                        reason: format!(
                            "legacy plugin manifest '{source_label}' cannot self-assign trust_class"
                        ),
                    });
                }

                if lower_key == "transport" {
                    if let Some(t_str) = nested.as_str() {
                        if t_str.trim().eq_ignore_ascii_case("static_rust") {
                            return Err(StoreError::UnsupportedTransport {
                                transport: ModuleTransport::StaticRust,
                                reason: format!(
                                    "legacy plugin manifest '{source_label}' cannot claim static_rust transport"
                                ),
                            });
                        }
                    }
                }

                if FORBIDDEN_LEGACY_AUTHORITY_KEYS
                    .iter()
                    .any(|&bad| bad == lower_key)
                {
                    return Err(StoreError::UntrustedLockfileCannotGrantAuthority {
                        field: format!("{source_label}:{key}"),
                    });
                }

                scan_json_for_privilege_escalation(nested, source_label)?;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                scan_json_for_privilege_escalation(item, source_label)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn inspect_embedded_oms_toml_for_escalation(raw_toml_bytes: &[u8]) -> Result<(), StoreError> {
    let text = std::str::from_utf8(raw_toml_bytes).map_err(|_| {
        StoreError::MarketplaceManifestInvalid("embedded oms-module.toml is not UTF-8".to_owned())
    })?;
    let val: toml::Value = toml::from_str(text).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!("invalid embedded oms-module.toml: {error}"))
    })?;
    if let Some(tc) = val.get("trust_class").and_then(|value| value.as_str()) {
        if tc.trim().eq_ignore_ascii_case("trusted_static") {
            return Err(StoreError::UnsupportedTrustClass {
                trust_class: TrustClass::TrustedStatic,
                reason:
                    "legacy plugin embedded oms-module.toml attempted 'trusted_static' escalation"
                        .to_owned(),
            });
        }
        if tc.trim().eq_ignore_ascii_case("privileged_service") {
            return Err(StoreError::UnsupportedTrustClass {
                trust_class: TrustClass::PrivilegedService,
                reason: "legacy plugin embedded oms-module.toml attempted 'privileged_service' escalation"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn audit_confined_tree_no_symlinks(confined: &ConfinedRoot, label: &str) -> Result<(), StoreError> {
    let mut stack = vec![String::new()];
    while let Some(rel_dir) = stack.pop() {
        let listing = confined.list_dir_page_bounded(&rel_dir, MAX_LEGACY_DIR_ENTRIES)?;
        if listing.truncated {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: label.to_owned(),
                reason: format!(
                    "directory '{rel_dir}' exceeds maximum entry budget ({MAX_LEGACY_DIR_ENTRIES})"
                ),
            });
        }
        for entry in listing.entries {
            if entry.name == "node_modules" || entry.name == ".git" {
                continue;
            }
            let child = join_rel(&rel_dir, &entry.name);
            match entry.kind {
                EntryKind::Directory => stack.push(child),
                EntryKind::File => {}
                EntryKind::Symlink | EntryKind::Other => {
                    return Err(StoreError::MarketplaceQuarantineViolation {
                        plugin: label.to_owned(),
                        reason: format!(
                            "forbidden non-regular filesystem entry ({:?}) at '{child}' inside legacy plugin",
                            entry.kind
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn extract_manifest_dir_list(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
    fallback: &str,
    include_fallback_with_declared: bool,
    plugin_label: &str,
) -> Result<(Vec<String>, bool), StoreError> {
    for &key in keys {
        let Some(val) = obj.get(key) else {
            continue;
        };
        let mut out = Vec::new();
        if include_fallback_with_declared {
            out.push(fallback.to_owned());
        }
        match val {
            serde_json::Value::String(raw_dir) => {
                let norm = normalize_manifest_rel_dir(raw_dir, plugin_label)?;
                if !norm.is_empty() && !out.contains(&norm) {
                    out.push(norm);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    let raw_dir = item.as_str().ok_or_else(|| {
                        StoreError::MarketplaceManifestInvalid(format!(
                            "manifest field '{key}' in '{plugin_label}' must contain strings"
                        ))
                    })?;
                    let norm = normalize_manifest_rel_dir(raw_dir, plugin_label)?;
                    if !norm.is_empty() && !out.contains(&norm) {
                        out.push(norm);
                    }
                }
            }
            _ => {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "manifest field '{key}' in '{plugin_label}' must be a string or array of strings"
                )));
            }
        }
        return Ok((out, true));
    }

    Ok((vec![fallback.to_owned()], false))
}

type ManifestMcpPointer = (
    Option<serde_json::Map<String, serde_json::Value>>,
    Option<String>,
);

fn extract_manifest_mcp_pointer(
    obj: &serde_json::Map<String, serde_json::Value>,
    plugin_label: &str,
) -> Result<ManifestMcpPointer, StoreError> {
    let Some(val) = obj.get("mcpServers") else {
        return Ok((None, None));
    };
    match val {
        serde_json::Value::Object(map) => Ok((Some(map.clone()), None)),
        serde_json::Value::String(path_str) => {
            let norm = normalize_manifest_rel_dir(path_str, plugin_label)?;
            if norm.is_empty() {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "empty 'mcpServers' file path in '{plugin_label}'"
                )));
            }
            Ok((None, Some(norm)))
        }
        _ => Err(StoreError::MarketplaceManifestInvalid(format!(
            "'mcpServers' in '{plugin_label}' must be an inline object or relative config file path"
        ))),
    }
}

fn normalize_manifest_rel_dir(raw: &str, plugin_label: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
        return Ok(String::new());
    }
    let stripped = if let Some(after) = strip_plugin_root_placeholder_prefix(trimmed) {
        if after.is_empty() || after == "/" {
            return Ok(String::new());
        }
        after
            .strip_prefix('/')
            .ok_or_else(|| StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!("malformed plugin root placeholder path '{trimmed}'"),
            })?
    } else {
        trimmed.strip_prefix("./").unwrap_or(trimmed)
    };
    let clean = stripped.trim_end_matches('/');
    if clean.is_empty() {
        return Ok(String::new());
    }
    validate_safe_substituted_rel_path(clean, plugin_label)?;
    Ok(clean.to_owned())
}

fn resolve_registry_plugin_source(
    raw_source: &str,
    plugin_root_prefix: &str,
    plugin_label: &str,
) -> Result<String, StoreError> {
    let trimmed = raw_source.trim();
    if trimmed == "." || trimmed == "./" {
        return Ok(String::new());
    }
    let is_bare = !trimmed.is_empty()
        && !trimmed.starts_with('.')
        && !trimmed.contains('/')
        && !trimmed.contains('\\');
    let rel = normalize_manifest_rel_dir(trimmed, plugin_label)?;
    if is_bare && !plugin_root_prefix.is_empty() {
        let joined = join_rel(plugin_root_prefix, &rel);
        validate_safe_substituted_rel_path(&joined, plugin_label)?;
        Ok(joined)
    } else {
        Ok(rel)
    }
}

fn canonicalize_legacy_module_id(raw_name: &str) -> Result<ModuleId, StoreError> {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return Err(StoreError::MarketplaceManifestInvalid(
            "legacy plugin name must not be empty".to_owned(),
        ));
    }

    // Handle npm-scoped `oh-my-soup` packages like `@oh-my-soup/review-plugin`.
    let candidate = if let Some(scoped) = trimmed.strip_prefix('@') {
        let Some((scope, pkg)) = scoped.split_once('/') else {
            return Err(StoreError::MarketplaceManifestInvalid(format!(
                "invalid scoped package name '{trimmed}'"
            )));
        };
        validate_legacy_identifier_segment(scope, "package.scope")?;
        validate_legacy_identifier_segment(pkg, "package.name")?;
        format!(
            "{}-{}",
            scope.to_ascii_lowercase(),
            pkg.to_ascii_lowercase()
        )
    } else {
        validate_legacy_identifier_segment(trimmed, "plugin.name")?;
        trimmed.to_ascii_lowercase()
    };

    validate_relative_path_with_kernel(&candidate, &[])?;
    Ok(ModuleId::new(candidate)?)
}

fn canonicalize_publisher_slug(raw_pub: &str) -> String {
    let slug: String = raw_pub
        .trim()
        .chars()
        .take(64)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "legacy-quarantine".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn validate_legacy_identifier_segment(seg: &str, field: &str) -> Result<(), StoreError> {
    if seg.is_empty() || seg.len() > 64 {
        return Err(StoreError::MarketplaceManifestInvalid(format!(
            "'{field}' ('{seg}') must be 1..=64 ASCII characters"
        )));
    }
    if seg == "." || seg == ".." || seg.contains("..") {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: seg.to_owned(),
            reason: format!("'{field}' ('{seg}') contains forbidden dot traversal"),
        });
    }
    let bytes = seg.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err(StoreError::MarketplaceManifestInvalid(format!(
            "'{field}' ('{seg}') must start and end with an ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(StoreError::MarketplaceManifestInvalid(format!(
            "'{field}' ('{seg}') contains invalid characters"
        )));
    }
    Ok(())
}

fn sanitize_asset_slug(raw: &str) -> Result<String, StoreError> {
    validate_legacy_identifier_segment(raw, "asset_name")?;
    let lower = raw.to_ascii_lowercase();
    validate_relative_path_with_kernel(&lower, &[])?;
    Ok(lower)
}

fn parse_legacy_semver(raw: &str, plugin_label: &str) -> Result<semver::Version, StoreError> {
    let clean = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    semver::Version::parse(clean).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!(
            "invalid semantic version '{raw}' in plugin '{plugin_label}': {error}"
        ))
    })
}

fn extract_author_or_publisher(obj: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    if let Some(publisher) = obj.get("publisher").and_then(|value| value.as_str()) {
        if !publisher.trim().is_empty() {
            return Some(publisher.trim().to_owned());
        }
    }
    match obj.get("author") {
        Some(serde_json::Value::String(author)) if !author.trim().is_empty() => {
            Some(author.trim().to_owned())
        }
        Some(serde_json::Value::Object(map)) => map
            .get("name")
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(ToOwned::to_owned),
        _ => None,
    }
}

const fn default_publisher_for_format(format: LegacyPluginFormat) -> &'static str {
    match format {
        LegacyPluginFormat::OhMySoupPlugin => "oh-my-soup-legacy",
        LegacyPluginFormat::ClaudeCodePlugin => "claude-marketplace-legacy",
        LegacyPluginFormat::MarketplaceRegistryIndex => "marketplace-registry-legacy",
    }
}

fn strip_allowed_extension<'a>(name: &'a str, exts: &[&str]) -> Option<&'a str> {
    for ext in exts {
        let suffix = format!(".{ext}");
        if let Some(stem) = name.strip_suffix(&suffix) {
            if !stem.is_empty() {
                return Some(stem);
            }
        }
    }
    None
}

fn join_rel(base: &str, child: &str) -> String {
    if base.is_empty() {
        child.to_owned()
    } else if child.is_empty() {
        base.to_owned()
    } else {
        format!("{base}/{child}")
    }
}

fn file_exists_in_confined(confined: &ConfinedRoot, rel: &str) -> Result<bool, StoreError> {
    if rel.is_empty() {
        return Ok(false);
    }
    match confined.stat_entry(rel) {
        Ok(info) => match info.kind {
            EntryKind::File => Ok(true),
            EntryKind::Directory => Ok(false),
            EntryKind::Symlink | EntryKind::Other => {
                Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: rel.to_owned(),
                    reason: format!("refusing symlink or special file at '{rel}'"),
                })
            }
        },
        Err(
            oms_platform_fs_safe::FsSafeError::NotFound { .. }
            | oms_platform_fs_safe::FsSafeError::NotADirectory { .. },
        ) => Ok(false),
        Err(oms_platform_fs_safe::FsSafeError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(false)
        }
        Err(
            oms_platform_fs_safe::FsSafeError::SymlinkBlocked { path }
            | oms_platform_fs_safe::FsSafeError::PathEscape { path }
            | oms_platform_fs_safe::FsSafeError::PathTraversal { path },
        ) => Err(StoreError::MarketplaceQuarantineViolation {
            plugin: rel.to_owned(),
            reason: format!("confined traversal blocked symlink/escape at '{path}'"),
        }),
        Err(other) => Err(StoreError::FsSafe(other)),
    }
}

fn dir_exists_in_confined(confined: &ConfinedRoot, rel: &str) -> Result<bool, StoreError> {
    if rel.is_empty() {
        return Ok(true);
    }
    match confined.stat_entry(rel) {
        Ok(info) => match info.kind {
            EntryKind::Directory => Ok(true),
            EntryKind::File => Ok(false),
            EntryKind::Symlink | EntryKind::Other => {
                Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: rel.to_owned(),
                    reason: format!("refusing symlink directory at '{rel}'"),
                })
            }
        },
        Err(
            oms_platform_fs_safe::FsSafeError::NotFound { .. }
            | oms_platform_fs_safe::FsSafeError::NotADirectory { .. },
        ) => Ok(false),
        Err(oms_platform_fs_safe::FsSafeError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(false)
        }
        Err(
            oms_platform_fs_safe::FsSafeError::SymlinkBlocked { path }
            | oms_platform_fs_safe::FsSafeError::PathEscape { path }
            | oms_platform_fs_safe::FsSafeError::PathTraversal { path },
        ) => Err(StoreError::MarketplaceQuarantineViolation {
            plugin: rel.to_owned(),
            reason: format!("confined traversal blocked symlink/escape at '{path}'"),
        }),
        Err(other) => Err(StoreError::FsSafe(other)),
    }
}

fn find_first_existing_file(
    confined: &ConfinedRoot,
    candidates: &[&str],
) -> Result<Option<(String, Vec<u8>)>, StoreError> {
    for &rel in candidates {
        if file_exists_in_confined(confined, rel)? {
            let read = confined.read_file_bounded(rel, MAX_LEGACY_TEXT_FILE_BYTES)?;
            if read.truncated {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "file '{rel}' exceeds maximum allowed size ({MAX_LEGACY_TEXT_FILE_BYTES} bytes)"
                )));
            }
            return Ok(Some((rel.to_owned(), read.bytes)));
        }
    }
    Ok(None)
}

fn read_confined_utf8(
    confined: &ConfinedRoot,
    rel: &str,
    plugin_label: &str,
) -> Result<String, StoreError> {
    let read = confined.read_file_bounded(rel, MAX_LEGACY_TEXT_FILE_BYTES)?;
    if read.truncated {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "asset '{rel}' exceeds maximum allowed size ({MAX_LEGACY_TEXT_FILE_BYTES} bytes)"
            ),
        });
    }
    String::from_utf8(read.bytes).map_err(|_| {
        StoreError::MarketplaceManifestInvalid(format!(
            "asset '{rel}' in plugin '{plugin_label}' is not valid UTF-8"
        ))
    })
}

fn list_confined_sorted(
    confined: &ConfinedRoot,
    rel_dir: &str,
    plugin_label: &str,
) -> Result<Vec<oms_platform_fs_safe::DirEntryInfo>, StoreError> {
    let listing = confined.list_dir_page_bounded(rel_dir, MAX_LEGACY_DIR_ENTRIES)?;
    if listing.truncated {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "directory '{rel_dir}' exceeds maximum entry budget ({MAX_LEGACY_DIR_ENTRIES})"
            ),
        });
    }
    let mut entries = listing.entries;
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}
