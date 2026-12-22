//! Imports a legacy plugin and packages it as a confined module.

use std::{
    collections::BTreeSet,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_contracts::{
    CapabilitySpec, ContractSlot, InterfaceDeclaration, MANIFEST_SCHEMA_VERSION, ModuleManifest,
    ModuleTransport, PublisherId, RelativeResourcePath, StoreTrustRootId, TrustClass,
};
use oms_platform_fs_safe::{ConfinedRoot, ExtractLimits, extract_tar_gz_confined};

use super::{
    assets::{load_quarantined_markdown_dir_group, load_quarantined_skills},
    confined_files::{
        MAX_LEGACY_BUNDLED_FILE_BYTES, audit_confined_tree_no_symlinks, file_exists_in_confined,
        find_first_existing_file, join_rel,
    },
    identifiers::{canonicalize_legacy_module_id, canonicalize_publisher_slug},
    mcp_servers::load_quarantined_mcp_servers,
    plugin_manifest::load_normalized_legacy_manifest,
    privilege_scan::inspect_embedded_oms_toml_for_escalation,
    quarantine::{
        LegacyPluginFormat, QUARANTINE_BUNDLE_ENTRYPOINT, QuarantinedBundleDocument,
        QuarantinedMarketplacePackage,
    },
    registry::{
        MarketplaceRegistryPluginEntry, parse_marketplace_registry_bytes,
        parse_marketplace_registry_index, select_registry_entry,
    },
};
use crate::{
    error::StoreError,
    installer::StagingGuard,
    trust::{
        STORE_INDEX_FILENAME, STORE_INDEX_SIG_FILENAME, SignedTargetEntry, StoreKeypair,
        TrustedStoreRoot, current_target_triple, package_module_tar_gz, sign_local_store,
        write_packaged_artifact_to_store,
    },
    tuf::{validate_archive_with_kernel, validate_relative_path_with_kernel},
};

static ARCHIVE_IMPORT_SEQ: AtomicU64 = AtomicU64::new(1);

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
