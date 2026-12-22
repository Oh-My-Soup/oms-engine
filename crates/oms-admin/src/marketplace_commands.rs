//! `store import-marketplace`: packages a legacy marketplace plugin into a local store.

use std::{fs, path::Path};

use oms_contracts::{ModuleTransport, PublisherId, StoreTrustRootId, TrustClass};
use oms_store::{
    LegacyPluginFormat, STORE_INDEX_FILENAME, StoreIndex, import_legacy_marketplace_plugin,
    import_legacy_marketplace_plugin_with_options, package_quarantined_plugin_to_store,
};
use serde::Serialize;

use crate::{
    AdminResult,
    json_output::{print_json, print_line},
    signing_keys::load_store_keypair,
    store_access::{now_unix_secs, parse_trust_root_id},
};

/// Options of `store import-marketplace`.
#[derive(Debug)]
pub struct ImportMarketplaceRequest<'a> {
    pub plugin_dir: &'a Path,
    pub store_dir: &'a Path,
    pub secret_key_file: &'a Path,
    pub publisher_id: Option<&'a str>,
    /// Defaults to the trust root of an existing store index, then to `oms-quarantine-store`.
    pub trust_root_id: Option<&'a str>,
    /// Selects one plugin of a registry with several.
    pub plugin_name: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct ImportMarketplaceOutput<'a> {
    trust_root_id: &'a str,
    public_key_hex: String,
    store_dir: &'a Path,
    index_path: &'a Path,
    signature_path: &'a Path,
    source_format: LegacyPluginFormat,
    legacy_plugin_name: String,
    marketplace_name: Option<String>,
    module_id: &'a str,
    publisher_id: &'a str,
    version: String,
    target_triple: &'a str,
    trust_class: TrustClass,
    transport: ModuleTransport,
    artifact_digest: &'a str,
    manifest_sha256: &'a str,
    archive_rel_path: &'a str,
    entrypoint_rel_path: &'a str,
    skills_count: usize,
    commands_count: usize,
    rules_count: usize,
    prompts_count: usize,
    mcp_servers_count: usize,
    required_capabilities_count: usize,
}

/// Quarantine a legacy plugin, package it into a local store and sign the index.
pub fn import_marketplace(
    request: &ImportMarketplaceRequest<'_>,
    json_output: bool,
) -> AdminResult<()> {
    let keypair = load_store_keypair("--secret-key-file", request.secret_key_file)?;
    let publisher_override = request
        .publisher_id
        .map(|raw| PublisherId::new(raw.trim()))
        .transpose()
        .map_err(|error| format!("invalid --publisher-id: {error}"))?;
    let trust_root_id = match request.trust_root_id {
        Some(raw_root) => parse_trust_root_id("--trust-root-id", raw_root)?,
        None => existing_or_default_trust_root(request.store_dir)?,
    };

    let quarantined = if request.plugin_name.is_none() && publisher_override.is_none() {
        import_legacy_marketplace_plugin(request.plugin_dir)
    } else {
        import_legacy_marketplace_plugin_with_options(
            request.plugin_dir,
            request.plugin_name,
            publisher_override.as_ref(),
        )
    }
    .map_err(|error| format!("legacy marketplace plugin quarantine failed: {error}"))?;

    let (trusted_root, signed_target) = package_quarantined_plugin_to_store(
        &quarantined,
        request.store_dir,
        trust_root_id.clone(),
        &keypair,
        now_unix_secs(),
    )
    .map_err(|error| format!("failed to package quarantined plugin into signed store: {error}"))?;

    let index_path = trusted_root.index_path();
    let signature_path = trusted_root.signature_path();
    let out = ImportMarketplaceOutput {
        trust_root_id: trust_root_id.as_str(),
        public_key_hex: keypair.public_key_hex(),
        store_dir: request.store_dir,
        index_path: &index_path,
        signature_path: &signature_path,
        source_format: quarantined.source_format,
        legacy_plugin_name: quarantined.legacy_plugin_name,
        marketplace_name: quarantined.marketplace_name,
        module_id: signed_target.module_id.as_str(),
        publisher_id: signed_target.publisher_id.as_str(),
        version: signed_target.version.to_string(),
        target_triple: signed_target.target_triple.as_str(),
        trust_class: signed_target.trust_class,
        transport: signed_target.transport,
        artifact_digest: signed_target.artifact_digest.as_hex(),
        manifest_sha256: signed_target.manifest_sha256.as_hex(),
        archive_rel_path: signed_target.archive_rel_path.as_str(),
        entrypoint_rel_path: signed_target.entrypoint_rel_path.as_str(),
        skills_count: quarantined.skills.len(),
        commands_count: quarantined.commands.len(),
        rules_count: quarantined.rules.len(),
        prompts_count: quarantined.prompts.len(),
        mcp_servers_count: quarantined.mcp_servers.len(),
        required_capabilities_count: quarantined.required_capabilities.len(),
    };

    if json_output {
        print_json(&out)?;
    } else {
        print_import_summary(&out)?;
    }
    Ok(())
}

fn existing_or_default_trust_root(store_dir: &Path) -> AdminResult<StoreTrustRootId> {
    let existing_index_path = store_dir.join(STORE_INDEX_FILENAME);
    if !existing_index_path.exists() {
        return StoreTrustRootId::new("oms-quarantine-store")
            .map_err(|error| format!("internal trust root ID error: {error}"));
    }
    let raw_idx = fs::read(&existing_index_path).map_err(|error| {
        format!(
            "failed to read existing `{}`: {error}",
            existing_index_path.display()
        )
    })?;
    let parsed_idx: StoreIndex = serde_json::from_slice(&raw_idx).map_err(|error| {
        format!(
            "failed to parse existing `{}`: {error}",
            existing_index_path.display()
        )
    })?;
    Ok(parsed_idx.store_trust_root_id)
}

fn print_import_summary(out: &ImportMarketplaceOutput<'_>) -> AdminResult<()> {
    print_line(format_args!(
        "Imported & quarantined legacy marketplace plugin:"
    ))?;
    print_line(format_args!(
        "  legacy_plugin    : {} ({:?})",
        out.legacy_plugin_name, out.source_format
    ))?;
    print_line(format_args!(
        "  module           : {}@{}",
        out.module_id, out.version
    ))?;
    print_line(format_args!("  publisher_id     : {}", out.publisher_id))?;
    print_line(format_args!("  trust_class      : {:?}", out.trust_class))?;
    print_line(format_args!("  trust_root       : {}", out.trust_root_id))?;
    print_line(format_args!("  artifact_sha256  : {}", out.artifact_digest))?;
    print_line(format_args!("  manifest_sha256  : {}", out.manifest_sha256))?;
    print_line(format_args!(
        "  assets           : skills={}, commands={}, rules={}, prompts={}, mcp_servers={}",
        out.skills_count,
        out.commands_count,
        out.rules_count,
        out.prompts_count,
        out.mcp_servers_count
    ))?;
    print_line(format_args!(
        "  index_path       : {}",
        out.index_path.display()
    ))?;
    Ok(())
}
