//! The marketplace index that lists several plugins.

use std::{collections::BTreeSet, path::Path};

use oms_platform_fs_safe::ConfinedRoot;
use serde::{Deserialize, Serialize};

use super::{
    confined_files::{audit_confined_tree_no_symlinks, find_first_existing_file, join_rel},
    identifiers::{
        extract_author_or_publisher, parse_legacy_semver, validate_legacy_identifier_segment,
    },
    plugin_manifest::normalize_manifest_rel_dir,
    plugin_root::validate_safe_substituted_rel_path,
    privilege_scan::scan_json_for_privilege_escalation,
};
use crate::error::StoreError;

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

pub(super) fn parse_marketplace_registry_bytes(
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

pub(super) fn select_registry_entry<'a>(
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
