//! Reads `plugin.json` and the `oms` object of `package.json` into one form.

use oms_platform_fs_safe::ConfinedRoot;

use super::{
    confined_files::{find_first_existing_file, join_rel},
    identifiers::{default_publisher_for_format, extract_author_or_publisher, parse_legacy_semver},
    plugin_root::{strip_plugin_root_placeholder_prefix, validate_safe_substituted_rel_path},
    privilege_scan::scan_json_for_privilege_escalation,
    quarantine::LegacyPluginFormat,
    registry::MarketplaceRegistryPluginEntry,
};
use crate::error::StoreError;

#[derive(Debug)]
pub(super) struct NormalizedLegacyManifest {
    pub(super) name: String,
    pub(super) version: semver::Version,
    pub(super) description: String,
    pub(super) publisher: String,
    pub(super) skill_dirs: Vec<String>,
    pub(super) skills_declared: bool,
    pub(super) command_dirs: Vec<String>,
    pub(super) rule_dirs: Vec<String>,
    pub(super) prompt_dirs: Vec<String>,
    pub(super) inline_mcp_servers: Option<serde_json::Map<String, serde_json::Value>>,
    pub(super) mcp_config_rel_path: Option<String>,
}

pub(super) fn load_normalized_legacy_manifest(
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

pub(super) fn normalize_manifest_rel_dir(
    raw: &str,
    plugin_label: &str,
) -> Result<String, StoreError> {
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
