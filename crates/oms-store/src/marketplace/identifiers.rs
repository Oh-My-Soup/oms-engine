//! Names, slugs and versions of legacy plugins in canonical form.

use oms_contracts::ModuleId;

use super::quarantine::LegacyPluginFormat;
use crate::{error::StoreError, tuf::validate_relative_path_with_kernel};

pub(super) fn canonicalize_legacy_module_id(raw_name: &str) -> Result<ModuleId, StoreError> {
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

pub(super) fn canonicalize_publisher_slug(raw_pub: &str) -> String {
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

pub(super) fn validate_legacy_identifier_segment(seg: &str, field: &str) -> Result<(), StoreError> {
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

pub(super) fn sanitize_asset_slug(raw: &str) -> Result<String, StoreError> {
    validate_legacy_identifier_segment(raw, "asset_name")?;
    let lower = raw.to_ascii_lowercase();
    validate_relative_path_with_kernel(&lower, &[])?;
    Ok(lower)
}

pub(super) fn parse_legacy_semver(
    raw: &str,
    plugin_label: &str,
) -> Result<semver::Version, StoreError> {
    let clean = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    semver::Version::parse(clean).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!(
            "invalid semantic version '{raw}' in plugin '{plugin_label}': {error}"
        ))
    })
}

pub(super) fn extract_author_or_publisher(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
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

pub(super) const fn default_publisher_for_format(format: LegacyPluginFormat) -> &'static str {
    match format {
        LegacyPluginFormat::OhMySoupPlugin => "oh-my-soup-legacy",
        LegacyPluginFormat::ClaudeCodePlugin => "claude-marketplace-legacy",
        LegacyPluginFormat::MarketplaceRegistryIndex => "marketplace-registry-legacy",
    }
}

pub(super) fn strip_allowed_extension<'a>(name: &'a str, exts: &[&str]) -> Option<&'a str> {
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
