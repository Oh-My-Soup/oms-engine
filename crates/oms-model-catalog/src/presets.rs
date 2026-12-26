//! Named [`ModelPreset`] registry supporting `/modelpreset` and `--preset`.

use std::{collections::BTreeMap, fmt, fs, path::Path};

use oms_contracts::{EffortPolicy, ModelPreset, ModelPresetName, ThinkingEffort};
use oms_platform_fs_safe::ConfinedRoot;
use oms_platform_user::private;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, SeqAccess, Visitor},
};

use crate::{
    effort::{ClampedEffortResult, clamp_effort_for_model, parse_effort_label},
    error::CatalogError,
    role_resolver::{ModelRoleResolver, ResolvedModelSelection},
    yaml::parse_yaml_to_json_unique_keys,
};

/// Hard upper bound on presets tracked in one [`ModelPresetRegistry`] (`CS-37`).
pub const MAX_MODEL_PRESETS: usize = 256;

/// Hard upper bound on a single serialized presets file on disk (`512 KiB`, `CS-37`).
pub const MAX_PRESETS_FILE_BYTES: usize = 512 * 1024;

/// Resolved model selection + clamped effort produced by resolving a [`ModelPreset`] against a
/// [`ModelRoleResolver`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedModelPreset {
    pub preset: ModelPreset,
    pub selection: ResolvedModelSelection,
    pub clamped_effort: ClampedEffortResult,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetFileDocument {
    #[serde(deserialize_with = "deserialize_bounded_presets")]
    presets: Vec<ModelPreset>,
}

fn deserialize_bounded_presets<'de, D>(deserializer: D) -> Result<Vec<ModelPreset>, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoundedPresetsVisitor;

    impl<'de> Visitor<'de> for BoundedPresetsVisitor {
        type Value = Vec<ModelPreset>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                formatter,
                "a sequence of at most {MAX_MODEL_PRESETS} model presets"
            )
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            if let Some(hint) = seq.size_hint() {
                if hint > MAX_MODEL_PRESETS {
                    return Err(de::Error::custom(format!(
                        "model preset sequence exceeds limit ({MAX_MODEL_PRESETS})"
                    )));
                }
            }
            let cap = seq.size_hint().unwrap_or(0).min(MAX_MODEL_PRESETS);
            let mut out = Vec::with_capacity(cap);
            while let Some(item) = seq.next_element::<ModelPreset>()? {
                if out.len() >= MAX_MODEL_PRESETS {
                    return Err(de::Error::custom(format!(
                        "model preset registry limit ({MAX_MODEL_PRESETS}) exceeded"
                    )));
                }
                out.push(item);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(BoundedPresetsVisitor)
}

/// Registry of validated named [`ModelPreset`] entries keyed by [`ModelPresetName`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelPresetRegistry {
    presets: BTreeMap<ModelPresetName, ModelPreset>,
}

impl ModelPresetRegistry {
    /// Construct an empty [`ModelPresetRegistry`].
    pub const fn new() -> Self {
        Self {
            presets: BTreeMap::new(),
        }
    }

    /// Construct a registry populated from an iterable of validated [`ModelPreset`]s.
    pub fn from_presets<I>(presets: I) -> Result<Self, CatalogError>
    where
        I: IntoIterator<Item = ModelPreset>,
    {
        let mut registry = Self::new();
        for preset in presets {
            let _prev = registry.upsert_preset(preset)?;
        }
        Ok(registry)
    }

    /// Parse presets strictly from JSON (`{"presets": [...]}`), rejecting unknown fields,
    /// oversized sequences, and duplicate preset names fail-closed (`CS-34`, `CS-37`).
    pub fn from_json_str(raw_json: &str) -> Result<Self, CatalogError> {
        let stripped = raw_json.strip_prefix('\u{feff}').unwrap_or(raw_json);
        let raw_val: serde_json::Value = serde_json::from_str(stripped)?;
        if let Some(items) = raw_val
            .as_object()
            .and_then(|obj| obj.get("presets"))
            .and_then(serde_json::Value::as_array)
        {
            if items.len() > MAX_MODEL_PRESETS {
                return Err(CatalogError::InvalidArgument(format!(
                    "model preset registry limit ({MAX_MODEL_PRESETS}) exceeded"
                )));
            }
            for item in items {
                validate_preset_object_keys(item)?;
            }
        }
        let doc: PresetFileDocument = serde_json::from_str(stripped)?;
        Self::from_unique_presets(doc.presets)
    }

    /// Parse presets from YAML (`presets: [...]` or `presets: { name: { ... } }`), rejecting
    /// unknown top-level fields, inner `name` shadowing, duplicate keys/names, and oversized
    /// collections fail-closed (`CS-34`, `CS-37`).
    pub fn from_yaml_str(raw_yaml: &str) -> Result<Self, CatalogError> {
        let stripped = raw_yaml.strip_prefix('\u{feff}').unwrap_or(raw_yaml);
        if stripped.trim().is_empty() {
            return Ok(Self::new());
        }
        let value = parse_yaml_to_json_unique_keys(stripped)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))?;
        let Some(root_obj) = value.as_object() else {
            return Err(CatalogError::InvalidArgument(
                "presets YAML document must be a top-level mapping".to_owned(),
            ));
        };
        for key in root_obj.keys() {
            if key != "presets" {
                return Err(CatalogError::InvalidArgument(format!(
                    "unknown top-level field `{key}` in presets document"
                )));
            }
        }
        let Some(presets_val) = root_obj.get("presets") else {
            return Err(CatalogError::InvalidArgument(
                "presets document must contain top-level `presets` field".to_owned(),
            ));
        };

        let mut registry = Self::new();
        match presets_val {
            serde_json::Value::Array(items) => {
                if items.len() > MAX_MODEL_PRESETS {
                    return Err(CatalogError::InvalidArgument(format!(
                        "model preset registry limit ({MAX_MODEL_PRESETS}) exceeded"
                    )));
                }
                for item in items {
                    validate_preset_object_keys(item)?;
                    let preset: ModelPreset = serde_json::from_value(item.clone())?;
                    registry.insert_unique_preset(preset)?;
                }
            }
            serde_json::Value::Object(map) => {
                if map.len() > MAX_MODEL_PRESETS {
                    return Err(CatalogError::InvalidArgument(format!(
                        "model preset registry limit ({MAX_MODEL_PRESETS}) exceeded"
                    )));
                }
                for (raw_name, item) in map {
                    validate_preset_object_keys(item)?;
                    let mut obj = item.as_object().cloned().ok_or_else(|| {
                        CatalogError::InvalidArgument(format!(
                            "preset `{raw_name}` must be a mapping"
                        ))
                    })?;
                    if let Some(inner_name) = obj.get("name") {
                        match inner_name.as_str() {
                            Some(inner) if inner.trim() == raw_name.trim() => {}
                            _ => {
                                return Err(CatalogError::InvalidArgument(format!(
                                    "preset map key `{raw_name}` conflicts with inner `name` field"
                                )));
                            }
                        }
                    } else {
                        obj.insert(
                            "name".to_owned(),
                            serde_json::Value::String(raw_name.clone()),
                        );
                    }
                    let preset: ModelPreset =
                        serde_json::from_value(serde_json::Value::Object(obj))?;
                    registry.insert_unique_preset(preset)?;
                }
            }
            _ => {
                return Err(CatalogError::InvalidArgument(
                    "`presets` must be a sequence or mapping".to_owned(),
                ));
            }
        }
        Ok(registry)
    }

    /// Load presets from a regular JSON/YAML file on disk using confined atomic open
    /// (zero symlink TOCTOU, regular-file verification, [`MAX_PRESETS_FILE_BYTES`] cap).
    pub fn load_from_file(path: &Path) -> Result<Self, CatalogError> {
        let raw_bytes = read_confined_regular_file(path, MAX_PRESETS_FILE_BYTES)?;
        let raw = String::from_utf8(raw_bytes).map_err(|error| {
            CatalogError::InvalidArgument(format!(
                "presets file `{}` is not valid UTF-8: {error}",
                path.display()
            ))
        })?;

        let without_bom = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let trimmed = without_bom.trim_start();
        let has_json_ext = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
        let looks_like_json = trimmed.starts_with('{') || trimmed.starts_with('[');

        // Never swallow JSON validation errors into a YAML fallback (`CS-33`, `CS-34`).
        if has_json_ext || looks_like_json {
            return Self::from_json_str(without_bom);
        }
        Self::from_yaml_str(without_bom)
    }

    /// Atomically persist all presets to a private (`0600`) JSON file, rejecting symlinks.
    pub fn save_to_file(&self, path: &Path) -> Result<(), CatalogError> {
        if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(CatalogError::PolicyDenied(format!(
                "refusing to write symlinked presets file `{}`",
                path.display()
            )));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                private::create_dir_all(parent).map_err(|error| {
                    CatalogError::InvalidArgument(format!(
                        "failed to create presets directory `{}`: {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        let doc = PresetFileDocument {
            presets: self.presets.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&doc)?;
        private::replace_file(path, &bytes).map_err(|error| {
            CatalogError::InvalidArgument(format!(
                "failed to persist presets file `{}`: {error}",
                path.display()
            ))
        })?;
        Ok(())
    }

    /// Look up a named preset by `name`, validating the name fail-closed.
    pub fn resolve_preset(&self, name: &str) -> Result<&ModelPreset, CatalogError> {
        let typed = ModelPresetName::new(name.trim())?;
        self.presets
            .get(&typed)
            .ok_or_else(|| CatalogError::ModelNotFound {
                selector: format!("preset:{typed}"),
            })
    }

    /// Return all registered presets in deterministic ascending [`ModelPresetName`] order.
    pub fn list_presets(&self) -> Vec<&ModelPreset> {
        self.presets.values().collect()
    }

    /// Insert or replace a validated [`ModelPreset`], enforcing [`MAX_MODEL_PRESETS`] (`CS-37`).
    pub fn upsert_preset(
        &mut self,
        preset: ModelPreset,
    ) -> Result<Option<ModelPreset>, CatalogError> {
        preset.validate()?;
        if !self.presets.contains_key(&preset.name) && self.presets.len() >= MAX_MODEL_PRESETS {
            return Err(CatalogError::InvalidArgument(format!(
                "model preset registry limit ({MAX_MODEL_PRESETS}) exceeded"
            )));
        }
        Ok(self.presets.insert(preset.name.clone(), preset))
    }

    /// Remove a preset by validated [`ModelPresetName`].
    pub fn remove_preset(&mut self, name: &ModelPresetName) -> Option<ModelPreset> {
        self.presets.remove(name)
    }

    /// Resolve a named preset through `resolver` and clamp its [`oms_contracts::EffortPolicy`]
    /// against the resolved model's capabilities and optional `subagent_ceiling`, preserving any
    /// selector/role `thinking_effort` when the preset policy is `Auto` or `Inherit`.
    pub fn resolve_preset_with_catalog(
        &self,
        name: &str,
        resolver: &ModelRoleResolver,
        subagent_ceiling: Option<ThinkingEffort>,
    ) -> Result<ResolvedModelPreset, CatalogError> {
        let preset = self.resolve_preset(name)?.clone();
        let selection = resolver.resolve(&preset.model)?;
        let selector_effort = selection
            .thinking_effort
            .as_deref()
            .and_then(parse_effort_label);
        let clamped_effort = match (preset.effort, selector_effort) {
            (EffortPolicy::Auto | EffortPolicy::Inherit, Some(eff)) => {
                let mut res = clamp_effort_for_model(
                    &selection.model,
                    EffortPolicy::Persistent(eff),
                    subagent_ceiling,
                );
                res.requested_policy = preset.effort;
                res
            }
            _ => clamp_effort_for_model(&selection.model, preset.effort, subagent_ceiling),
        };
        Ok(ResolvedModelPreset {
            preset,
            selection,
            clamped_effort,
        })
    }

    fn from_unique_presets(presets: Vec<ModelPreset>) -> Result<Self, CatalogError> {
        if presets.len() > MAX_MODEL_PRESETS {
            return Err(CatalogError::InvalidArgument(format!(
                "model preset registry limit ({MAX_MODEL_PRESETS}) exceeded"
            )));
        }
        let mut registry = Self::new();
        for preset in presets {
            registry.insert_unique_preset(preset)?;
        }
        Ok(registry)
    }

    fn insert_unique_preset(&mut self, preset: ModelPreset) -> Result<(), CatalogError> {
        preset.validate()?;
        if self.presets.contains_key(&preset.name) {
            return Err(CatalogError::InvalidArgument(format!(
                "duplicate model preset `{}`",
                preset.name
            )));
        }
        if self.presets.len() >= MAX_MODEL_PRESETS {
            return Err(CatalogError::InvalidArgument(format!(
                "model preset registry limit ({MAX_MODEL_PRESETS}) exceeded"
            )));
        }
        let _ = self.presets.insert(preset.name.clone(), preset);
        Ok(())
    }
}

fn read_confined_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, CatalogError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            CatalogError::InvalidArgument(format!(
                "presets path `{}` has no valid UTF-8 file name",
                path.display()
            ))
        })?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let root = ConfinedRoot::open(parent).map_err(|error| {
        CatalogError::PolicyDenied(format!(
            "refusing to open presets directory `{}`: {error}",
            parent.display()
        ))
    })?;
    let read = root
        .read_file_bounded(file_name, max_bytes)
        .map_err(|error| {
            let msg = error.to_string();
            if msg.contains("symlink") || msg.contains("outside") || msg.contains("escape") {
                CatalogError::PolicyDenied(format!(
                    "refusing to read presets file `{}`: {error}",
                    path.display()
                ))
            } else {
                CatalogError::InvalidArgument(format!(
                    "failed to read presets file `{}`: {error}",
                    path.display()
                ))
            }
        })?;
    if read.truncated {
        return Err(CatalogError::InvalidArgument(format!(
            "presets file `{}` exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(read.bytes)
}

fn validate_preset_object_keys(value: &serde_json::Value) -> Result<(), CatalogError> {
    let Some(obj) = value.as_object() else {
        return Err(CatalogError::InvalidArgument(
            "model preset entry must be a mapping".to_owned(),
        ));
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "name" | "model" | "effort" | "service_tier" | "cache_retention"
        ) {
            return Err(CatalogError::InvalidArgument(format!(
                "unknown field `{key}` in model preset entry"
            )));
        }
    }
    Ok(())
}
