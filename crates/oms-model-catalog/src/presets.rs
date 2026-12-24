//! Named [`ModelPreset`] registry supporting `/modelpreset` and `--preset` (`[P1-04]`).

use std::{collections::BTreeMap, fs, path::Path};

use oms_contracts::{ModelPreset, ModelPresetName, ThinkingEffort};
use oms_platform_user::private;
use serde::{Deserialize, Serialize};

use crate::{
    effort::{ClampedEffortResult, clamp_effort_for_model},
    error::CatalogError,
    role_resolver::{ModelRoleResolver, ResolvedModelSelection},
    yaml::parse_yaml_to_json,
};

/// Hard upper bound on presets tracked in one [`ModelPresetRegistry`] (`CS-37`).
pub const MAX_MODEL_PRESETS: usize = 256;

/// Resolved model selection + clamped effort produced by resolving a [`ModelPreset`] against a
/// [`ModelRoleResolver`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedModelPreset {
    pub preset: ModelPreset,
    pub selection: ResolvedModelSelection,
    pub clamped_effort: ClampedEffortResult,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PresetFileDocument {
    #[serde(default)]
    presets: Vec<ModelPreset>,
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

    /// Parse presets from YAML (`presets: [...]` or top-level mapping `presets: { name: { ... } }`).
    pub fn from_yaml_str(raw_yaml: &str) -> Result<Self, CatalogError> {
        let value = parse_yaml_to_json(raw_yaml)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))?;
        let Some(presets_val) = value.get("presets") else {
            return Ok(Self::new());
        };
        let mut registry = Self::new();
        match presets_val {
            serde_json::Value::Array(items) => {
                for item in items {
                    let preset: ModelPreset = serde_json::from_value(item.clone())?;
                    let _prev = registry.upsert_preset(preset)?;
                }
            }
            serde_json::Value::Object(map) => {
                for (raw_name, item) in map {
                    let mut obj = item.as_object().cloned().ok_or_else(|| {
                        CatalogError::InvalidArgument(format!(
                            "preset `{raw_name}` must be a mapping"
                        ))
                    })?;
                    obj.entry("name".to_owned())
                        .or_insert_with(|| serde_json::Value::String(raw_name.clone()));
                    let preset: ModelPreset =
                        serde_json::from_value(serde_json::Value::Object(obj))?;
                    let _prev = registry.upsert_preset(preset)?;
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

    /// Load presets from a JSON/YAML file on disk, rejecting symlinks fail-closed.
    pub fn load_from_file(path: &Path) -> Result<Self, CatalogError> {
        let meta = fs::symlink_metadata(path).map_err(|error| {
            CatalogError::InvalidArgument(format!(
                "failed to stat presets file `{}`: {error}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CatalogError::PolicyDenied(format!(
                "refusing to read symlinked presets file `{}`",
                path.display()
            )));
        }
        let raw = fs::read_to_string(path).map_err(|error| {
            CatalogError::InvalidArgument(format!(
                "failed to read presets file `{}`: {error}",
                path.display()
            ))
        })?;
        if let Ok(doc) = serde_json::from_str::<PresetFileDocument>(&raw) {
            return Self::from_presets(doc.presets);
        }
        Self::from_yaml_str(&raw)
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
    /// against the resolved model's capabilities and optional `subagent_ceiling`.
    pub fn resolve_preset_with_catalog(
        &self,
        name: &str,
        resolver: &ModelRoleResolver,
        subagent_ceiling: Option<ThinkingEffort>,
    ) -> Result<ResolvedModelPreset, CatalogError> {
        let preset = self.resolve_preset(name)?.clone();
        let selection = resolver.resolve(&preset.model)?;
        let clamped_effort =
            clamp_effort_for_model(&selection.model, preset.effort, subagent_ceiling);
        Ok(ResolvedModelPreset {
            preset,
            selection,
            clamped_effort,
        })
    }
}
