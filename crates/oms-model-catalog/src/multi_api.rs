//! Multi-API `models.yml` custom models and `modelOverrides` loader across ALL provider API
//! kinds (`[P1-04]`).

use std::collections::BTreeMap;

use oms_provider_openai::{ChatCompletionsCompat, OpenAiApiKind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    bundled::{CatalogModel, ModelCapabilities, bundled_catalog, normalize_provider_id},
    compat_presets::find_openai_compat_preset,
    discovery::{
        DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS, DEFAULT_CATALOG_MAX_OUTPUT_TOKENS, ModelCatalog,
    },
    error::CatalogError,
    pricing::ModelPricing,
    selection::apply_compat_overlay,
};

/// Canonical upstream wire API family supported in `models.yml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogApiKind {
    OpenAiCompletions,
    OpenAiResponses,
    OpenAiCodexResponses,
    AnthropicMessages,
    GoogleGenerativeAi,
    GoogleVertex,
    AmazonBedrock,
    Ollama,
    AzureOpenAi,
}

impl CatalogApiKind {
    /// Parse an explicit `api:` string from `models.yml` fail-closed (`CS-34`).
    pub fn parse(raw: &str) -> Result<Self, CatalogError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openai-completions" | "openai-chat-completions" | "chat-completions" => {
                Ok(Self::OpenAiCompletions)
            }
            "openai-responses" | "responses" => Ok(Self::OpenAiResponses),
            "openai-codex-responses" | "codex-responses" => Ok(Self::OpenAiCodexResponses),
            "anthropic-messages" | "anthropic" => Ok(Self::AnthropicMessages),
            "google-generative-ai" | "google" | "gemini" => Ok(Self::GoogleGenerativeAi),
            "google-vertex" | "vertex" | "vertex-ai" => Ok(Self::GoogleVertex),
            "amazon-bedrock" | "bedrock" | "bedrock-converse-stream" => Ok(Self::AmazonBedrock),
            "ollama" => Ok(Self::Ollama),
            "azure-openai" | "azure-openai-responses" | "azure" => Ok(Self::AzureOpenAi),
            other => Err(CatalogError::InvalidArgument(format!(
                "unsupported catalog `api` kind `{other}`"
            ))),
        }
    }

    /// Infer the default [`CatalogApiKind`] from canonical provider ID and optional `baseUrl`.
    pub fn infer(provider_id: &str, base_url: Option<&str>) -> Self {
        if let Some(url) = base_url {
            let trimmed = url.trim().trim_end_matches('/');
            if trimmed.ends_with("/codex/responses") || trimmed.ends_with("/codex") {
                return Self::OpenAiCodexResponses;
            }
            if trimmed.ends_with("/responses") {
                return Self::OpenAiResponses;
            }
        }
        match normalize_provider_id(provider_id).as_str() {
            "anthropic" => Self::AnthropicMessages,
            "google" => Self::GoogleGenerativeAi,
            "vertex" => Self::GoogleVertex,
            "bedrock" => Self::AmazonBedrock,
            "ollama" => Self::Ollama,
            "azure" => Self::AzureOpenAi,
            "openai-codex" => Self::OpenAiCodexResponses,
            _ => Self::OpenAiCompletions,
        }
    }

    /// Canonical wire/config identifier for this API kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiCompletions => "openai-completions",
            Self::OpenAiResponses => "openai-responses",
            Self::OpenAiCodexResponses => "openai-codex-responses",
            Self::AnthropicMessages => "anthropic-messages",
            Self::GoogleGenerativeAi => "google-generative-ai",
            Self::GoogleVertex => "google-vertex",
            Self::AmazonBedrock => "amazon-bedrock",
            Self::Ollama => "ollama",
            Self::AzureOpenAi => "azure-openai",
        }
    }

    /// Convert into [`OpenAiApiKind`] if this entry speaks an OpenAI-family dialect.
    pub const fn to_openai_api_kind(self) -> Option<OpenAiApiKind> {
        match self {
            Self::OpenAiCompletions => Some(OpenAiApiKind::ChatCompletions),
            Self::OpenAiResponses => Some(OpenAiApiKind::Responses),
            Self::OpenAiCodexResponses => Some(OpenAiApiKind::CodexResponses),
            Self::AnthropicMessages
            | Self::GoogleGenerativeAi
            | Self::GoogleVertex
            | Self::AmazonBedrock
            | Self::Ollama
            | Self::AzureOpenAi => None,
        }
    }
}

/// Resolved model entry loaded from `models.yml` across any [`CatalogApiKind`], after applying
/// provider-level `modelOverrides` and built-in preset defaults.
#[derive(Debug, Clone, PartialEq)]
pub struct CustomCatalogEntry {
    pub provider_id: String,
    pub api_kind: CatalogApiKind,
    pub base_url: Option<String>,
    pub model: CatalogModel,
    pub compat: Option<ChatCompletionsCompat>,
    pub has_model_override: bool,
}

impl ModelCatalog {
    /// Parse `models.yml` (and optional `config.yml`) directly from strings for multi-API model
    /// discovery, `modelOverrides`, and routing.
    pub fn parse_yaml(config_yaml: Option<&str>, models_yaml: &str) -> Result<Self, CatalogError> {
        Self::parse(config_yaml, models_yaml)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))
    }

    /// Extract all custom models and `modelOverrides`-patched models across EVERY provider and
    /// EVERY [`CatalogApiKind`] declared in `models.yml`.
    ///
    /// - Supports custom `models:` lists for Anthropic, Google, Vertex, Bedrock, Ollama, Azure,
    ///   `OpenAI`, and all OpenAI-compatible endpoints.
    /// - Applies `providers.<provider>.modelOverrides.<model_id>` onto custom models, bundled
    ///   catalog models, or built-in OpenAI-compatible preset models.
    pub fn catalog_models(&self) -> Result<Vec<CustomCatalogEntry>, CatalogError> {
        let mut results = Vec::new();
        let bundled = bundled_catalog();

        for (raw_provider_id, provider_val) in self.providers_map() {
            let provider_obj = provider_val.as_object().ok_or_else(|| {
                CatalogError::InvalidArgument(format!(
                    "provider `{raw_provider_id}` in models.yml must be a mapping"
                ))
            })?;
            let canonical_provider = normalize_provider_id(raw_provider_id);
            let preset = find_openai_compat_preset(&canonical_provider);
            let base_url = provider_obj
                .get("baseUrl")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .or_else(|| preset.as_ref().map(|entry| entry.base_url.to_owned()));

            let provider_api = match provider_obj
                .get("api")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(raw_api) => CatalogApiKind::parse(raw_api)?,
                None => CatalogApiKind::infer(&canonical_provider, base_url.as_deref()),
            };

            let provider_compat = build_compat(
                preset.as_ref().map(|entry| entry.compat.clone()),
                provider_obj.get("compat"),
                None,
            )?;

            let overrides_map = provider_obj
                .get("modelOverrides")
                .and_then(Value::as_object);

            let mut provider_entries: BTreeMap<String, CustomCatalogEntry> = BTreeMap::new();

            // 1. Parse explicit custom `models:` list.
            if let Some(models_arr) = provider_obj.get("models").and_then(Value::as_array) {
                for model_val in models_arr {
                    let model_id = model_val
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| {
                            CatalogError::InvalidArgument(format!(
                                "provider `{raw_provider_id}` has a model entry missing `id`"
                            ))
                        })?;
                    let api_kind = match model_val
                        .get("api")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        Some(raw_api) => CatalogApiKind::parse(raw_api)?,
                        None => provider_api,
                    };
                    let mut model =
                        parse_catalog_model_from_value(raw_provider_id, model_id, model_val)?;
                    let mut has_override = false;
                    let mut compat =
                        build_compat(provider_compat.clone(), None, model_val.get("compat"))?;

                    if let Some(override_val) = overrides_map.and_then(|map| map.get(model_id)) {
                        apply_model_override_value(&mut model, override_val)?;
                        if let Some(ov_compat) = override_val.get("compat") {
                            compat = build_compat(compat, None, Some(ov_compat))?;
                        }
                        has_override = true;
                    }
                    model.validate()?;
                    provider_entries.insert(
                        model_id.to_owned(),
                        CustomCatalogEntry {
                            provider_id: raw_provider_id.clone(),
                            api_kind,
                            base_url: base_url.clone(),
                            model,
                            compat,
                            has_model_override: has_override,
                        },
                    );
                }
            }

            // 2. Apply `modelOverrides` targeting bundled or preset models not already listed in `models:`.
            if let Some(overrides) = overrides_map {
                for (model_id, override_val) in overrides {
                    if provider_entries.contains_key(model_id) {
                        continue;
                    }
                    let mut base_model = bundled
                        .find_model(&canonical_provider, model_id)
                        .cloned()
                        .or_else(|| {
                            preset.as_ref().and_then(|preset_entry| {
                                preset_entry
                                    .default_models
                                    .iter()
                                    .find(|candidate| candidate.id.eq_ignore_ascii_case(model_id))
                                    .cloned()
                            })
                        })
                        .unwrap_or_else(|| CatalogModel {
                            provider: raw_provider_id.clone(),
                            id: model_id.clone(),
                            aliases: Vec::new(),
                            display_name: model_id.clone(),
                            context_window_tokens: DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS,
                            max_output_tokens: DEFAULT_CATALOG_MAX_OUTPUT_TOKENS,
                            capabilities: ModelCapabilities::default(),
                            thinking_efforts: Vec::new(),
                            default_thinking_effort: None,
                            pricing: ModelPricing::default(),
                            route_suffix: None,
                            upstream_pin: None,
                        });
                    base_model.provider.clone_from(raw_provider_id);

                    let api_kind = match override_val
                        .get("api")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        Some(raw_api) => CatalogApiKind::parse(raw_api)?,
                        None => provider_api,
                    };
                    apply_model_override_value(&mut base_model, override_val)?;
                    let compat =
                        build_compat(provider_compat.clone(), None, override_val.get("compat"))?;
                    base_model.validate()?;

                    provider_entries.insert(
                        model_id.clone(),
                        CustomCatalogEntry {
                            provider_id: raw_provider_id.clone(),
                            api_kind,
                            base_url: base_url.clone(),
                            model: base_model,
                            compat,
                            has_model_override: true,
                        },
                    );
                }
            }

            results.extend(provider_entries.into_values());
        }

        Ok(results)
    }

    /// Resolve a `provider/model` or bare `model` entry across ALL configured API kinds in this
    /// `models.yml` catalog (including `modelOverrides`).
    pub fn resolve_catalog_entry(
        &self,
        selector: Option<&str>,
    ) -> Result<CustomCatalogEntry, CatalogError> {
        let entries = self.catalog_models()?;
        if entries.is_empty() {
            return Err(CatalogError::ModelNotFound {
                selector: selector.unwrap_or("<default>").to_owned(),
            });
        }
        let Some(raw) = selector.map(str::trim).filter(|value| !value.is_empty()) else {
            return entries
                .into_iter()
                .next()
                .ok_or_else(|| CatalogError::ModelNotFound {
                    selector: "<default>".to_owned(),
                });
        };

        if let Some((prov, model_id)) = raw.split_once('/') {
            let prov_norm = normalize_provider_id(prov);
            if let Some(found) = entries.iter().find(|entry| {
                (entry.provider_id.eq_ignore_ascii_case(prov)
                    || normalize_provider_id(&entry.provider_id) == prov_norm)
                    && entry.model.id.eq_ignore_ascii_case(model_id.trim())
            }) {
                return Ok(found.clone());
            }
        }

        entries
            .into_iter()
            .find(|entry| entry.model.id.eq_ignore_ascii_case(raw))
            .ok_or_else(|| CatalogError::ModelNotFound {
                selector: raw.to_owned(),
            })
    }
}

pub(crate) fn merge_model_override_json(
    base_model: &Value,
    provider_val: &Value,
    model_id: &str,
) -> Value {
    let Some(override_obj) = provider_val
        .get("modelOverrides")
        .and_then(Value::as_object)
        .and_then(|map| map.get(model_id))
        .and_then(Value::as_object)
    else {
        return base_model.clone();
    };
    let mut merged = match base_model {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };
    for (key, value) in override_obj {
        if key == "compat" {
            let mut compat_map = merged
                .get("compat")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if let Some(ov_compat) = value.as_object() {
                for (ckey, cval) in ov_compat {
                    compat_map.insert(ckey.clone(), cval.clone());
                }
            }
            merged.insert("compat".to_owned(), Value::Object(compat_map));
        } else {
            merged.insert(key.clone(), value.clone());
        }
    }
    Value::Object(merged)
}

fn build_compat(
    base: Option<ChatCompletionsCompat>,
    provider_overlay: Option<&Value>,
    model_overlay: Option<&Value>,
) -> Result<Option<ChatCompletionsCompat>, CatalogError> {
    if base.is_none() && provider_overlay.is_none() && model_overlay.is_none() {
        return Ok(None);
    }
    let mut compat = base.unwrap_or_default();
    if let Some(overlay) = provider_overlay {
        compat = apply_compat_overlay(compat, overlay)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))?;
    }
    if let Some(overlay) = model_overlay {
        compat = apply_compat_overlay(compat, overlay)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))?;
    }
    Ok(Some(compat))
}

fn parse_catalog_model_from_value(
    provider_id: &str,
    model_id: &str,
    value: &Value,
) -> Result<CatalogModel, CatalogError> {
    let mut model = CatalogModel {
        provider: provider_id.to_owned(),
        id: model_id.to_owned(),
        aliases: Vec::new(),
        display_name: model_id.to_owned(),
        context_window_tokens: DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS,
        max_output_tokens: DEFAULT_CATALOG_MAX_OUTPUT_TOKENS,
        capabilities: ModelCapabilities::default(),
        thinking_efforts: Vec::new(),
        default_thinking_effort: None,
        pricing: ModelPricing::default(),
        route_suffix: None,
        upstream_pin: None,
    };
    apply_model_override_value(&mut model, value)?;
    Ok(model)
}

fn apply_model_override_value(model: &mut CatalogModel, value: &Value) -> Result<(), CatalogError> {
    let Some(obj) = value.as_object() else {
        return Err(CatalogError::InvalidArgument(
            "model entry or override in models.yml must be a mapping".to_owned(),
        ));
    };
    if let Some(name) = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        name.clone_into(&mut model.display_name);
    }
    if let Some(ctx) = obj
        .get("contextWindow")
        .or_else(|| obj.get("context_window_tokens"))
        .and_then(Value::as_u64)
    {
        model.context_window_tokens = ctx;
    }
    if let Some(max_out) = obj
        .get("maxTokens")
        .or_else(|| obj.get("max_output_tokens"))
        .and_then(Value::as_u64)
    {
        model.max_output_tokens = max_out;
    }
    if let Some(reasoning) = obj.get("reasoning").and_then(Value::as_bool) {
        model.capabilities.reasoning = reasoning;
    }
    if let Some(vision) = obj.get("vision").and_then(Value::as_bool) {
        model.capabilities.vision = vision;
    }
    if let Some(audio) = obj.get("audio").and_then(Value::as_bool) {
        model.capabilities.audio = audio;
    }
    if let Some(tool_use) = obj
        .get("toolUse")
        .or_else(|| obj.get("tool_use"))
        .and_then(Value::as_bool)
    {
        model.capabilities.tool_use = tool_use;
    }
    if let Some(cache_persist) = obj
        .get("cachePersistence")
        .or_else(|| obj.get("cache_persistence"))
        .and_then(Value::as_bool)
    {
        model.capabilities.cache_persistence = cache_persist;
    }
    if let Some(inputs) = obj.get("input").and_then(Value::as_array) {
        for item in inputs.iter().filter_map(Value::as_str) {
            match item.to_ascii_lowercase().as_str() {
                "image" | "vision" => model.capabilities.vision = true,
                "audio" => model.capabilities.audio = true,
                _ => {}
            }
        }
    }
    if let Some(efforts) = obj
        .get("thinking")
        .and_then(|val| val.get("efforts"))
        .or_else(|| obj.get("thinkingEfforts"))
        .and_then(Value::as_array)
    {
        model.thinking_efforts = efforts
            .iter()
            .filter_map(Value::as_str)
            .map(|effort| effort.trim().to_ascii_lowercase())
            .filter(|effort| !effort.is_empty())
            .collect();
        if !model.thinking_efforts.is_empty() {
            model.capabilities.reasoning = true;
        }
    }
    if let Some(default_effort) = obj
        .get("defaultThinkingEffort")
        .or_else(|| obj.get("thinking").and_then(|val| val.get("default")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        model.default_thinking_effort = Some(default_effort.to_ascii_lowercase());
    }
    if let Some(aliases) = obj.get("aliases").and_then(Value::as_array) {
        model.aliases = aliases
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|alias| !alias.is_empty())
            .map(str::to_owned)
            .collect();
    }
    if let Some(cost_obj) = obj.get("cost").or_else(|| obj.get("pricing")) {
        if let Ok(pricing) = serde_json::from_value::<ModelPricing>(cost_obj.clone()) {
            pricing.validate()?;
            model.pricing = pricing;
        }
    }
    Ok(())
}
