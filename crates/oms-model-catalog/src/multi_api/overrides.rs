//! Strict model field/override parsing and partial pricing merges for multi-API `models.yml`.

use oms_provider_openai::ChatCompletionsCompat;
use serde_json::{Map, Value};

use crate::{
    bundled::{CatalogModel, ModelCapabilities},
    discovery::{DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS, DEFAULT_CATALOG_MAX_OUTPUT_TOKENS},
    error::CatalogError,
    pricing::ModelPricing,
    selection::apply_compat_overlay,
};

pub(super) fn validate_model_json_value(model_id: &str, value: &Value) -> Result<(), CatalogError> {
    let model = parse_catalog_model_from_value("validation", model_id, value)?;
    model.validate()?;
    if let Some(compat_val) = value.as_object().and_then(|obj| obj.get("compat")) {
        let _ = apply_compat_overlay(ChatCompletionsCompat::default(), compat_val)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))?;
    }
    Ok(())
}

pub(super) fn parse_catalog_model_from_value(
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

fn parse_positive_u64_value(field: &str, val: &Value) -> Result<Option<u64>, CatalogError> {
    if val.is_null() {
        return Ok(None);
    }
    let Some(num) = val.as_u64() else {
        return Err(CatalogError::InvalidArgument(format!(
            "`{field}` must be a positive integer"
        )));
    };
    if num == 0 {
        return Err(CatalogError::InvalidArgument(format!(
            "`{field}` must be greater than 0"
        )));
    }
    Ok(Some(num))
}

fn parse_positive_u64_field(
    obj: &Map<String, Value>,
    primary: &str,
    alternate: &str,
) -> Result<Option<u64>, CatalogError> {
    match (obj.get(primary), obj.get(alternate)) {
        (None, None) => Ok(None),
        (Some(val), None) => parse_positive_u64_value(primary, val),
        (None, Some(val)) => parse_positive_u64_value(alternate, val),
        (Some(prim), Some(alt)) => {
            parse_positive_u64_value(primary, prim)?;
            parse_positive_u64_value(alternate, alt)?;
            Err(CatalogError::InvalidArgument(format!(
                "model fields `{primary}` and `{alternate}` cannot both be specified"
            )))
        }
    }
}

pub(super) fn apply_model_override_value(
    model: &mut CatalogModel,
    value: &Value,
) -> Result<(), CatalogError> {
    let Some(obj) = value.as_object() else {
        return Err(CatalogError::InvalidArgument(
            "model entry or override in models.yml must be a mapping".to_owned(),
        ));
    };

    // Reject unknown keys fail-closed (`CS-33`, `CS-34`).
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "id" | "name"
                | "api"
                | "compat"
                | "contextWindow"
                | "context_window_tokens"
                | "maxTokens"
                | "max_output_tokens"
                | "input"
                | "text"
                | "vision"
                | "audio"
                | "toolUse"
                | "tool_use"
                | "cachePersistence"
                | "cache_persistence"
                | "thinking"
                | "thinkingEfforts"
                | "defaultThinkingEffort"
                | "reasoning"
                | "aliases"
                | "cost"
                | "pricing"
        ) {
            return Err(CatalogError::InvalidArgument(format!(
                "unknown model field `{key}` in models.yml"
            )));
        }
    }

    if let Some(id_val) = obj.get("id") {
        let Some(id_str) = id_val.as_str().map(str::trim).filter(|val| !val.is_empty()) else {
            return Err(CatalogError::InvalidArgument(
                "model `id` must be a non-empty string".to_owned(),
            ));
        };
        let _ = id_str;
    }

    if let Some(name_val) = obj.get("name") {
        if !name_val.is_null() {
            let Some(name) = name_val
                .as_str()
                .map(str::trim)
                .filter(|val| !val.is_empty())
            else {
                return Err(CatalogError::InvalidArgument(
                    "model `name` must be a non-empty string".to_owned(),
                ));
            };
            name.clone_into(&mut model.display_name);
        }
    }

    if let Some(api_val) = obj.get("api") {
        if !api_val.is_null() {
            let Some(api_str) = api_val
                .as_str()
                .map(str::trim)
                .filter(|val| !val.is_empty())
            else {
                return Err(CatalogError::InvalidArgument(
                    "model `api` must be a non-empty string".to_owned(),
                ));
            };
            let _ = api_str;
        }
    }

    if let Some(ctx) = parse_positive_u64_field(obj, "contextWindow", "context_window_tokens")? {
        model.context_window_tokens = ctx;
    }
    if let Some(max_out) = parse_positive_u64_field(obj, "maxTokens", "max_output_tokens")? {
        model.max_output_tokens = max_out;
    }

    // Apply `input:` modality list first (clearing modalities not listed so `input: ["text"]`
    // cleanly disables `vision`/`audio` from a bundled base model).
    if let Some(inputs_val) = obj.get("input") {
        if !inputs_val.is_null() {
            let Some(inputs) = inputs_val.as_array() else {
                return Err(CatalogError::InvalidArgument(
                    "`input` modality list must be a sequence of strings".to_owned(),
                ));
            };
            let mut text = false;
            let mut vision = false;
            let mut audio = false;
            for item in inputs {
                let Some(modality) = item.as_str() else {
                    return Err(CatalogError::InvalidArgument(
                        "`input` modality entries must be strings".to_owned(),
                    ));
                };
                match modality.trim().to_ascii_lowercase().as_str() {
                    "text" => text = true,
                    "image" | "vision" => vision = true,
                    "audio" => audio = true,
                    other => {
                        return Err(CatalogError::InvalidArgument(format!(
                            "unsupported `input` modality `{other}`"
                        )));
                    }
                }
            }
            model.capabilities.text = text;
            model.capabilities.vision = vision;
            model.capabilities.audio = audio;
        }
    }

    if let Some(text) = parse_strict_bool_field(obj, "text", None)? {
        model.capabilities.text = text;
    }
    if let Some(vision) = parse_strict_bool_field(obj, "vision", None)? {
        model.capabilities.vision = vision;
    }
    if let Some(audio) = parse_strict_bool_field(obj, "audio", None)? {
        model.capabilities.audio = audio;
    }
    if let Some(tool_use) = parse_strict_bool_field(obj, "toolUse", Some("tool_use"))? {
        model.capabilities.tool_use = tool_use;
    }
    if let Some(cache_persist) =
        parse_strict_bool_field(obj, "cachePersistence", Some("cache_persistence"))?
    {
        model.capabilities.cache_persistence = cache_persist;
    }

    let mut thinking_efforts_override: Option<Vec<String>> = None;
    let mut thinking_default_override: Option<String> = None;

    if let Some(thinking_val) = obj.get("thinking") {
        if !thinking_val.is_null() {
            let Some(thinking_obj) = thinking_val.as_object() else {
                return Err(CatalogError::InvalidArgument(
                    "model `thinking` field must be a mapping".to_owned(),
                ));
            };
            for (tkey, tval) in thinking_obj {
                match tkey.as_str() {
                    "mode" => {
                        if !tval.is_null() && tval.as_str().map(str::trim).is_none_or(str::is_empty)
                        {
                            return Err(CatalogError::InvalidArgument(
                                "model `thinking.mode` must be a non-empty string".to_owned(),
                            ));
                        }
                    }
                    "efforts" => {
                        if !tval.is_null() {
                            thinking_efforts_override =
                                Some(parse_string_list_lower("thinking.efforts", tval)?);
                        }
                    }
                    "default" => {
                        if !tval.is_null() {
                            let Some(eff) =
                                tval.as_str().map(str::trim).filter(|val| !val.is_empty())
                            else {
                                return Err(CatalogError::InvalidArgument(
                                    "model `thinking.default` must be a non-empty string"
                                        .to_owned(),
                                ));
                            };
                            thinking_default_override = Some(eff.to_ascii_lowercase());
                        }
                    }
                    unknown => {
                        return Err(CatalogError::InvalidArgument(format!(
                            "unknown model `thinking` field `{unknown}`"
                        )));
                    }
                }
            }
        }
    }

    if let Some(efforts_val) = obj.get("thinkingEfforts") {
        if !efforts_val.is_null() {
            thinking_efforts_override =
                Some(parse_string_list_lower("thinkingEfforts", efforts_val)?);
        }
    }
    if let Some(efforts) = thinking_efforts_override {
        model.thinking_efforts = efforts;
        if !model.thinking_efforts.is_empty() {
            model.capabilities.reasoning = true;
        }
    }

    if let Some(default_val) = obj.get("defaultThinkingEffort") {
        if !default_val.is_null() {
            let Some(eff) = default_val
                .as_str()
                .map(str::trim)
                .filter(|val| !val.is_empty())
            else {
                return Err(CatalogError::InvalidArgument(
                    "model `defaultThinkingEffort` must be a non-empty string".to_owned(),
                ));
            };
            thinking_default_override = Some(eff.to_ascii_lowercase());
        }
    }
    if let Some(default_effort) = thinking_default_override {
        model.default_thinking_effort = Some(default_effort);
    }

    // Apply explicit `reasoning` boolean AFTER `thinking.efforts` so `reasoning: false` always
    // disables thinking cleanly even on bundled models that previously declared `thinking_efforts`.
    if let Some(reasoning) = parse_strict_bool_field(obj, "reasoning", None)? {
        model.capabilities.reasoning = reasoning;
        if !reasoning {
            model.thinking_efforts.clear();
            model.default_thinking_effort = None;
        }
    }

    if let Some(aliases_val) = obj.get("aliases") {
        if !aliases_val.is_null() {
            let Some(arr) = aliases_val.as_array() else {
                return Err(CatalogError::InvalidArgument(
                    "model `aliases` must be a sequence of non-empty strings".to_owned(),
                ));
            };
            let mut aliases = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(alias) = item.as_str().map(str::trim).filter(|val| !val.is_empty()) else {
                    return Err(CatalogError::InvalidArgument(
                        "model `aliases` entries must be non-empty strings".to_owned(),
                    ));
                };
                aliases.push(alias.to_owned());
            }
            model.aliases = aliases;
        }
    }

    if let Some(cost_val) = obj.get("cost") {
        if !cost_val.is_null() {
            apply_pricing_override(&mut model.pricing, cost_val)?;
        }
    }
    if let Some(pricing_val) = obj.get("pricing") {
        if !pricing_val.is_null() {
            apply_pricing_override(&mut model.pricing, pricing_val)?;
        }
    }
    Ok(())
}

fn parse_strict_bool_value(field: &str, val: &Value) -> Result<Option<bool>, CatalogError> {
    if val.is_null() {
        return Ok(None);
    }
    val.as_bool().map(Some).ok_or_else(|| {
        CatalogError::InvalidArgument(format!("model field `{field}` must be a boolean"))
    })
}

fn parse_strict_bool_field(
    obj: &Map<String, Value>,
    primary: &str,
    alternate: Option<&str>,
) -> Result<Option<bool>, CatalogError> {
    let primary_val = obj.get(primary);
    let alternate_entry = alternate.and_then(|alt| obj.get(alt).map(|val| (alt, val)));
    match (primary_val, alternate_entry) {
        (None, None) => Ok(None),
        (Some(val), None) => parse_strict_bool_value(primary, val),
        (None, Some((alt, val))) => parse_strict_bool_value(alt, val),
        (Some(prim), Some((alt, alt_val))) => {
            parse_strict_bool_value(primary, prim)?;
            parse_strict_bool_value(alt, alt_val)?;
            Err(CatalogError::InvalidArgument(format!(
                "model fields `{primary}` and `{alt}` cannot both be specified"
            )))
        }
    }
}

fn parse_string_list_lower(field: &str, value: &Value) -> Result<Vec<String>, CatalogError> {
    let Some(arr) = value.as_array() else {
        return Err(CatalogError::InvalidArgument(format!(
            "model `{field}` must be a sequence of non-empty strings"
        )));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(text) = item.as_str().map(str::trim).filter(|val| !val.is_empty()) else {
            return Err(CatalogError::InvalidArgument(format!(
                "model `{field}` entries must be non-empty strings"
            )));
        };
        out.push(text.to_ascii_lowercase());
    }
    Ok(out)
}

/// Merge a partial or full `cost` / `pricing` override object onto `pricing` without wiping
/// untouched fields, failing closed on unknown keys or non-numeric values (`CS-33`, `CS-34`).
fn apply_pricing_override(pricing: &mut ModelPricing, value: &Value) -> Result<(), CatalogError> {
    let Some(obj) = value.as_object() else {
        return Err(CatalogError::InvalidArgument(
            "model `cost`/`pricing` override must be a mapping".to_owned(),
        ));
    };
    let mut updated = *pricing;
    for (key, val) in obj {
        match key.as_str() {
            "input" | "input_usd_per_mtok" | "inputUsdPerMtok" => {
                updated.input_usd_per_mtok = parse_finite_f64(key, val)?;
            }
            "output" | "output_usd_per_mtok" | "outputUsdPerMtok" => {
                updated.output_usd_per_mtok = parse_finite_f64(key, val)?;
            }
            "cacheRead" | "cache_read" | "cache_read_usd_per_mtok" | "cacheReadUsdPerMtok" => {
                updated.cache_read_usd_per_mtok = parse_finite_f64(key, val)?;
            }
            "cacheWrite" | "cache_write" | "cache_write_usd_per_mtok" | "cacheWriteUsdPerMtok" => {
                updated.cache_write_usd_per_mtok = parse_finite_f64(key, val)?;
            }
            "longContextThreshold" | "long_context_threshold" => {
                updated.long_context_threshold = if val.is_null() {
                    None
                } else {
                    let threshold = val.as_u64().ok_or_else(|| {
                        CatalogError::InvalidArgument(format!(
                            "pricing field `{key}` must be a positive integer or null"
                        ))
                    })?;
                    Some(threshold)
                };
            }
            "longContextMultiplier" | "long_context_multiplier" => {
                updated.long_context_multiplier = if val.is_null() {
                    None
                } else {
                    Some(parse_finite_f64(key, val)?)
                };
            }
            unknown => {
                return Err(CatalogError::InvalidArgument(format!(
                    "unknown model `cost`/`pricing` field `{unknown}`"
                )));
            }
        }
    }
    updated.validate()?;
    *pricing = updated;
    Ok(())
}

fn parse_finite_f64(field: &str, val: &Value) -> Result<f64, CatalogError> {
    let Some(num) = val.as_f64() else {
        return Err(CatalogError::InvalidArgument(format!(
            "pricing field `{field}` must be a finite number"
        )));
    };
    if !num.is_finite() {
        return Err(CatalogError::InvalidArgument(format!(
            "pricing field `{field}` must be finite"
        )));
    }
    Ok(num)
}
