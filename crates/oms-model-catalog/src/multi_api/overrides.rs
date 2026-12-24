//! Strict model field/override parsing and partial pricing merges for multi-API `models.yml`.

use serde_json::{Map, Value};

use crate::{
    bundled::{CatalogModel, ModelCapabilities},
    discovery::{DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS, DEFAULT_CATALOG_MAX_OUTPUT_TOKENS},
    error::CatalogError,
    pricing::ModelPricing,
};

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

fn parse_positive_u64_field(
    obj: &Map<String, Value>,
    primary: &str,
    alternate: &str,
) -> Result<Option<u64>, CatalogError> {
    let Some(val) = obj.get(primary).or_else(|| obj.get(alternate)) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(num) = val.as_u64() else {
        return Err(CatalogError::InvalidArgument(format!(
            "`{primary}` must be a positive integer"
        )));
    };
    if num == 0 {
        return Err(CatalogError::InvalidArgument(format!(
            "`{primary}` must be greater than 0"
        )));
    }
    Ok(Some(num))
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
    if let Some(name) = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        name.clone_into(&mut model.display_name);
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

    if let Some(text) = obj.get("text").and_then(Value::as_bool) {
        model.capabilities.text = text;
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
    // Apply explicit `reasoning` boolean AFTER `thinking.efforts` so `reasoning: false` always
    // disables thinking cleanly even on bundled models that previously declared `thinking_efforts`.
    if let Some(reasoning) = obj.get("reasoning").and_then(Value::as_bool) {
        model.capabilities.reasoning = reasoning;
        if !reasoning {
            model.thinking_efforts.clear();
            model.default_thinking_effort = None;
        }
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

    if let Some(cost_val) = obj.get("cost") {
        apply_pricing_override(&mut model.pricing, cost_val)?;
    }
    if let Some(pricing_val) = obj.get("pricing") {
        apply_pricing_override(&mut model.pricing, pricing_val)?;
    }
    Ok(())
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
