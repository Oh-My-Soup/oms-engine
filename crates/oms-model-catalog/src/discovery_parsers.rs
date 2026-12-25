//! Parsers for live provider model discovery payloads across all official OMS providers:
//! - `OpenAI` / `OpenRouter` / `xAI` / Azure `/v1/models` (and Azure `value` lists)
//! - Anthropic `/v1/models`
//! - Google AI & Vertex AI models lists
//! - Ollama `/api/tags`
//! - AWS Bedrock foundation models (`ListFoundationModels`)
//!
//! Discovered rows are enriched with curated pricing, context window, and capability metadata
//! from [`crate::bundled::bundled_catalog`] whenever the upstream endpoint omits them.

use serde_json::Value;

use crate::{
    bundled::{CatalogModel, ModelCapabilities, bundled_catalog, normalize_provider_id},
    discovery::{DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS, DEFAULT_CATALOG_MAX_OUTPUT_TOKENS},
    error::CatalogError,
    pricing::ModelPricing,
    role_resolver::revision_spelling_key,
};

/// Maximum discovery HTTP response payload size accepted by parsers (`16 MiB`, `CS-37`).
pub const MAX_DISCOVERY_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum models decoded from a single discovery response (`CS-37`).
pub const MAX_DISCOVERY_MODELS_PER_RESPONSE: usize = 2_048;

/// Parse a live discovery JSON response for `provider_id` by dispatching to the matching
/// provider wire format.
pub fn parse_provider_discovery_response(
    provider_id: &str,
    body: &[u8],
) -> Result<Vec<CatalogModel>, CatalogError> {
    let canonical = normalize_provider_id(provider_id);
    if canonical.is_empty() {
        return Err(CatalogError::InvalidArgument(
            "provider_id must not be empty".to_owned(),
        ));
    }
    match canonical.as_str() {
        "anthropic" => parse_anthropic_models_response(body),
        "google" | "vertex" => parse_google_models_response(&canonical, body),
        "ollama" => parse_ollama_tags_response(body),
        "bedrock" => parse_bedrock_models_response(body),
        _ => parse_openai_models_response(&canonical, body),
    }
}

/// Parse an `OpenAI`-compatible `/v1/models` discovery payload (`openai`, `openrouter`, `xai`,
/// `azure`, `openai-codex`, `github-copilot`, and custom `OpenAI`-compatible servers).
///
/// Accepts both standard `{ "data": [ ... ] }` envelopes and Azure `{ "value": [ ... ] }`
/// responses, extracting `OpenRouter` pricing, context length, and modality metadata when present.
pub fn parse_openai_models_response(
    provider_id: &str,
    body: &[u8],
) -> Result<Vec<CatalogModel>, CatalogError> {
    let canonical = normalize_provider_id(provider_id);
    let doc = parse_bounded_json(&canonical, body)?;
    let items = doc
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| doc.get("value").and_then(Value::as_array))
        .or_else(|| doc.get("models").and_then(Value::as_array))
        .ok_or_else(|| CatalogError::DiscoveryParse {
            provider: canonical.clone(),
            reason: "expected top-level `data`, `value`, or `models` array".to_owned(),
        })?;

    let mut models = Vec::with_capacity(items.len().min(MAX_DISCOVERY_MODELS_PER_RESPONSE));
    for item in items.iter().take(MAX_DISCOVERY_MODELS_PER_RESPONSE) {
        let Some(model_id) = item
            .get("id")
            .or_else(|| item.get("model"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };

        if should_filter_non_chat_openai_model(&canonical, model_id) {
            continue;
        }

        let mut model = base_model_or_default(&canonical, model_id);
        if let Some(name) = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            name.clone_into(&mut model.display_name);
        }

        if let Some(ctx) = item
            .get("context_length")
            .or_else(|| item.get("context_window"))
            .or_else(|| item.pointer("/top_provider/context_length"))
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
        {
            model.context_window_tokens = ctx;
        }
        if let Some(max_out) = item
            .get("max_output_tokens")
            .or_else(|| item.pointer("/top_provider/max_completion_tokens"))
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
        {
            model.max_output_tokens = max_out;
        }

        if let Some(modalities) = item
            .pointer("/architecture/input_modalities")
            .and_then(Value::as_array)
        {
            apply_modality_list(&mut model.capabilities, modalities);
        }
        if let Some(supported_params) = item.get("supported_parameters").and_then(Value::as_array) {
            if supported_params.iter().any(|param| {
                param
                    .as_str()
                    .is_some_and(|name| name == "reasoning" || name == "include_reasoning")
            }) {
                model.capabilities.reasoning = true;
            }
            // The list is complete, so a model that does not name `tools` cannot call them, even
            // though the defaults and the bundled catalog assume that it can.
            model.capabilities.tool_use = supported_params
                .iter()
                .any(|param| param.as_str() == Some("tools"));
        }
        if let Some(pricing_obj) = item.get("pricing").and_then(Value::as_object) {
            if let Some(parsed_pricing) = parse_openrouter_pricing(pricing_obj, model.pricing) {
                model.pricing = Some(parsed_pricing);
            }
        }

        models.push(model);
    }

    Ok(models)
}

/// Parse an Anthropic `/v1/models` response (`{ "data": [ { "id", "display_name", ... } ] }`).
pub fn parse_anthropic_models_response(body: &[u8]) -> Result<Vec<CatalogModel>, CatalogError> {
    let doc = parse_bounded_json("anthropic", body)?;
    let items =
        doc.get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| CatalogError::DiscoveryParse {
                provider: "anthropic".to_owned(),
                reason: "expected top-level `data` array".to_owned(),
            })?;

    let mut models = Vec::with_capacity(items.len().min(MAX_DISCOVERY_MODELS_PER_RESPONSE));
    for item in items.iter().take(MAX_DISCOVERY_MODELS_PER_RESPONSE) {
        let Some(model_id) = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };

        let mut model = base_model_or_default("anthropic", model_id);
        model.capabilities.cache_persistence = true;
        if let Some(display) = item
            .get("display_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            display.clone_into(&mut model.display_name);
        }
        if let Some(max_in) = item
            .get("max_input_tokens")
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
        {
            model.context_window_tokens = max_in;
        }
        if let Some(max_out) = item
            .get("max_tokens")
            .or_else(|| item.get("max_output_tokens"))
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
        {
            model.max_output_tokens = max_out;
        }
        models.push(model);
    }

    Ok(models)
}

/// Parse a Google AI or Vertex AI models list response (`{ "models": [ { "name": "models/...",
/// "displayName", "inputTokenLimit", "outputTokenLimit", ... } ] }`).
pub fn parse_google_models_response(
    provider_id: &str,
    body: &[u8],
) -> Result<Vec<CatalogModel>, CatalogError> {
    let canonical = normalize_provider_id(provider_id);
    let doc = parse_bounded_json(&canonical, body)?;
    let items = doc
        .get("models")
        .or_else(|| doc.get("publisherModels"))
        .and_then(Value::as_array)
        .ok_or_else(|| CatalogError::DiscoveryParse {
            provider: canonical.clone(),
            reason: "expected top-level `models` or `publisherModels` array".to_owned(),
        })?;

    let mut models = Vec::with_capacity(items.len().min(MAX_DISCOVERY_MODELS_PER_RESPONSE));
    for item in items.iter().take(MAX_DISCOVERY_MODELS_PER_RESPONSE) {
        let Some(raw_name) = item
            .get("name")
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };

        // Filter out non-generative embedding-only models when supportedGenerationMethods is given.
        if let Some(methods) = item
            .get("supportedGenerationMethods")
            .and_then(Value::as_array)
        {
            let supports_generate = methods.iter().any(|method| {
                method.as_str().is_some_and(|name| {
                    name.eq_ignore_ascii_case("generateContent")
                        || name.eq_ignore_ascii_case("streamGenerateContent")
                })
            });
            if !supports_generate {
                continue;
            }
        }

        let model_id = strip_google_model_prefix(raw_name);
        if model_id.is_empty() {
            continue;
        }

        let mut model = base_model_or_default(&canonical, model_id);
        if let Some(display) = item
            .get("displayName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            display.clone_into(&mut model.display_name);
        }
        if let Some(input_limit) = item
            .get("inputTokenLimit")
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
        {
            model.context_window_tokens = input_limit;
        }
        if let Some(output_limit) = item
            .get("outputTokenLimit")
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
        {
            model.max_output_tokens = output_limit;
        }
        if item.get("thinking").and_then(Value::as_bool) == Some(true) {
            model.capabilities.reasoning = true;
            if model.thinking_efforts.is_empty() {
                model.thinking_efforts =
                    vec!["low".to_owned(), "medium".to_owned(), "high".to_owned()];
            }
        }

        models.push(model);
    }

    Ok(models)
}

/// Parse an Ollama `/api/tags` discovery payload (`{ "models": [ { "name", "model", "details": ... } ] }`).
pub fn parse_ollama_tags_response(body: &[u8]) -> Result<Vec<CatalogModel>, CatalogError> {
    let doc = parse_bounded_json("ollama", body)?;
    let items = doc.get("models").and_then(Value::as_array).ok_or_else(|| {
        CatalogError::DiscoveryParse {
            provider: "ollama".to_owned(),
            reason: "expected top-level `models` array".to_owned(),
        }
    })?;

    let mut models = Vec::with_capacity(items.len().min(MAX_DISCOVERY_MODELS_PER_RESPONSE));
    for item in items.iter().take(MAX_DISCOVERY_MODELS_PER_RESPONSE) {
        let Some(model_id) = item
            .get("name")
            .or_else(|| item.get("model"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };

        let mut model = base_model_or_default("ollama", model_id);
        model.pricing = Some(ModelPricing::free());
        if let Some(param_size) = item
            .pointer("/details/parameter_size")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if model.display_name == model.id {
                model.display_name = format!("{} ({param_size})", model.id);
            }
        }
        if let Some(ctx) = item
            .get("context_length")
            .or_else(|| item.pointer("/details/context_length"))
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
        {
            model.context_window_tokens = ctx;
        }

        let lowered = model_id.to_ascii_lowercase();
        if lowered.contains("vision")
            || lowered.contains("llava")
            || lowered.contains("gemma3")
            || lowered.contains("qwen2.5vl")
        {
            model.capabilities.vision = true;
        }
        if lowered.contains("r1")
            || lowered.contains("qwq")
            || lowered.contains("qwen3")
            || lowered.contains("thinking")
        {
            model.capabilities.reasoning = true;
        }

        models.push(model);
    }

    Ok(models)
}

/// Parse an AWS Bedrock `ListFoundationModels` / inference-profiles response
/// (`{ "modelSummaries": [ { "modelId", "modelName", "inputModalities", ... } ] }`).
pub fn parse_bedrock_models_response(body: &[u8]) -> Result<Vec<CatalogModel>, CatalogError> {
    let doc = parse_bounded_json("bedrock", body)?;
    let items = doc
        .get("modelSummaries")
        .or_else(|| doc.get("inferenceProfileSummaries"))
        .and_then(Value::as_array)
        .ok_or_else(|| CatalogError::DiscoveryParse {
            provider: "bedrock".to_owned(),
            reason: "expected top-level `modelSummaries` or `inferenceProfileSummaries` array"
                .to_owned(),
        })?;

    let mut models = Vec::with_capacity(items.len().min(MAX_DISCOVERY_MODELS_PER_RESPONSE));
    for item in items.iter().take(MAX_DISCOVERY_MODELS_PER_RESPONSE) {
        let Some(model_id) = item
            .get("modelId")
            .or_else(|| item.get("inferenceProfileId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };

        // Embedding and image models are listed too, but cannot answer.
        let writes_text = item
            .get("outputModalities")
            .and_then(Value::as_array)
            .is_none_or(|outputs| outputs.is_empty() || names_modality(outputs, "text"));
        if !writes_text {
            continue;
        }

        let mut model = base_model_or_default("bedrock", model_id);
        if let Some(name) = item
            .get("modelName")
            .or_else(|| item.get("inferenceProfileName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            name.clone_into(&mut model.display_name);
        }
        if let Some(modalities) = item.get("inputModalities").and_then(Value::as_array) {
            apply_modality_list(&mut model.capabilities, modalities);
        }
        models.push(model);
    }

    Ok(models)
}

fn parse_bounded_json(provider: &str, body: &[u8]) -> Result<Value, CatalogError> {
    if body.len() > MAX_DISCOVERY_PAYLOAD_BYTES {
        return Err(CatalogError::DiscoveryParse {
            provider: provider.to_owned(),
            reason: format!(
                "response size {} bytes exceeds max {MAX_DISCOVERY_PAYLOAD_BYTES} bytes",
                body.len()
            ),
        });
    }
    serde_json::from_slice(body).map_err(|error| CatalogError::DiscoveryParse {
        provider: provider.to_owned(),
        reason: format!("invalid JSON: {error}"),
    })
}

/// Find the bundled record of the model that a provider lists as `model_id`.
///
/// The aliases of a record are other spellings of its ID, such as a dated one, but also shorthands
/// for users. A provider can list another model under a shorthand: `gpt-5` is not `gpt-5.4`.
fn find_bundled_model(provider: &str, model_id: &str) -> Option<&'static CatalogModel> {
    let bundled = bundled_catalog().find_model(provider, model_id)?;
    let (name, _revision) = bundled.id.split_once('@').unwrap_or((&bundled.id, ""));
    revision_spelling_key(model_id)
        .contains(&revision_spelling_key(name))
        .then_some(bundled)
}

fn base_model_or_default(provider: &str, model_id: &str) -> CatalogModel {
    if let Some(bundled) = find_bundled_model(provider, model_id) {
        let mut enriched = bundled.clone();
        model_id.clone_into(&mut enriched.id);
        return enriched;
    }
    CatalogModel {
        provider: provider.to_owned(),
        id: model_id.to_owned(),
        aliases: Vec::new(),
        display_name: model_id.to_owned(),
        context_window_tokens: DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS,
        max_output_tokens: DEFAULT_CATALOG_MAX_OUTPUT_TOKENS,
        capabilities: ModelCapabilities::default(),
        thinking_efforts: Vec::new(),
        default_thinking_effort: None,
        small_fast: false,
        pricing: None,
        route_suffix: None,
        upstream_pin: None,
    }
}

/// Filter out non-chat OpenAI-family endpoints (audio/transcription/TTS/realtime, image
/// generation, embeddings, moderation, video, and legacy base completions) that cannot answer
/// chat/responses requests.
fn should_filter_non_chat_openai_model(canonical_provider: &str, model_id: &str) -> bool {
    let lower = model_id.to_ascii_lowercase();
    let check_id = if matches!(
        canonical_provider,
        "openai" | "azure" | "openai-codex" | "github-copilot"
    ) {
        lower.as_str()
    } else if let Some(rest) = lower.strip_prefix("openai/") {
        rest
    } else {
        return false;
    };

    let tokens: Vec<&str> = check_id
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect();

    check_id.starts_with("dall-e")
        || check_id.starts_with("gpt-image")
        || check_id.starts_with("chatgpt-image")
        || check_id.starts_with("text-embedding")
        || check_id.starts_with("whisper")
        || check_id.starts_with("tts-")
        || check_id == "tts"
        || check_id.starts_with("sora")
        || check_id.starts_with("babbage")
        || check_id.starts_with("davinci")
        || check_id.starts_with("curie")
        || check_id.starts_with("ada")
        || tokens.iter().any(|tok| {
            matches!(
                *tok,
                "transcribe"
                    | "tts"
                    | "whisper"
                    | "embedding"
                    | "embeddings"
                    | "moderation"
                    | "realtime"
                    | "audio"
                    | "image"
                    | "diarize"
            )
        })
}

fn strip_google_model_prefix(raw: &str) -> &str {
    if let Some(stripped) = raw.strip_prefix("models/") {
        return stripped;
    }
    if let Some((_, tail)) = raw.rsplit_once("/models/") {
        return tail;
    }
    raw
}

/// Take over an explicit list of input modalities. It is complete, so what it does not name is not
/// supported, whatever the bundled catalog says.
fn apply_modality_list(capabilities: &mut ModelCapabilities, modalities: &[Value]) {
    if !modalities.iter().any(Value::is_string) {
        return;
    }
    capabilities.text = names_modality(modalities, "text");
    capabilities.vision =
        names_modality(modalities, "image") || names_modality(modalities, "vision");
    capabilities.audio = names_modality(modalities, "audio");
}

fn names_modality(modalities: &[Value], name: &str) -> bool {
    modalities
        .iter()
        .filter_map(Value::as_str)
        .any(|modality| modality.eq_ignore_ascii_case(name))
}

/// `OpenRouter` reports per-token USD strings (`"0.000003"` = `$3.00 / MTok`). Convert to
/// USD-per-million-tokens and validate cleanly. What the response leaves out, such as the
/// long-context tier, stays as in `known`.
fn parse_openrouter_pricing(
    obj: &serde_json::Map<String, Value>,
    known: Option<ModelPricing>,
) -> Option<ModelPricing> {
    let rate = |field: &str| {
        parse_numeric_field(obj.get(field)).map(|usd_per_token| usd_per_token * 1_000_000.0)
    };
    let known = known.unwrap_or_default();
    let pricing = ModelPricing {
        input_usd_per_mtok: rate("prompt")?,
        output_usd_per_mtok: rate("completion")?,
        cache_read_usd_per_mtok: rate("input_cache_read").unwrap_or(known.cache_read_usd_per_mtok),
        cache_write_usd_per_mtok: rate("input_cache_write")
            .unwrap_or(known.cache_write_usd_per_mtok),
        ..known
    };
    pricing.validate().ok().map(|()| pricing)
}

fn parse_numeric_field(val: Option<&Value>) -> Option<f64> {
    let val = val?;
    if let Some(float) = val.as_f64() {
        return float.is_finite().then_some(float);
    }
    val.as_str()?
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|float| float.is_finite())
}
