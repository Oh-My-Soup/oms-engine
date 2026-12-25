//! Model selector matching, and the per-model settings read from `models.yml`.

use std::str::FromStr;

use oms_provider_openai::{
    ChatCompletionsCompat, MaxTokensField, OpenAiApiKind, OpenAiError, is_official_codex_endpoint,
};
use serde_json::{Map, Value, json};

use crate::{
    bundled::{CatalogModel, normalize_provider_id},
    compat_presets::find_openai_compat_preset,
};

const KNOWN_THINKING_EFFORTS: &[&str] = &[
    "none", "off", "minimal", "low", "medium", "high", "xhigh", "max",
];

pub(crate) fn resolve_target_selector<F>(
    config_doc: Option<&Value>,
    role_or_spec_override: Option<&str>,
    env_lookup: &F,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let roles_map = config_doc
        .and_then(|doc| doc.get("modelRoles"))
        .and_then(Value::as_object);

    if let Some(ov) = role_or_spec_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        // Check if override names a role in `config.yml` `modelRoles.<role>` first!
        if let Some(mapped) = roles_map
            .and_then(|table| table.get(ov))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            return Some(mapped.to_owned());
        }
        return Some(ov.to_owned());
    }

    if let Some(default_role) = roles_map
        .and_then(|table| table.get("default"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(default_role.to_owned());
    }

    env_lookup("OMS_MODEL")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

pub(crate) fn lookup_provider_entry<'a>(
    providers_obj: &'a Map<String, Value>,
    prov_id: &str,
) -> Option<(&'a str, &'a Value)> {
    let trimmed = prov_id.trim();
    if let Some((key, val)) = providers_obj.get_key_value(trimmed) {
        return Some((key.as_str(), val));
    }
    let canonical = normalize_provider_id(trimmed);
    providers_obj
        .iter()
        .find(|(key, _)| normalize_provider_id(key) == canonical)
        .map(|(key, val)| (key.as_str(), val))
}

pub(crate) fn select_provider_and_model<'a>(
    providers_obj: &'a Map<String, Value>,
    spec: &str,
) -> Result<(&'a str, &'a Value, Value, Option<String>), OpenAiError> {
    if let Some((prov_raw, rest_raw)) = spec.split_once('/') {
        let prov_id = prov_raw.trim();
        let rest = rest_raw.trim();
        let (provider_key, prov_val) = lookup_provider_entry(providers_obj, prov_id).ok_or_else(
            || {
                OpenAiError::InvalidConfig(format!(
                    "provider `{prov_id}` referenced by model selector `{spec}` was not found in models.yml"
                ))
            },
        )?;
        let models_arr = provider_models_for_selection(provider_key, prov_val)?;

        let (model_id, effort_opt) = split_model_and_effort(rest, Some(&models_arr));
        let model_val = find_model_value(&models_arr, &model_id).ok_or_else(|| {
            OpenAiError::InvalidConfig(format!(
                "model `{model_id}` under provider `{prov_id}` was not found in models.yml"
            ))
        })?;

        return Ok((provider_key, prov_val, model_val.clone(), effort_opt));
    }

    // Unqualified `model[:effort]` selector: search across providers in order.
    for (prov_key, prov_val) in providers_obj {
        let Ok(models_arr) = provider_models_for_selection(prov_key, prov_val) else {
            continue;
        };
        let (model_id, effort_opt) = split_model_and_effort(spec.trim(), Some(&models_arr));
        if let Some(model_val) = find_model_value(&models_arr, &model_id) {
            return Ok((prov_key.as_str(), prov_val, model_val.clone(), effort_opt));
        }
    }

    Err(OpenAiError::InvalidConfig(format!(
        "model selector `{spec}` did not match any configured model in models.yml"
    )))
}

pub(crate) fn select_first_provider_and_model(
    providers_obj: &Map<String, Value>,
) -> Result<(&str, &Value, Value, Option<String>), OpenAiError> {
    for (prov_key, prov_val) in providers_obj {
        if let Ok(models_arr) = provider_models_for_selection(prov_key, prov_val) {
            if let Some(first_model) = models_arr.into_iter().next() {
                return Ok((prov_key.as_str(), prov_val, first_model, None));
            }
        }
    }
    Err(OpenAiError::InvalidConfig(
        "models.yml contains zero model entries under `providers`".to_owned(),
    ))
}

fn provider_models_for_selection(
    provider_id: &str,
    prov_val: &Value,
) -> Result<Vec<Value>, OpenAiError> {
    match prov_val.get("models") {
        Some(Value::Array(arr)) => Ok(arr.clone()),
        None | Some(Value::Null) => {
            if let Some(preset) = find_openai_compat_preset(provider_id) {
                return Ok(preset
                    .default_models
                    .iter()
                    .map(catalog_model_to_json)
                    .collect());
            }
            Err(OpenAiError::InvalidConfig(format!(
                "provider `{provider_id}` in models.yml is missing a `models` sequence"
            )))
        }
        Some(_) => Err(OpenAiError::InvalidConfig(format!(
            "provider `{provider_id}` in models.yml has a non-sequence `models` entry"
        ))),
    }
}

fn catalog_model_to_json(model: &CatalogModel) -> Value {
    let mut map = Map::new();
    map.insert("id".to_owned(), Value::String(model.id.clone()));
    map.insert("name".to_owned(), Value::String(model.display_name.clone()));
    map.insert(
        "contextWindow".to_owned(),
        Value::from(model.context_window_tokens),
    );
    map.insert("maxTokens".to_owned(), Value::from(model.max_output_tokens));
    map.insert(
        "reasoning".to_owned(),
        Value::Bool(model.capabilities.reasoning),
    );
    if !model.aliases.is_empty() {
        map.insert("aliases".to_owned(), json!(model.aliases));
    }
    if !model.thinking_efforts.is_empty() || model.default_thinking_effort.is_some() {
        let mut thinking = Map::new();
        if !model.thinking_efforts.is_empty() {
            thinking.insert("efforts".to_owned(), json!(model.thinking_efforts));
        }
        if let Some(default_effort) = &model.default_thinking_effort {
            thinking.insert("default".to_owned(), Value::String(default_effort.clone()));
        }
        map.insert("thinking".to_owned(), Value::Object(thinking));
    }
    Value::Object(map)
}

fn find_model_value<'a>(models_arr: &'a [Value], needle: &str) -> Option<&'a Value> {
    models_arr
        .iter()
        .find(|model| {
            model
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|id| id == needle || id.eq_ignore_ascii_case(needle))
        })
        .or_else(|| {
            models_arr.iter().find(|model| {
                model
                    .get("aliases")
                    .and_then(Value::as_array)
                    .is_some_and(|aliases| {
                        aliases
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|alias| alias.trim().eq_ignore_ascii_case(needle))
                    })
            })
        })
}

pub(crate) fn split_model_and_effort(
    raw: &str,
    models_in_provider: Option<&Vec<Value>>,
) -> (String, Option<String>) {
    let trimmed = raw.trim();
    // If the unsplit string matches an exact model `id`, never split off a `:tag` suffix.
    if let Some(models) = models_in_provider {
        let exact_exists = models.iter().any(|model| {
            model
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|id| id == trimmed || id.eq_ignore_ascii_case(trimmed))
        });
        if exact_exists {
            return (trimmed.to_owned(), None);
        }
    }

    if let Some((before, suffix)) = trimmed.rsplit_once(':') {
        let suffix_lower = suffix.trim().to_ascii_lowercase();
        if !before.trim().is_empty() && KNOWN_THINKING_EFFORTS.contains(&suffix_lower.as_str()) {
            return (before.trim().to_owned(), Some(suffix_lower));
        }
    }

    (trimmed.to_owned(), None)
}

pub(crate) fn infer_default_thinking_effort(model_val: &Value) -> String {
    let explicit_reasoning = model_val.get("reasoning").and_then(Value::as_bool);
    if explicit_reasoning == Some(false) {
        return "none".to_owned();
    }
    let efforts_val = model_val
        .pointer("/thinking/efforts")
        .or_else(|| model_val.get("thinkingEfforts"))
        .and_then(Value::as_array);
    let has_non_empty_efforts = efforts_val.is_some_and(|arr| !arr.is_empty());
    if !explicit_reasoning.unwrap_or(false) && !has_non_empty_efforts {
        return "none".to_owned();
    }
    if let Some(default_effort) = model_val
        .pointer("/thinking/default")
        .or_else(|| model_val.get("defaultThinkingEffort"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return default_effort.to_ascii_lowercase();
    }
    if let Some(efforts) = efforts_val {
        let strs: Vec<&str> = efforts
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect();
        if strs.iter().any(|value| value.eq_ignore_ascii_case("high")) {
            return "high".to_owned();
        }
        if let Some(last) = strs.last() {
            return last.to_ascii_lowercase();
        }
    }
    "high".to_owned()
}

pub(crate) fn parse_api_kind(
    api_str: Option<&str>,
    base_url: &str,
) -> Result<OpenAiApiKind, OpenAiError> {
    match api_str {
        Some("openai-completions" | "openai-chat-completions" | "chat-completions") => {
            Ok(OpenAiApiKind::ChatCompletions)
        }
        Some("openai-responses" | "responses") => Ok(OpenAiApiKind::Responses),
        Some("openai-codex-responses" | "codex-responses") => Ok(OpenAiApiKind::CodexResponses),
        Some(other) => Err(OpenAiError::InvalidConfig(format!(
            "unsupported OpenAI catalog `api` value `{other}`; expected `openai-completions`, `openai-responses`, or `openai-codex-responses`"
        ))),
        None => {
            let trimmed = base_url.trim().trim_end_matches('/');
            if trimmed.ends_with("/codex/responses")
                || trimmed.ends_with("/codex")
                || is_official_codex_endpoint(trimmed)
            {
                Ok(OpenAiApiKind::CodexResponses)
            } else if trimmed.ends_with("/responses") {
                Ok(OpenAiApiKind::Responses)
            } else {
                Ok(OpenAiApiKind::ChatCompletions)
            }
        }
    }
}

/// Apply a `models.yml` `compat` JSON overlay onto `compat`, returning the updated
/// [`ChatCompletionsCompat`] alongside structured warning messages for any unsupported `compat`
/// keys (such as `openRouterRouting` or `extraBody`).
///
/// Known `compat` fields with invalid types or values still fail closed.
pub fn apply_compat_overlay_with_warnings(
    mut compat: ChatCompletionsCompat,
    overlay: &Value,
) -> Result<(ChatCompletionsCompat, Vec<String>), OpenAiError> {
    if overlay.is_null() {
        return Ok((compat, Vec::new()));
    }
    let Some(obj) = overlay.as_object() else {
        return Err(OpenAiError::InvalidConfig(
            "`compat` overlay must be a mapping".to_owned(),
        ));
    };

    let mut warnings = Vec::new();
    for (key, value) in obj {
        match key.as_str() {
            "supportsDeveloperRole" => {
                compat.supports_developer_role = parse_compat_bool(key, value)?;
            }
            "supportsReasoningEffort" => {
                compat = compat.with_supports_reasoning_effort(parse_compat_bool(key, value)?);
            }
            "includeReasoningEffort" => {
                compat = compat.with_include_reasoning_effort(parse_compat_bool(key, value)?);
            }
            "thinkingFormat" => {
                if value.is_null() {
                    compat.thinking_format = None;
                } else {
                    let Some(raw) = value.as_str() else {
                        return Err(OpenAiError::InvalidConfig(
                            "compat field `thinkingFormat` must be a string or null".to_owned(),
                        ));
                    };
                    let trimmed = raw.trim();
                    compat.thinking_format = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_owned())
                    };
                }
            }
            "qwenTemplateReasoningEffort" => {
                compat.qwen_template_reasoning_effort = parse_compat_bool(key, value)?;
            }
            "qwenPreserveThinking" => {
                compat.qwen_preserve_thinking = parse_compat_bool(key, value)?;
            }
            "stripThinkingHistory" => {
                compat.strip_thinking_history = parse_compat_bool(key, value)?;
            }
            "supportsStore" => {
                compat.supports_store = parse_compat_bool(key, value)?;
            }
            "maxTokensField" => {
                let Some(raw) = value.as_str() else {
                    return Err(OpenAiError::InvalidConfig(
                        "compat field `maxTokensField` must be a string".to_owned(),
                    ));
                };
                compat.max_tokens_field = MaxTokensField::from_str(raw)?;
            }
            unknown => {
                warnings.push(format!(
                    "ignoring unsupported `compat` field `{unknown}` in models.yml"
                ));
            }
        }
    }

    Ok((compat, warnings))
}

pub(crate) fn apply_compat_overlay(
    compat: ChatCompletionsCompat,
    overlay: &Value,
) -> Result<ChatCompletionsCompat, OpenAiError> {
    apply_compat_overlay_with_warnings(compat, overlay).map(|(resolved, _warnings)| resolved)
}

fn parse_compat_bool(field: &str, value: &Value) -> Result<bool, OpenAiError> {
    value.as_bool().ok_or_else(|| {
        OpenAiError::InvalidConfig(format!("compat field `{field}` must be a boolean"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_api_kind_maps_explicit_and_inferred_codex_responses() {
        assert_eq!(
            parse_api_kind(Some("openai-codex-responses"), "https://example.com").unwrap(),
            OpenAiApiKind::CodexResponses
        );
        assert_eq!(
            parse_api_kind(Some("codex-responses"), "https://example.com").unwrap(),
            OpenAiApiKind::CodexResponses
        );
        assert_eq!(
            parse_api_kind(Some("openai-responses"), "https://example.com").unwrap(),
            OpenAiApiKind::Responses
        );
        assert_eq!(
            parse_api_kind(None, "https://chatgpt.com/backend-api").unwrap(),
            OpenAiApiKind::CodexResponses
        );
        assert_eq!(
            parse_api_kind(None, "https://chatgpt.com/backend-api/codex/responses").unwrap(),
            OpenAiApiKind::CodexResponses
        );
        assert_eq!(
            parse_api_kind(None, "http://127.0.0.1:8080/codex/responses").unwrap(),
            OpenAiApiKind::CodexResponses
        );
        assert_eq!(
            parse_api_kind(None, "https://api.openai.com/v1/responses").unwrap(),
            OpenAiApiKind::Responses
        );
        assert_eq!(
            parse_api_kind(None, "https://api.openai.com/v1").unwrap(),
            OpenAiApiKind::ChatCompletions
        );
        let err = parse_api_kind(Some("unknown-dialect"), "https://example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("openai-codex-responses"), "{err}");
    }
}
