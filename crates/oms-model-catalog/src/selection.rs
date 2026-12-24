//! Model selector matching, and the per-model settings read from `models.yml`.

use std::str::FromStr;

use oms_provider_openai::{
    ChatCompletionsCompat, MaxTokensField, OpenAiApiKind, OpenAiError, is_official_codex_endpoint,
};
use serde_json::{Map, Value};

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

pub(crate) fn select_provider_and_model<'a>(
    providers_obj: &'a Map<String, Value>,
    spec: &str,
) -> Result<(&'a str, &'a Value, &'a Value, Option<String>), OpenAiError> {
    if let Some((prov_raw, rest_raw)) = spec.split_once('/') {
        let prov_id = prov_raw.trim();
        let rest = rest_raw.trim();
        let (provider_key, prov_val) = providers_obj.get_key_value(prov_id).ok_or_else(|| {
            OpenAiError::InvalidConfig(format!(
                "provider `{prov_id}` referenced by model selector `{spec}` was not found in models.yml"
            ))
        })?;
        let models_arr = prov_val
            .get("models")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                OpenAiError::InvalidConfig(format!(
                    "provider `{prov_id}` in models.yml is missing a `models` sequence"
                ))
            })?;

        let (model_id, effort_opt) = split_model_and_effort(rest, Some(models_arr));
        let model_val = models_arr
            .iter()
            .find(|model| {
                model.get("id").and_then(Value::as_str).map(str::trim) == Some(model_id.as_str())
            })
            .ok_or_else(|| {
                OpenAiError::InvalidConfig(format!(
                    "model `{model_id}` under provider `{prov_id}` was not found in models.yml"
                ))
            })?;

        return Ok((provider_key.as_str(), prov_val, model_val, effort_opt));
    }

    // Unqualified `model[:effort]` selector: search across providers in order.
    for (prov_key, prov_val) in providers_obj {
        let Some(models_arr) = prov_val.get("models").and_then(Value::as_array) else {
            continue;
        };
        let (model_id, effort_opt) = split_model_and_effort(spec.trim(), Some(models_arr));
        if let Some(model_val) = models_arr.iter().find(|model| {
            model.get("id").and_then(Value::as_str).map(str::trim) == Some(model_id.as_str())
        }) {
            return Ok((prov_key.as_str(), prov_val, model_val, effort_opt));
        }
    }

    Err(OpenAiError::InvalidConfig(format!(
        "model selector `{spec}` did not match any configured model in models.yml"
    )))
}

pub(crate) fn select_first_provider_and_model(
    providers_obj: &Map<String, Value>,
) -> Result<(&str, &Value, &Value, Option<String>), OpenAiError> {
    for (prov_key, prov_val) in providers_obj {
        if let Some(models_arr) = prov_val.get("models").and_then(Value::as_array) {
            if let Some(first_model) = models_arr.first() {
                return Ok((prov_key.as_str(), prov_val, first_model, None));
            }
        }
    }
    Err(OpenAiError::InvalidConfig(
        "models.yml contains zero model entries under `providers`".to_owned(),
    ))
}

pub(crate) fn split_model_and_effort(
    raw: &str,
    models_in_provider: Option<&Vec<Value>>,
) -> (String, Option<String>) {
    let trimmed = raw.trim();
    // If the unsplit string matches an exact model `id`, never split off a `:tag` suffix.
    if let Some(models) = models_in_provider {
        let exact_exists = models
            .iter()
            .any(|model| model.get("id").and_then(Value::as_str).map(str::trim) == Some(trimmed));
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
    let reasoning = model_val
        .get("reasoning")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !reasoning {
        return "none".to_owned();
    }
    if let Some(efforts) = model_val
        .pointer("/thinking/efforts")
        .and_then(Value::as_array)
    {
        let strs: Vec<&str> = efforts.iter().filter_map(Value::as_str).collect();
        if strs.contains(&"high") {
            return "high".to_owned();
        }
        if let Some(last) = strs.last() {
            return (*last).to_owned();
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

pub(crate) fn apply_compat_overlay(
    mut compat: ChatCompletionsCompat,
    overlay: &Value,
) -> Result<ChatCompletionsCompat, OpenAiError> {
    let Some(obj) = overlay.as_object() else {
        return Ok(compat);
    };

    if let Some(value) = obj.get("supportsDeveloperRole").and_then(Value::as_bool) {
        compat.supports_developer_role = value;
    }
    if let Some(value) = obj.get("supportsReasoningEffort").and_then(Value::as_bool) {
        compat = compat.with_supports_reasoning_effort(value);
    }
    if let Some(value) = obj.get("includeReasoningEffort").and_then(Value::as_bool) {
        compat = compat.with_include_reasoning_effort(value);
    }
    if let Some(value) = obj.get("thinkingFormat").and_then(Value::as_str) {
        let trimmed = value.trim();
        compat.thinking_format = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        };
    }
    if let Some(value) = obj
        .get("qwenTemplateReasoningEffort")
        .and_then(Value::as_bool)
    {
        compat.qwen_template_reasoning_effort = value;
    }
    if let Some(value) = obj.get("qwenPreserveThinking").and_then(Value::as_bool) {
        compat.qwen_preserve_thinking = value;
    }
    if let Some(value) = obj.get("stripThinkingHistory").and_then(Value::as_bool) {
        compat.strip_thinking_history = value;
    }
    if let Some(value) = obj.get("supportsStore").and_then(Value::as_bool) {
        compat.supports_store = value;
    }
    if let Some(value) = obj.get("maxTokensField").and_then(Value::as_str) {
        compat.max_tokens_field = MaxTokensField::from_str(value)?;
    }

    Ok(compat)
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
