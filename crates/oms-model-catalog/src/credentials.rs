//! API key lookup, and registration of the key with a scoped broker and a redactor.

use std::sync::Arc;

use oms_contracts::SecretHandleId;
use oms_provider_openai::{ChatCompletionsCompat, OpenAiApiKind, OpenAiError};
use oms_security_runtime::{
    BrokerSecretEntry, DEFAULT_MAX_PATTERN_BYTES, LiveEpochFence, MIN_REDACTED_KEY_BYTES,
    ProtectedSecret, ScopedHttpCredentialBroker, StreamingLiteralRedactor, canonical_origin,
};
use serde_json::Value;
use url::Url;

use crate::profile::{LoadedLiveModelProfile, ResolvedLiveModelProfile};

pub(crate) fn resolve_provider_api_key<F>(
    provider_id: &str,
    provider_val: &Value,
    env_lookup: &F,
) -> Result<String, OpenAiError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw_key) = provider_val.get("apiKey").and_then(Value::as_str) {
        let trimmed = raw_key.trim();
        if let Some(env_var) = trimmed
            .strip_prefix("${")
            .and_then(|value| value.strip_suffix('}'))
            .or_else(|| trimmed.strip_prefix('$'))
        {
            let var_name = env_var.trim();
            if !var_name.is_empty()
                && var_name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                if let Some(resolved) = env_lookup(var_name)
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty())
                {
                    return Ok(resolved);
                }
                return Err(OpenAiError::InvalidConfig(format!(
                    "environment variable `{var_name}` referenced by provider `{provider_id}` apiKey is unset or empty"
                )));
            }
        }
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }

    if let Some(fallback_env) = env_lookup("OPENAI_API_KEY")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
    {
        return Ok(fallback_env);
    }

    Err(OpenAiError::InvalidConfig(format!(
        "provider `{provider_id}` in models.yml has no non-empty `apiKey` (and OPENAI_API_KEY is unset)"
    )))
}

pub(crate) struct ResolvedProfileMetadata {
    pub(crate) provider_id: String,
    pub(crate) model_id: String,
    pub(crate) display_name: String,
    pub(crate) thinking_effort: String,
    pub(crate) context_window_tokens: u64,
    pub(crate) max_output_tokens: u64,
    pub(crate) api_kind: OpenAiApiKind,
    pub(crate) endpoint_url: String,
    pub(crate) compat: ChatCompletionsCompat,
}

pub(crate) fn register_brokered_profile(
    meta: ResolvedProfileMetadata,
    api_key: String,
    epochs: Option<LiveEpochFence>,
) -> Result<LoadedLiveModelProfile, OpenAiError> {
    if api_key.trim().is_empty() {
        return Err(OpenAiError::InvalidConfig(
            "provider apiKey must not be empty".to_owned(),
        ));
    }

    let parsed_url = Url::parse(&meta.endpoint_url).map_err(|error| {
        OpenAiError::InvalidConfig(format!(
            "invalid resolved endpoint URL `{}`: {error}",
            meta.endpoint_url
        ))
    })?;
    let origin = canonical_origin(&parsed_url)?;
    let allowed_paths = if parsed_url.path().starts_with('/') && !parsed_url.path().is_empty() {
        vec![parsed_url.path().to_owned()]
    } else {
        Vec::new()
    };

    let handle_name = sanitize_bounded_id(&format!("oms-catalog-{}-api-key", meta.provider_id));
    let secret_handle = SecretHandleId::new(handle_name)?;

    let protected_secret = ProtectedSecret::new(
        secret_handle.as_str(),
        api_key.as_bytes().to_vec(),
        b"[REDACTED]".to_vec(),
    );
    let max_pattern_bytes = DEFAULT_MAX_PATTERN_BYTES.max(api_key.len());
    let redaction_rules = if api_key.len() < MIN_REDACTED_KEY_BYTES {
        Vec::new()
    } else {
        vec![protected_secret.clone()]
    };
    let redactor =
        StreamingLiteralRedactor::new(redaction_rules, max_pattern_bytes).map_err(|error| {
            OpenAiError::InvalidConfig(format!("failed to construct secret redactor: {error}"))
        })?;

    let fence = epochs.unwrap_or_default();
    let broker = ScopedHttpCredentialBroker::new(fence.clone())?.with_redactor(redactor.clone());
    broker.register_secret(BrokerSecretEntry::new(
        secret_handle.clone(),
        api_key,
        vec![origin],
        allowed_paths,
    )?)?;

    let profile = ResolvedLiveModelProfile {
        provider_id: meta.provider_id,
        model_id: meta.model_id,
        display_name: meta.display_name,
        thinking_effort: meta.thinking_effort,
        context_window_tokens: meta.context_window_tokens,
        max_output_tokens: meta.max_output_tokens,
        api_kind: meta.api_kind,
        endpoint_url: meta.endpoint_url,
        compat: meta.compat,
        secret_handle,
    };

    Ok(LoadedLiveModelProfile {
        profile,
        http_broker: Arc::new(broker),
        redactor,
        protected_secret,
        epochs: fence,
    })
}

pub(crate) fn sanitize_bounded_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(200));
    for ch in raw.chars() {
        if out.len() >= 200 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "oms-catalog-default".to_owned()
    } else {
        out
    }
}
