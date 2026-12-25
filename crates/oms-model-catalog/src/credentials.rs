//! API key lookup, and registration of the key with a scoped broker and a redactor.

use std::sync::Arc;

use oms_contracts::{CredentialScope, SecretHandleId};
use oms_provider_openai::{ChatCompletionsCompat, OpenAiApiKind, OpenAiError, PROVIDER_MODULE_ID};
use oms_security_runtime::{
    BrokerSecretEntry, DEFAULT_MAX_PATTERN_BYTES, LiveEpochFence, MIN_REDACTED_KEY_BYTES,
    ProtectedSecret, ScopedHttpCredentialBroker, StreamingLiteralRedactor, account_tag,
    canonical_origin,
};
use serde_json::Value;
use url::Url;

use crate::{
    compat_presets::find_openai_compat_preset,
    multi_api::{is_loopback_url, validate_catalog_base_url},
    profile::{LoadedLiveModelProfile, ResolvedLiveModelProfile},
};

pub(crate) struct ResolvedApiKey {
    pub(crate) value: String,
    pub(crate) is_placeholder: bool,
}

impl ResolvedApiKey {
    pub(crate) const fn secret(value: String) -> Self {
        Self {
            value,
            is_placeholder: false,
        }
    }

    const fn placeholder(value: String) -> Self {
        Self {
            value,
            is_placeholder: true,
        }
    }
}

pub(crate) fn resolve_provider_api_key<F>(
    provider_id: &str,
    provider_val: &Value,
    endpoint_url: &str,
    env_lookup: &F,
) -> Result<ResolvedApiKey, OpenAiError>
where
    F: Fn(&str) -> Option<String>,
{
    let configured = provider_val.get("apiKey").filter(|key| !key.is_null());
    // YAML reads an unquoted `12345678` as a number. Without this check the key of OpenAI from the
    // environment would be sent to this provider instead.
    if configured.is_some_and(|key| !key.is_string()) {
        return Err(OpenAiError::InvalidConfig(format!(
            "`apiKey` of provider `{provider_id}` in models.yml is not text; put it in quotes"
        )));
    }
    if let Some(raw_key) = configured.and_then(Value::as_str) {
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
                    return Ok(ResolvedApiKey::secret(resolved));
                }
                return Err(OpenAiError::InvalidConfig(format!(
                    "environment variable `{var_name}` referenced by provider `{provider_id}` apiKey is unset or empty"
                )));
            }
        }
        if !trimmed.is_empty() {
            return Ok(ResolvedApiKey::secret(trimmed.to_owned()));
        }
    }

    if let Some(preset) = find_openai_compat_preset(provider_id) {
        let matches_preset_origin = same_origin(endpoint_url, preset.base_url);
        let allow_env_lookup =
            matches_preset_origin || (!preset.requires_api_key && is_loopback_url(endpoint_url));
        if allow_env_lookup {
            if let Some(env_key) = env_lookup(preset.env_api_key)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
            {
                return Ok(ResolvedApiKey::secret(env_key));
            }
        }
        if !preset.requires_api_key {
            return Ok(ResolvedApiKey::placeholder(format!(
                "oms-local-no-api-key-{}",
                preset.provider_id
            )));
        }
        if matches_preset_origin {
            return Err(OpenAiError::InvalidConfig(format!(
                "provider `{provider_id}` in models.yml has no non-empty `apiKey` (and {} is unset)",
                preset.env_api_key
            )));
        }
        return Err(OpenAiError::InvalidConfig(format!(
            "provider `{provider_id}` in models.yml has no non-empty `apiKey` ({} fallback is restricted to {}); set `apiKey: ${{{}}}` explicitly if intended for this server",
            preset.env_api_key, preset.base_url, preset.env_api_key
        )));
    }

    let openai_url = Url::parse(endpoint_url).ok().filter(|url| {
        url.host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case("api.openai.com"))
    });
    // Advice to set the key here would send it over the network in clear text.
    if openai_url
        .as_ref()
        .is_some_and(|url| url.scheme() != "https")
    {
        return Err(OpenAiError::InvalidConfig(format!(
            "provider `{provider_id}` in models.yml has no non-empty `apiKey`, and its `baseUrl` leads to api.openai.com without encryption; change `baseUrl` to start with `https://`"
        )));
    }
    if openai_url.is_some_and(|url| url.port().is_none_or(|port| port == 443)) {
        if let Some(fallback_env) = env_lookup("OPENAI_API_KEY")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
        {
            return Ok(ResolvedApiKey::secret(fallback_env));
        }
        return Err(OpenAiError::InvalidConfig(format!(
            "provider `{provider_id}` in models.yml has no non-empty `apiKey` (and OPENAI_API_KEY is unset)"
        )));
    }

    Err(OpenAiError::InvalidConfig(format!(
        "provider `{provider_id}` in models.yml has no non-empty `apiKey` (OPENAI_API_KEY fallback is restricted to https://api.openai.com); set `apiKey: ${{OPENAI_API_KEY}}` if that key is meant for this server, or any text if it needs none"
    )))
}

fn same_origin(left: &str, right: &str) -> bool {
    let (Ok(l_url), Ok(r_url)) = (Url::parse(left), Url::parse(right)) else {
        return false;
    };
    let (Ok(l_origin), Ok(r_origin)) = (canonical_origin(&l_url), canonical_origin(&r_url)) else {
        return false;
    };
    l_origin == r_origin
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
    resolved_key: ResolvedApiKey,
    epochs: Option<LiveEpochFence>,
) -> Result<LoadedLiveModelProfile, OpenAiError> {
    let api_key = resolved_key.value;
    if api_key.trim().is_empty() {
        return Err(OpenAiError::InvalidConfig(
            "provider apiKey must not be empty".to_owned(),
        ));
    }

    let handle_name = sanitize_bounded_id(&format!("oms-catalog-{}-api-key", meta.provider_id));
    let secret_handle = SecretHandleId::new(handle_name)?;

    let protected_secret = ProtectedSecret::new(
        secret_handle.as_str(),
        api_key.as_bytes().to_vec(),
        b"[REDACTED]".to_vec(),
    );
    let max_pattern_bytes = DEFAULT_MAX_PATTERN_BYTES.max(api_key.len());
    let redaction_rules = if resolved_key.is_placeholder || api_key.len() < MIN_REDACTED_KEY_BYTES {
        Vec::new()
    } else {
        vec![protected_secret.clone()]
    };
    let redactor =
        StreamingLiteralRedactor::new(redaction_rules, max_pattern_bytes).map_err(|error| {
            OpenAiError::InvalidConfig(format!("failed to construct secret redactor: {error}"))
        })?;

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
        account_tag: account_tag(&api_key),
    };

    let fence = epochs.unwrap_or_default();
    let broker = ScopedHttpCredentialBroker::new(fence.clone())?
        .with_redactor(redactor.clone())
        .map_err(|error| {
            OpenAiError::InvalidConfig(format!(
                "failed to attach secret redactor to credential broker: {error}"
            ))
        })?;
    broker.register_secret(bound_secret_entry(
        &profile,
        &profile.endpoint_url,
        api_key,
    )?)?;

    Ok(LoadedLiveModelProfile {
        profile,
        http_broker: Arc::new(broker),
        redactor,
        protected_secret,
        epochs: fence,
    })
}

/// Entry that allows `api_key` only for `POST` requests of the `OpenAI` provider to
/// `endpoint_url`, for the account of `profile`.
pub(crate) fn bound_secret_entry(
    profile: &ResolvedLiveModelProfile,
    endpoint_url: &str,
    api_key: String,
) -> Result<BrokerSecretEntry, OpenAiError> {
    let validated_url = validate_catalog_base_url(&profile.provider_id, endpoint_url)
        .map_err(|error| OpenAiError::InvalidConfig(error.to_string()))?;
    let parsed_url = Url::parse(&validated_url).map_err(|error| {
        OpenAiError::InvalidConfig(format!("invalid resolved endpoint URL: {error}"))
    })?;
    let origin = canonical_origin(&parsed_url)?;
    let entry = BrokerSecretEntry::new(
        profile.secret_handle.clone(),
        api_key,
        vec![origin],
        vec![parsed_url.path().to_owned()],
    )?;
    Ok(entry
        .with_allowed_methods(["POST"])
        .with_credential_scope(CredentialScope {
            provider_instance: PROVIDER_MODULE_ID.to_owned(),
            account: profile.account_affinity()?,
        }))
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
