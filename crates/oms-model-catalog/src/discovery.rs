//! Discovery of the live model from the `~/.oms/agent` files or the process environment.

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use oms_provider_openai::{
    ChatCompletionsCompat, OpenAiApiKind, OpenAiError, resolve_chat_completions_endpoint,
    resolve_responses_endpoint,
};
use oms_security_runtime::LiveEpochFence;
use serde_json::Value;

use crate::{
    credentials::{ResolvedProfileMetadata, register_brokered_profile, resolve_provider_api_key},
    profile::LoadedLiveModelProfile,
    selection::{
        apply_compat_overlay, infer_default_thinking_effort, parse_api_kind,
        resolve_target_selector, select_first_provider_and_model, select_provider_and_model,
        split_model_and_effort,
    },
    yaml::parse_yaml_to_json,
};

/// Default context window (tokens) when omitted from `models.yml` or discovered via env vars.
pub const DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS: u64 = 128_000;

/// Default max output tokens when omitted from `models.yml` or discovered via env vars.
pub const DEFAULT_CATALOG_MAX_OUTPUT_TOKENS: u64 = 16_384;

/// Default base URL used for environment-variable fallback when `OPENAI_BASE_URL` is unset.
pub const DEFAULT_ENV_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";

/// Default model role spec used for environment-variable fallback when `OMS_MODEL` is unset.
pub const DEFAULT_ENV_MODEL_SPEC: &str = "openai/gpt-5.4:high";

/// Resolve the default user `~/.oms/agent` directory (`$OMS_AGENT_DIR` if set, otherwise `$HOME/.oms/agent`).
pub fn default_oms_agent_dir() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("OMS_AGENT_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var("HOME").ok()?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed).join(".oms").join("agent"))
}

/// Discover and broker the user's default live model from `~/.oms/agent/{config.yml, models.yml}`,
/// automatically falling back to `OPENAI_API_KEY` + `OPENAI_BASE_URL` / `OMS_MODEL` when
/// `~/.oms/agent/models.yml` is absent.
pub fn load_default_oms_live_model(
    epochs: Option<LiveEpochFence>,
) -> Result<LoadedLiveModelProfile, OpenAiError> {
    if let Some(agent_dir) = default_oms_agent_dir() {
        load_live_model_from_agent_dir(&agent_dir, None, epochs)
    } else {
        load_live_model_from_files(None, None, None, epochs, |name| std::env::var(name).ok())
    }
}

/// Load and broker a live model profile from an `agent_dir` containing `config.yml` and `models.yml`
/// (falling back to process environment variables `OPENAI_API_KEY` + `OPENAI_BASE_URL` / `OMS_MODEL`
/// when `models.yml` does not exist).
pub fn load_live_model_from_agent_dir(
    agent_dir: &Path,
    role_or_spec_override: Option<&str>,
    epochs: Option<LiveEpochFence>,
) -> Result<LoadedLiveModelProfile, OpenAiError> {
    load_live_model_from_agent_dir_with_env(agent_dir, role_or_spec_override, epochs, |name| {
        std::env::var(name).ok()
    })
}

/// Deterministic variant of [`load_live_model_from_agent_dir`] accepting an injected environment
/// lookup closure.
pub fn load_live_model_from_agent_dir_with_env<F>(
    agent_dir: &Path,
    role_or_spec_override: Option<&str>,
    epochs: Option<LiveEpochFence>,
    env_lookup: F,
) -> Result<LoadedLiveModelProfile, OpenAiError>
where
    F: Fn(&str) -> Option<String>,
{
    let config_path = agent_dir.join("config.yml");
    let models_path = agent_dir.join("models.yml");
    load_live_model_from_files(
        Some(config_path.as_path()),
        Some(models_path.as_path()),
        role_or_spec_override,
        epochs,
        env_lookup,
    )
}

/// Load and broker a live model profile from explicit `config.yml` / `models.yml` paths,
/// falling back to `env_lookup` (`OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OMS_MODEL`, `OMS_OPENAI_API`)
/// when `models.yml` is absent.
pub fn load_live_model_from_files<F>(
    config_yml_path: Option<&Path>,
    models_yml_path: Option<&Path>,
    role_or_spec_override: Option<&str>,
    epochs: Option<LiveEpochFence>,
    env_lookup: F,
) -> Result<LoadedLiveModelProfile, OpenAiError>
where
    F: Fn(&str) -> Option<String>,
{
    let config_yaml_opt = match config_yml_path {
        Some(path) => read_optional_regular_file(path)?,
        None => None,
    };
    let models_yaml_opt = match models_yml_path {
        Some(path) => read_optional_regular_file(path)?,
        None => None,
    };

    if let Some(ref models_yaml) = models_yaml_opt {
        load_live_model_from_yaml_with_env(
            config_yaml_opt.as_deref(),
            models_yaml,
            role_or_spec_override,
            epochs,
            &env_lookup,
        )
    } else {
        load_live_model_from_env_only(
            config_yaml_opt.as_deref(),
            role_or_spec_override,
            epochs,
            &env_lookup,
        )
    }
}

/// Parse in-memory `config.yml` and `models.yml` YAML strings and register the resolved provider
/// `apiKey` directly into a fresh [`oms_security_runtime::ScopedHttpCredentialBroker`] +
/// [`oms_security_runtime::StreamingLiteralRedactor`].
pub fn load_live_model_from_yaml_strs(
    config_yaml: Option<&str>,
    models_yaml: &str,
    role_or_spec_override: Option<&str>,
    epochs: Option<LiveEpochFence>,
) -> Result<LoadedLiveModelProfile, OpenAiError> {
    load_live_model_from_yaml_with_env(
        config_yaml,
        models_yaml,
        role_or_spec_override,
        epochs,
        &|name| std::env::var(name).ok(),
    )
}

fn read_optional_regular_file(path: &Path) -> Result<Option<String>, OpenAiError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(OpenAiError::InvalidConfig(format!(
                "failed to stat `{}`: {error}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(OpenAiError::InvalidConfig(format!(
            "refusing to read symlinked configuration file `{}`",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(OpenAiError::InvalidConfig(format!(
            "configuration path `{}` is not a regular file",
            path.display()
        )));
    }
    let content = fs::read_to_string(path).map_err(|error| {
        OpenAiError::InvalidConfig(format!("failed to read `{}`: {error}", path.display()))
    })?;
    Ok(Some(content))
}

fn load_live_model_from_yaml_with_env<F>(
    config_yaml: Option<&str>,
    models_yaml: &str,
    role_or_spec_override: Option<&str>,
    epochs: Option<LiveEpochFence>,
    env_lookup: &F,
) -> Result<LoadedLiveModelProfile, OpenAiError>
where
    F: Fn(&str) -> Option<String>,
{
    let config_doc = match config_yaml {
        Some(raw) if !raw.trim().is_empty() => Some(parse_yaml_to_json(raw)?),
        _ => None,
    };
    let models_doc = parse_yaml_to_json(models_yaml)?;

    let providers_obj = models_doc
        .get("providers")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            OpenAiError::InvalidConfig(
                "models.yml must contain a top-level `providers` mapping".to_owned(),
            )
        })?;
    if providers_obj.is_empty() {
        return Err(OpenAiError::InvalidConfig(
            "models.yml `providers` mapping must not be empty".to_owned(),
        ));
    }

    // Determine target role selector:
    // 1. Explicit `role_or_spec_override` (either role name like `"default"` or `"provider/model:effort"`)
    // 2. `config.yml` `modelRoles.default`
    // 3. `OMS_MODEL` environment variable
    // 4. First provider / first model in `models.yml`.
    let raw_selector =
        resolve_target_selector(config_doc.as_ref(), role_or_spec_override, env_lookup);

    let (provider_id, provider_val, model_val, explicit_effort) = match raw_selector {
        Some(ref spec) => select_provider_and_model(providers_obj, spec)?,
        None => select_first_provider_and_model(providers_obj)?,
    };

    let model_id = model_val
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            OpenAiError::InvalidConfig(format!(
                "provider `{provider_id}` contains a model entry missing a non-empty `id`"
            ))
        })?
        .to_owned();

    let display_name = model_val
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&model_id)
        .to_owned();

    let context_window_tokens = model_val
        .get("contextWindow")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS);

    let max_output_tokens = model_val
        .get("maxTokens")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_CATALOG_MAX_OUTPUT_TOKENS);

    let thinking_effort = match explicit_effort {
        Some(eff) => eff,
        None => infer_default_thinking_effort(model_val),
    };

    let base_url = provider_val
        .get("baseUrl")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            OpenAiError::InvalidConfig(format!(
                "provider `{provider_id}` in models.yml is missing a non-empty `baseUrl`"
            ))
        })?;

    let api_str = model_val
        .get("api")
        .and_then(Value::as_str)
        .or_else(|| provider_val.get("api").and_then(Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let api_kind = parse_api_kind(api_str, base_url)?;
    let endpoint_url = match api_kind {
        OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(base_url),
        OpenAiApiKind::Responses => resolve_responses_endpoint(base_url),
    };

    let mut compat = ChatCompletionsCompat::default();
    if let Some(p_compat) = provider_val.get("compat") {
        compat = apply_compat_overlay(compat, p_compat)?;
    }
    if let Some(m_compat) = model_val.get("compat") {
        compat = apply_compat_overlay(compat, m_compat)?;
    }

    let api_key = resolve_provider_api_key(provider_id, provider_val, env_lookup)?;

    register_brokered_profile(
        ResolvedProfileMetadata {
            provider_id: provider_id.to_owned(),
            model_id,
            display_name,
            thinking_effort,
            context_window_tokens,
            max_output_tokens,
            api_kind,
            endpoint_url,
            compat,
        },
        api_key,
        epochs,
    )
}

fn load_live_model_from_env_only<F>(
    config_yaml: Option<&str>,
    role_or_spec_override: Option<&str>,
    epochs: Option<LiveEpochFence>,
    env_lookup: &F,
) -> Result<LoadedLiveModelProfile, OpenAiError>
where
    F: Fn(&str) -> Option<String>,
{
    let api_key = env_lookup("OPENAI_API_KEY")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            OpenAiError::InvalidConfig(
                "neither ~/.oms/agent/models.yml nor non-empty OPENAI_API_KEY environment variable was found"
                    .to_owned(),
            )
        })?;

    let config_doc = match config_yaml {
        Some(raw) if !raw.trim().is_empty() => Some(parse_yaml_to_json(raw)?),
        _ => None,
    };

    let base_url = env_lookup("OPENAI_BASE_URL")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_ENV_OPENAI_BASE_URL.to_owned());

    let raw_spec = resolve_target_selector(config_doc.as_ref(), role_or_spec_override, env_lookup)
        .unwrap_or_else(|| DEFAULT_ENV_MODEL_SPEC.to_owned());

    let (provider_id, model_and_effort) = match raw_spec.split_once('/') {
        Some((prefix, rest)) if !prefix.trim().is_empty() && !rest.trim().is_empty() => {
            (prefix.trim().to_owned(), rest.trim())
        }
        _ => ("openai".to_owned(), raw_spec.trim()),
    };

    let (model_id, thinking_effort) = split_model_and_effort(model_and_effort, None);
    let explicit_api = env_lookup("OMS_OPENAI_API");
    let api_kind = parse_api_kind(explicit_api.as_deref(), &base_url)?;
    let endpoint_url = match api_kind {
        OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(&base_url),
        OpenAiApiKind::Responses => resolve_responses_endpoint(&base_url),
    };

    let is_official_openai = base_url.contains("api.openai.com");
    let compat = if is_official_openai {
        ChatCompletionsCompat::strict_openai().with_supports_reasoning_effort(true)
    } else {
        ChatCompletionsCompat::default().with_supports_reasoning_effort(true)
    };

    let effort_str = thinking_effort.unwrap_or_else(|| "high".to_owned());
    let display_name = format!("{model_id} ({provider_id})");

    register_brokered_profile(
        ResolvedProfileMetadata {
            provider_id,
            model_id,
            display_name,
            thinking_effort: effort_str,
            context_window_tokens: DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS,
            max_output_tokens: DEFAULT_CATALOG_MAX_OUTPUT_TOKENS,
            api_kind,
            endpoint_url,
            compat,
        },
        api_key,
        epochs,
    )
}
