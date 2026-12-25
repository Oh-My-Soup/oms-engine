//! Discovery of the live model from the `~/.oms/agent` files or the process environment.

use std::{
    fmt, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use oms_platform_user::home_dir;
use oms_provider_openai::{
    ChatCompletionsCompat, DEFAULT_CODEX_BASE_URL, OpenAiApiKind, OpenAiError,
    resolve_chat_completions_endpoint, resolve_codex_responses_endpoint,
    resolve_responses_endpoint,
};
use oms_security_runtime::LiveEpochFence;
use serde_json::{Map, Value};
use url::Url;

use crate::{
    bundled::normalize_provider_id,
    compat_presets::find_openai_compat_preset,
    credentials::{
        ResolvedApiKey, ResolvedProfileMetadata, register_brokered_profile,
        resolve_provider_api_key,
    },
    multi_api::{merge_model_override_json, validate_catalog_base_url},
    profile::LoadedLiveModelProfile,
    selection::{
        apply_compat_overlay, infer_default_thinking_effort, lookup_provider_entry, parse_api_kind,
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

/// Resolve the default user `~/.oms/agent` directory (`$OMS_AGENT_DIR` if set, otherwise `.oms/agent` in the home directory).
pub fn default_oms_agent_dir() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("OMS_AGENT_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    home_dir().map(|home| home.join(".oms").join("agent"))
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
    ModelCatalog::parse(config_yaml, models_yaml)?.load_with_env(
        role_or_spec_override,
        epochs,
        env_lookup,
    )
}

/// The provider and the model that a selector leads to, and the effort in the selector.
type Selected<'a> = (&'a str, &'a Value, Value, Option<String>);

/// The catalog of an agent directory, read once.
///
/// Every answer is about the files as they were then. Unlike [`load_live_model_from_agent_dir`], it
/// never makes up a model from the environment, so the key of `OpenAI` cannot take the place of the
/// key of a provider whose file has just vanished.
pub struct ModelCatalog {
    config: Option<Value>,
    providers: Map<String, Value>,
}

impl fmt::Debug for ModelCatalog {
    /// The providers hold API keys, so only their names are shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelCatalog")
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl ModelCatalog {
    /// Read `models.yml` and `config.yml` in `agent_dir`. Returns `None` only if there is no
    /// `models.yml`.
    pub fn read(agent_dir: &Path) -> Result<Option<Self>, OpenAiError> {
        let Some(models_yaml) = read_optional_regular_file(&agent_dir.join("models.yml"))? else {
            return Ok(None);
        };
        let config_yaml = read_optional_regular_file(&agent_dir.join("config.yml"))?;
        Self::parse(config_yaml.as_deref(), &models_yaml).map(Some)
    }

    pub(crate) fn parse(config_yaml: Option<&str>, models_yaml: &str) -> Result<Self, OpenAiError> {
        let config = match config_yaml {
            Some(raw) if !raw.trim().is_empty() => Some(parse_yaml_to_json(raw)?),
            _ => None,
        };
        let mut models_doc = parse_yaml_to_json(models_yaml)?;
        let Some(Value::Object(providers)) = models_doc.get_mut("providers").map(Value::take)
        else {
            return Err(OpenAiError::InvalidConfig(
                "models.yml must contain a top-level `providers` mapping".to_owned(),
            ));
        };
        if providers.is_empty() {
            return Err(OpenAiError::InvalidConfig(
                "models.yml `providers` mapping must not be empty".to_owned(),
            ));
        }
        Ok(Self { config, providers })
    }

    pub(crate) fn providers_map(&self) -> &Map<String, Value> {
        &self.providers
    }

    /// Whether `models.yml` has a provider with this ID (including canonical provider aliases).
    pub fn has_provider(&self, provider_id: &str) -> bool {
        lookup_provider_entry(&self.providers, provider_id).is_some()
    }

    /// Whether `modelRoles` in `config.yml` has this role.
    pub fn has_role(&self, name: &str) -> bool {
        self.config
            .as_ref()
            .and_then(|config| config.get("modelRoles")?.get(name.trim())?.as_str())
            .is_some_and(|model| !model.trim().is_empty())
    }

    /// The IDs of the provider and the model that `selector` leads to: a role, `model[:effort]` or
    /// `provider/model[:effort]`. Without one, those of the default model. Needs no API key.
    pub fn find(&self, selector: Option<&str>) -> Result<(String, String), OpenAiError> {
        let (provider_id, _, model, _) =
            self.select(selector, &|name: &str| std::env::var(name).ok())?;
        Ok((provider_id.to_owned(), model_id(provider_id, &model)?))
    }

    /// Load the model that `selector` leads to, as in [`Self::find`], with the key of its provider.
    pub fn load(
        &self,
        selector: Option<&str>,
        epochs: Option<LiveEpochFence>,
    ) -> Result<LoadedLiveModelProfile, OpenAiError> {
        self.load_with_env(selector, epochs, &|name: &str| std::env::var(name).ok())
    }

    /// The selector is, in this order:
    /// 1. `selector`, a role name like `"default"` or `"provider/model:effort"`
    /// 2. `config.yml` `modelRoles.default`
    /// 3. The `OMS_MODEL` environment variable
    /// 4. The first model of the first provider in `models.yml`
    fn select<F>(&self, selector: Option<&str>, env_lookup: &F) -> Result<Selected<'_>, OpenAiError>
    where
        F: Fn(&str) -> Option<String>,
    {
        match resolve_target_selector(self.config.as_ref(), selector, env_lookup) {
            Some(spec) => select_provider_and_model(&self.providers, &spec),
            None => select_first_provider_and_model(&self.providers),
        }
    }

    fn load_with_env<F>(
        &self,
        selector: Option<&str>,
        epochs: Option<LiveEpochFence>,
        env_lookup: &F,
    ) -> Result<LoadedLiveModelProfile, OpenAiError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let (provider_id, provider_val, model_val, explicit_effort) =
            self.select(selector, env_lookup)?;
        let model_id = model_id(provider_id, &model_val)?;
        load_selected_model(
            provider_id,
            provider_val,
            model_id,
            &model_val,
            explicit_effort,
            epochs,
            env_lookup,
        )
    }
}

fn model_id(provider_id: &str, model_val: &Value) -> Result<String, OpenAiError> {
    model_val
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            OpenAiError::InvalidConfig(format!(
                "provider `{provider_id}` contains a model entry missing a non-empty `id`"
            ))
        })
}

fn load_selected_model<F>(
    provider_id: &str,
    provider_val: &Value,
    model_id: String,
    model_val: &Value,
    explicit_effort: Option<String>,
    epochs: Option<LiveEpochFence>,
    env_lookup: &F,
) -> Result<LoadedLiveModelProfile, OpenAiError>
where
    F: Fn(&str) -> Option<String>,
{
    let merged_model = merge_model_override_json(model_val, provider_val, &model_id)?;
    let model_val = &merged_model;

    let display_name = model_val
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&model_id)
        .to_owned();

    let context_window_tokens = parse_strict_positive_u64(
        model_val,
        "contextWindow",
        "context_window_tokens",
        DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS,
        provider_id,
        &model_id,
    )?;

    let max_output_tokens = parse_strict_positive_u64(
        model_val,
        "maxTokens",
        "max_output_tokens",
        DEFAULT_CATALOG_MAX_OUTPUT_TOKENS,
        provider_id,
        &model_id,
    )?;

    let thinking_effort = match explicit_effort {
        Some(eff) => eff,
        None => infer_default_thinking_effort(model_val),
    };

    let preset = find_openai_compat_preset(provider_id);
    let raw_base_url = match provider_val.get("baseUrl") {
        None | Some(Value::Null) => {
            preset.as_ref().map(|entry| entry.base_url).ok_or_else(|| {
                OpenAiError::InvalidConfig(format!(
                    "provider `{provider_id}` in models.yml is missing a non-empty `baseUrl`"
                ))
            })?
        }
        Some(Value::String(raw_url)) => {
            let trimmed = raw_url.trim();
            if trimmed.is_empty() {
                return Err(OpenAiError::InvalidConfig(format!(
                    "provider `{provider_id}` in models.yml `baseUrl` must not be empty"
                )));
            }
            trimmed
        }
        Some(_) => {
            return Err(OpenAiError::InvalidConfig(format!(
                "provider `{provider_id}` in models.yml `baseUrl` must be a string"
            )));
        }
    };
    let validated_base_url = validate_catalog_base_url(provider_id, raw_base_url)
        .map_err(|error| OpenAiError::InvalidConfig(error.to_string()))?;
    let base_url = validated_base_url.as_str();

    let provider_api_str = parse_optional_api_str(
        &format!("provider `{provider_id}`"),
        provider_val.get("api"),
    )?;
    let model_api_str = parse_optional_api_str(
        &format!("model `{provider_id}/{model_id}`"),
        model_val.get("api"),
    )?;
    let api_str = model_api_str.or(provider_api_str);

    let api_kind = parse_api_kind(api_str, base_url)?;
    let endpoint_url = match api_kind {
        OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(base_url),
        OpenAiApiKind::Responses => resolve_responses_endpoint(base_url),
        OpenAiApiKind::CodexResponses => resolve_codex_responses_endpoint(base_url),
    };

    let mut compat = preset
        .as_ref()
        .map_or_else(ChatCompletionsCompat::default, |entry| entry.compat.clone());
    if let Some(p_compat) = provider_val.get("compat") {
        compat = apply_compat_overlay(compat, p_compat)?;
    }
    if let Some(m_compat) = model_val.get("compat") {
        compat = apply_compat_overlay(compat, m_compat)?;
    }

    let api_key = resolve_provider_api_key(provider_id, provider_val, &endpoint_url, env_lookup)?;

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

    let explicit_base_url = env_lookup("OPENAI_BASE_URL")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());

    let raw_spec = resolve_target_selector(config_doc.as_ref(), role_or_spec_override, env_lookup)
        .unwrap_or_else(|| DEFAULT_ENV_MODEL_SPEC.to_owned());

    let (provider_id, model_and_effort) = match raw_spec.split_once('/') {
        Some((prefix, rest)) if !prefix.trim().is_empty() && !rest.trim().is_empty() => {
            (prefix.trim().to_owned(), rest.trim())
        }
        _ => ("openai".to_owned(), raw_spec.trim()),
    };

    let (model_id, thinking_effort) = split_model_and_effort(model_and_effort, None);
    let explicit_api = env_lookup("OMS_OPENAI_API")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let is_codex_provider = normalize_provider_id(&provider_id) == "openai-codex";
    let api_kind = if explicit_api.is_none() && is_codex_provider {
        OpenAiApiKind::CodexResponses
    } else {
        parse_api_kind(
            explicit_api.as_deref(),
            explicit_base_url
                .as_deref()
                .unwrap_or(DEFAULT_ENV_OPENAI_BASE_URL),
        )?
    };
    let base_url = explicit_base_url.unwrap_or_else(|| match api_kind {
        OpenAiApiKind::CodexResponses => DEFAULT_CODEX_BASE_URL.to_owned(),
        OpenAiApiKind::ChatCompletions | OpenAiApiKind::Responses => {
            DEFAULT_ENV_OPENAI_BASE_URL.to_owned()
        }
    });
    let base_url = validate_catalog_base_url(&provider_id, &base_url)
        .map_err(|error| OpenAiError::InvalidConfig(error.to_string()))?;
    let endpoint_url = match api_kind {
        OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(&base_url),
        OpenAiApiKind::Responses => resolve_responses_endpoint(&base_url),
        OpenAiApiKind::CodexResponses => resolve_codex_responses_endpoint(&base_url),
    };

    let is_official_openai = Url::parse(&base_url).is_ok_and(|url| {
        url.scheme() == "https"
            && url
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case("api.openai.com"))
    });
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
        ResolvedApiKey::secret(api_key),
        epochs,
    )
}

fn parse_optional_api_str<'a>(
    scope: &str,
    raw: Option<&'a Value>,
) -> Result<Option<&'a str>, OpenAiError> {
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw_api)) => {
            let trimmed = raw_api.trim();
            if trimmed.is_empty() {
                Err(OpenAiError::InvalidConfig(format!(
                    "{scope} `api` must be a non-empty string"
                )))
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(OpenAiError::InvalidConfig(format!(
            "{scope} `api` must be a non-empty string"
        ))),
    }
}

fn parse_strict_positive_u64_value(
    field: &str,
    raw: &Value,
    provider_id: &str,
    model_id: &str,
) -> Result<Option<u64>, OpenAiError> {
    if raw.is_null() {
        return Ok(None);
    }
    let Some(num) = raw.as_u64() else {
        return Err(OpenAiError::InvalidConfig(format!(
            "model `{provider_id}/{model_id}` field `{field}` must be a positive integer"
        )));
    };
    if num == 0 {
        return Err(OpenAiError::InvalidConfig(format!(
            "model `{provider_id}/{model_id}` field `{field}` must be greater than 0"
        )));
    }
    Ok(Some(num))
}

fn parse_strict_positive_u64(
    model_val: &Value,
    primary: &str,
    alternate: &str,
    default_value: u64,
    provider_id: &str,
    model_id: &str,
) -> Result<u64, OpenAiError> {
    match (model_val.get(primary), model_val.get(alternate)) {
        (None, None) => Ok(default_value),
        (Some(raw), None) => {
            Ok(
                parse_strict_positive_u64_value(primary, raw, provider_id, model_id)?
                    .unwrap_or(default_value),
            )
        }
        (None, Some(raw)) => {
            Ok(
                parse_strict_positive_u64_value(alternate, raw, provider_id, model_id)?
                    .unwrap_or(default_value),
            )
        }
        (Some(prim), Some(alt)) => {
            parse_strict_positive_u64_value(primary, prim, provider_id, model_id)?;
            parse_strict_positive_u64_value(alternate, alt, provider_id, model_id)?;
            Err(OpenAiError::InvalidConfig(format!(
                "model `{provider_id}/{model_id}` cannot specify both `{primary}` and `{alternate}`"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_catalog_answers_from_the_files_that_it_has_read() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ModelCatalog::read(dir.path()).unwrap().is_none());

        let models = "providers:\n  own:\n    baseUrl: https://own.example/v1\n    apiKey: \"sk-own-0123456789\"\n    models:\n      - id: mine\n      - id: other\n";
        fs::write(dir.path().join("models.yml"), models).unwrap();
        fs::write(
            dir.path().join("config.yml"),
            "modelRoles:\n  small: own/other\n",
        )
        .unwrap();
        let catalog = ModelCatalog::read(dir.path()).unwrap().unwrap();
        fs::remove_file(dir.path().join("models.yml")).unwrap();

        assert!(catalog.has_provider("own") && !catalog.has_provider("openai"));
        assert!(catalog.has_role("small") && !catalog.has_role("mine"));
        let found = catalog.find(Some("small")).unwrap();
        assert_eq!(found, ("own".to_owned(), "other".to_owned()));
        assert!(catalog.find(Some("typo")).is_err());
        let loaded = catalog.load(Some("own/mine"), None).unwrap();
        assert_eq!(loaded.protected_secret.literal, b"sk-own-0123456789");
        assert!(!format!("{catalog:?}").contains("sk-own"));
    }
}
