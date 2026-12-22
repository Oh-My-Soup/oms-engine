//! Builds the `oms-provider-openai` provider for `oms run` and `oms tui` from the model catalog.

use std::sync::Arc;

use oms_contracts::SessionId;
use oms_model_catalog::LoadedLiveModelProfile;
use oms_provider_openai::{
    AnyOpenAiProvider, OpenAiApiKind, OpenAiChatCompletionsProvider, OpenAiResponsesProvider,
    ThinkingCallback, resolve_chat_completions_endpoint, resolve_responses_endpoint,
};
use oms_runtime::SqliteContributionResolver;
use oms_sdk::{ContributionResolver, EpochProvider, HttpCredentialBroker, Provider};
use oms_security_runtime::{BrokerSecretEntry, LiveEpochFence, canonical_origin};
use oms_storage_sqlite::SqliteSessionStore;
use url::Url;

use crate::CliResult;

pub(crate) fn parse_cli_api_flag(raw: &str) -> CliResult<Option<OpenAiApiKind>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(None),
        "responses" | "openai-responses" | "openai-codex-responses" => {
            Ok(Some(OpenAiApiKind::Responses))
        }
        "chat-completions" | "openai-completions" | "openai-chat-completions" => {
            Ok(Some(OpenAiApiKind::ChatCompletions))
        }
        other => Err(format!(
            "unsupported --api `{other}` (expected `auto`, `responses`, or `chat-completions`)"
        )),
    }
}

pub(crate) fn apply_catalog_overrides(
    loaded: &mut LoadedLiveModelProfile,
    endpoint_override: Option<&str>,
    api_override: Option<OpenAiApiKind>,
) -> CliResult<()> {
    if let Some(api) = api_override {
        loaded.profile.api_kind = api;
    }

    if endpoint_override.is_none() && api_override.is_none() {
        return Ok(());
    }

    let base_candidate = if let Some(explicit) = endpoint_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        explicit.to_owned()
    } else {
        let trimmed = loaded.profile.endpoint_url.trim().trim_end_matches('/');
        trimmed
            .strip_suffix("/chat/completions")
            .or_else(|| trimmed.strip_suffix("/responses"))
            .unwrap_or(trimmed)
            .to_owned()
    };

    let resolved_url = match loaded.profile.api_kind {
        OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(&base_candidate),
        OpenAiApiKind::Responses => resolve_responses_endpoint(&base_candidate),
    };

    if resolved_url != loaded.profile.endpoint_url {
        let parsed = Url::parse(&resolved_url).map_err(|error| {
            format!("invalid overridden endpoint URL `{resolved_url}`: {error}")
        })?;
        let origin = canonical_origin(&parsed)
            .map_err(|error| format!("invalid overridden endpoint origin: {error}"))?;
        let allowed_paths = if parsed.path().starts_with('/') && !parsed.path().is_empty() {
            vec![parsed.path().to_owned()]
        } else {
            Vec::new()
        };
        let secret_str = String::from_utf8(loaded.protected_secret.literal.clone())
            .map_err(|_| "brokered API secret is not valid UTF-8".to_owned())?;
        loaded
            .http_broker
            .register_secret(
                BrokerSecretEntry::new(
                    loaded.profile.secret_handle.clone(),
                    secret_str,
                    vec![origin],
                    allowed_paths,
                )
                .map_err(|error| {
                    format!("failed to re-register brokered secret for endpoint override: {error}")
                })?,
            )
            .map_err(|error| {
                format!("failed to update HTTP credential broker for endpoint override: {error}")
            })?;
        loaded.profile.endpoint_url = resolved_url;
    }

    Ok(())
}

pub(crate) fn build_any_openai_provider_from_loaded(
    loaded: &LoadedLiveModelProfile,
    epochs: LiveEpochFence,
    session_store: SqliteSessionStore,
    session_id: SessionId,
    thinking_cb: Option<ThinkingCallback>,
    instructions_override: Option<String>,
) -> CliResult<Arc<dyn Provider>> {
    let epoch_provider: Arc<dyn EpochProvider> = Arc::new(epochs);
    let contrib_resolver: Arc<dyn ContributionResolver> = Arc::new(
        SqliteContributionResolver::new(session_store, session_id, Some(loaded.redactor.clone())),
    );
    let broker: Arc<dyn HttpCredentialBroker> = Arc::clone(&loaded.http_broker) as _;
    let any_provider = match loaded.profile.api_kind {
        OpenAiApiKind::ChatCompletions => {
            let mut cfg = loaded
                .profile
                .to_chat_completions_config()
                .map_err(|error| format!("invalid Chat Completions catalog config: {error}"))?;
            cfg.instructions_override = instructions_override;
            let mut chat_provider = OpenAiChatCompletionsProvider::new(cfg, broker)
                .map_err(|error| {
                    format!("failed to construct OpenAiChatCompletionsProvider: {error}")
                })?
                .with_epoch_provider(epoch_provider)
                .with_contribution_resolver(contrib_resolver);
            if let Some(cb) = thinking_cb {
                chat_provider = chat_provider.with_thinking_callback(cb);
            }
            AnyOpenAiProvider::ChatCompletions(chat_provider)
        }
        OpenAiApiKind::Responses => {
            let mut cfg = loaded
                .profile
                .to_responses_config()
                .map_err(|error| format!("invalid Responses catalog config: {error}"))?;
            cfg.instructions_override = instructions_override;
            let responses_provider = OpenAiResponsesProvider::new(cfg, broker)
                .map_err(|error| format!("failed to construct OpenAiResponsesProvider: {error}"))?
                .with_epoch_provider(epoch_provider)
                .with_contribution_resolver(contrib_resolver);
            AnyOpenAiProvider::Responses(responses_provider)
        }
    };
    Ok(any_provider.into_arc_provider())
}
