//! Builds the provider for `oms run` without a model catalog: the key comes from an environment
//! variable, the endpoint from the command line.

use std::sync::Arc;

use oms_contracts::{
    CapabilitySpec, CredentialScope, ProviderAccountAffinity, RedirectPolicy, SecretHandleId,
    SessionId,
};
use oms_provider_openai::{
    AnyOpenAiProvider, ChatCompletionsCompat, DEFAULT_OPENAI_RESPONSES_ENDPOINT, OpenAiApiKind,
    OpenAiChatCompletionsConfig, OpenAiChatCompletionsProvider, OpenAiResponsesConfig,
    OpenAiResponsesProvider, PROVIDER_MODULE_ID, ThinkingCallback,
    resolve_chat_completions_endpoint,
};
use oms_runtime::{SqliteContributionResolver, SqliteReplayPayloadStore};
use oms_sdk::{ContributionResolver, EpochProvider, Provider};
use oms_security_runtime::{
    BrokerSecretEntry, LiveEpochFence, ScopedHttpCredentialBroker, StreamingLiteralRedactor,
    account_tag, canonical_origin,
};
use oms_storage_sqlite::SqliteSessionStore;
use url::Url;

use crate::{
    CliResult, cli_args::RunArgs, openai_provider::provider_capabilities,
    redaction::build_cli_api_key_redactor,
};

/// Provider, the capabilities it needs, the model name and the redactor of its key.
pub(crate) type RunProvider = (
    Arc<dyn Provider>,
    Vec<CapabilitySpec>,
    String,
    Option<StreamingLiteralRedactor>,
);

pub(crate) fn build_env_key_provider(
    args: &RunArgs,
    api_flag_override: Option<OpenAiApiKind>,
    epochs: &LiveEpochFence,
    session_store: &SqliteSessionStore,
    session_id: SessionId,
    thinking_cb: ThinkingCallback,
) -> CliResult<RunProvider> {
    let raw_endpoint = args
        .endpoint
        .as_deref()
        .unwrap_or(DEFAULT_OPENAI_RESPONSES_ENDPOINT)
        .trim();
    let model_name = args
        .model
        .as_deref()
        .unwrap_or("gpt-5-codex")
        .trim()
        .to_owned();

    let api_kind = match api_flag_override {
        Some(explicit) => explicit,
        None => {
            if raw_endpoint
                .trim_end_matches('/')
                .ends_with("/chat/completions")
            {
                OpenAiApiKind::ChatCompletions
            } else {
                OpenAiApiKind::Responses
            }
        }
    };

    let resolved_endpoint = match api_kind {
        OpenAiApiKind::Responses => raw_endpoint.to_owned(),
        OpenAiApiKind::ChatCompletions => resolve_chat_completions_endpoint(raw_endpoint),
    };

    let parsed_endpoint = Url::parse(&resolved_endpoint)
        .map_err(|error| format!("invalid --endpoint URL `{resolved_endpoint}`: {error}"))?;
    let endpoint_origin = canonical_origin(&parsed_endpoint)
        .map_err(|error| format!("invalid --endpoint origin: {error}"))?;
    let allowed_paths = if parsed_endpoint.path().starts_with('/') {
        vec![parsed_endpoint.path().to_owned()]
    } else {
        Vec::new()
    };

    let api_key = std::env::var(&args.api_key_env).map_err(|_| {
        format!(
            "API key environment variable `{}` is not set",
            args.api_key_env
        )
    })?;
    if api_key.trim().is_empty() {
        return Err(format!(
            "API key environment variable `{}` must not be empty",
            args.api_key_env
        ));
    }

    let secret_handle = SecretHandleId::new("openai-api-key")
        .map_err(|error| format!("invalid secret handle: {error}"))?;

    let needs = provider_capabilities(&resolved_endpoint, &secret_handle)?;
    // Another key is another account, whose signed provider state must not be mixed in.
    let affinity = ProviderAccountAffinity::new(format!("oms-cli-{}", account_tag(&api_key)))
        .map_err(|error| format!("invalid account affinity: {error}"))?;

    let active_redactor = build_cli_api_key_redactor(&api_key)?;
    let redactor = Some(active_redactor.clone());

    let http_broker = ScopedHttpCredentialBroker::new(epochs.clone())
        .map_err(|error| format!("failed to construct HTTP credential broker: {error}"))?
        .with_redactor(active_redactor.clone());
    http_broker
        .register_secret(
            BrokerSecretEntry::new(
                secret_handle.clone(),
                api_key,
                vec![endpoint_origin],
                allowed_paths,
            )
            .map_err(|error| format!("failed to register provider secret on HTTP broker: {error}"))?
            .with_allowed_methods(["POST"])
            .with_credential_scope(CredentialScope {
                provider_instance: PROVIDER_MODULE_ID.to_owned(),
                account: affinity.clone(),
            }),
        )
        .map_err(|error| format!("failed to register secret entry: {error}"))?;
    let http_broker = Arc::new(http_broker);

    let epoch_provider: Arc<dyn EpochProvider> = Arc::new(epochs.clone());
    let contrib_resolver: Arc<dyn ContributionResolver> = Arc::new(
        SqliteContributionResolver::new(session_store.clone(), session_id, redactor.clone()),
    );
    let replay_store = Arc::new(
        SqliteReplayPayloadStore::new(session_store.clone(), session_id)
            .with_redactor(active_redactor),
    );

    let any_provider = match api_kind {
        OpenAiApiKind::Responses => {
            let provider_cfg = OpenAiResponsesConfig::new(
                resolved_endpoint,
                model_name.clone(),
                affinity,
                secret_handle,
            )
            .with_redirect_policy(RedirectPolicy::DenyAll);
            let responses_provider =
                OpenAiResponsesProvider::new(provider_cfg, Arc::clone(&http_broker) as _)
                    .map_err(|error| {
                        format!("failed to construct OpenAiResponsesProvider: {error}")
                    })?
                    .with_epoch_provider(epoch_provider)
                    .with_contribution_resolver(contrib_resolver)
                    .with_replay_store(replay_store);
            AnyOpenAiProvider::Responses(responses_provider)
        }
        OpenAiApiKind::ChatCompletions => {
            let provider_cfg = OpenAiChatCompletionsConfig::new(
                resolved_endpoint,
                model_name.clone(),
                affinity,
                secret_handle,
            )
            .with_compat(ChatCompletionsCompat::default())
            .with_redirect_policy(RedirectPolicy::DenyAll);
            let chat_provider =
                OpenAiChatCompletionsProvider::new(provider_cfg, Arc::clone(&http_broker) as _)
                    .map_err(|error| {
                        format!("failed to construct OpenAiChatCompletionsProvider: {error}")
                    })?
                    .with_epoch_provider(epoch_provider)
                    .with_contribution_resolver(contrib_resolver)
                    .with_replay_store(replay_store)
                    .with_thinking_callback(thinking_cb);
            AnyOpenAiProvider::ChatCompletions(chat_provider)
        }
    };
    Ok((
        any_provider.into_arc_provider(),
        needs,
        model_name,
        redactor,
    ))
}
