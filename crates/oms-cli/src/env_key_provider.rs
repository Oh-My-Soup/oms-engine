//! Builds the provider for `oms run` without a model catalog: the key comes from an environment
//! variable, the endpoint from the command line.

use std::{env::VarError, sync::Arc};

use oms_contracts::{
    CapabilitySpec, CredentialScope, ProviderAccountAffinity, RedirectPolicy, SecretHandleId,
    SessionId,
};
use oms_model_catalog::validate_catalog_base_url;
use oms_provider_openai::{
    AnyOpenAiProvider, ChatCompletionsCompat, CodexResponsesConfig, CodexResponsesProvider,
    DEFAULT_CODEX_RESPONSES_ENDPOINT, DEFAULT_OPENAI_CHAT_COMPLETIONS_ENDPOINT,
    DEFAULT_OPENAI_RESPONSES_ENDPOINT, OpenAiApiKind, OpenAiChatCompletionsConfig,
    OpenAiChatCompletionsProvider, OpenAiResponsesConfig, OpenAiResponsesProvider,
    PROVIDER_MODULE_ID, ThinkingCallback,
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
    CliResult,
    cli_args::RunArgs,
    openai_provider::{provider_capabilities, session_image_resolver},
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
    if let Some(explicit_endpoint) = args.endpoint.as_deref() {
        validate_catalog_base_url("openai", explicit_endpoint)
            .map_err(|error| format!("invalid --endpoint URL: {error}"))?;
    }
    let (api_kind, resolved_endpoint) =
        resolve_env_api_and_endpoint(args.endpoint.as_deref(), api_flag_override)?;
    let model_name = args
        .model
        .as_deref()
        .unwrap_or("gpt-5-codex")
        .trim()
        .to_owned();

    let resolved_endpoint = validate_catalog_base_url("openai", &resolved_endpoint)
        .map_err(|error| format!("invalid --endpoint URL: {error}"))?;
    let parsed_endpoint = Url::parse(&resolved_endpoint)
        .map_err(|error| format!("invalid --endpoint URL: {error}"))?;
    let endpoint_origin = canonical_origin(&parsed_endpoint)
        .map_err(|error| format!("invalid --endpoint origin: {error}"))?;
    let allowed_paths = if parsed_endpoint.path().starts_with('/') {
        vec![parsed_endpoint.path().to_owned()]
    } else {
        Vec::new()
    };

    let api_key = check_api_key(&args.api_key_env, std::env::var(&args.api_key_env))?;

    let secret_handle = SecretHandleId::new("openai-api-key")
        .map_err(|error| format!("invalid secret handle: {error}"))?;

    let needs = provider_capabilities(&resolved_endpoint, &secret_handle)?;
    // Another key is another account, whose signed provider state must not be mixed in.
    let affinity = ProviderAccountAffinity::new(format!("oms-cli-{}", account_tag(&api_key)))
        .map_err(|error| format!("invalid account affinity: {error}"))?;

    let active_redactor = StreamingLiteralRedactor::with_default_limit(Vec::new())
        .map_err(|error| format!("failed to build streaming secret redactor: {error}"))?;
    let redactor = Some(active_redactor.clone());

    let http_broker = ScopedHttpCredentialBroker::new(epochs.clone())
        .map_err(|error| format!("failed to construct HTTP credential broker: {error}"))?
        .with_redactor(active_redactor.clone())
        .map_err(|error| format!("failed to attach streaming secret redactor: {error}"))?;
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
        OpenAiApiKind::CodexResponses => {
            let mut provider_cfg =
                CodexResponsesConfig::new(model_name.clone(), affinity, secret_handle)
                    .with_redirect_policy(RedirectPolicy::DenyAll);
            provider_cfg.endpoint_url = resolved_endpoint;
            let codex_provider =
                CodexResponsesProvider::new(provider_cfg, Arc::clone(&http_broker) as _)
                    .map_err(|error| {
                        format!("failed to construct CodexResponsesProvider: {error}")
                    })?
                    .with_epoch_provider(epoch_provider)
                    .with_contribution_resolver(contrib_resolver)
                    .with_replay_store(replay_store);
            AnyOpenAiProvider::CodexResponses(codex_provider)
        }
    };
    Ok((
        any_provider
            .with_image_resolver(session_image_resolver(session_store, session_id))
            .into_arc_provider(),
        needs,
        model_name,
        redactor,
    ))
}

fn resolve_env_api_and_endpoint(
    endpoint: Option<&str>,
    api_flag_override: Option<OpenAiApiKind>,
) -> CliResult<(OpenAiApiKind, String)> {
    let explicit_endpoint = match endpoint {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("--endpoint must not be empty".to_owned());
            }
            Some(trimmed)
        }
        None => None,
    };

    let api_kind = match api_flag_override {
        Some(explicit) => explicit,
        None => explicit_endpoint
            .and_then(OpenAiApiKind::from_endpoint)
            .unwrap_or(OpenAiApiKind::Responses),
    };

    let raw_endpoint = explicit_endpoint.unwrap_or(match api_kind {
        OpenAiApiKind::CodexResponses => DEFAULT_CODEX_RESPONSES_ENDPOINT,
        OpenAiApiKind::ChatCompletions => DEFAULT_OPENAI_CHAT_COMPLETIONS_ENDPOINT,
        OpenAiApiKind::Responses => DEFAULT_OPENAI_RESPONSES_ENDPOINT,
    });

    let resolved_endpoint = match api_kind {
        OpenAiApiKind::Responses => raw_endpoint.to_owned(),
        OpenAiApiKind::ChatCompletions | OpenAiApiKind::CodexResponses => {
            api_kind.resolve_endpoint(raw_endpoint)
        }
    };

    Ok((api_kind, resolved_endpoint))
}

/// Take the key from the value of the environment variable `name`.
///
/// Spaces and line ends around it do not belong to the key. The redactor would otherwise look for
/// them too, and miss the key in the text of a model.
fn check_api_key(name: &str, value: Result<String, VarError>) -> CliResult<String> {
    let value = value.map_err(|error| match error {
        VarError::NotPresent => format!("API key environment variable `{name}` is not set"),
        // The error itself would print the value.
        VarError::NotUnicode(_) => {
            format!("API key environment variable `{name}` is not valid UTF-8")
        }
    })?;
    let key = value.trim();
    if key.is_empty() {
        return Err(format!(
            "API key environment variable `{name}` must not be empty"
        ));
    }
    Ok(key.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_used_without_the_space_around_it() {
        let key = check_api_key("KEY", Ok(" sk-test-0123456789\n".to_owned()));
        assert_eq!(key.as_deref(), Ok("sk-test-0123456789"));
    }

    #[test]
    fn a_missing_key_and_an_unreadable_key_are_told_apart() {
        let missing = check_api_key("KEY", Err(VarError::NotPresent)).unwrap_err();
        assert!(missing.contains("not set"), "{missing}");
        let unreadable =
            check_api_key("KEY", Err(VarError::NotUnicode("sk-x".into()))).unwrap_err();
        assert!(unreadable.contains("not valid UTF-8"), "{unreadable}");
        assert!(!unreadable.contains("sk-x"), "{unreadable}");
        assert!(check_api_key("KEY", Ok(" ".to_owned())).is_err());
    }

    #[test]
    fn env_provider_resolves_codex_responses_endpoints_and_fails_closed_on_empty_endpoint() {
        assert_eq!(
            resolve_env_api_and_endpoint(None, Some(OpenAiApiKind::CodexResponses)).unwrap(),
            (
                OpenAiApiKind::CodexResponses,
                DEFAULT_CODEX_RESPONSES_ENDPOINT.to_owned(),
            )
        );
        assert_eq!(
            resolve_env_api_and_endpoint(
                Some("https://proxy.example.com/backend-api"),
                Some(OpenAiApiKind::CodexResponses),
            )
            .unwrap(),
            (
                OpenAiApiKind::CodexResponses,
                "https://proxy.example.com/backend-api/codex/responses".to_owned(),
            )
        );
        assert_eq!(
            resolve_env_api_and_endpoint(Some("https://chatgpt.com/backend-api"), None).unwrap(),
            (
                OpenAiApiKind::CodexResponses,
                DEFAULT_CODEX_RESPONSES_ENDPOINT.to_owned(),
            )
        );
        assert_eq!(
            resolve_env_api_and_endpoint(Some("http://127.0.0.1:8080/codex/responses"), None)
                .unwrap(),
            (
                OpenAiApiKind::CodexResponses,
                "http://127.0.0.1:8080/codex/responses".to_owned(),
            )
        );
        for api_override in [
            None,
            Some(OpenAiApiKind::Responses),
            Some(OpenAiApiKind::ChatCompletions),
            Some(OpenAiApiKind::CodexResponses),
        ] {
            let err = resolve_env_api_and_endpoint(Some("  "), api_override).unwrap_err();
            assert!(err.contains("--endpoint"), "{err}");
        }
        assert_eq!(
            resolve_env_api_and_endpoint(None, Some(OpenAiApiKind::ChatCompletions)).unwrap(),
            (
                OpenAiApiKind::ChatCompletions,
                DEFAULT_OPENAI_CHAT_COMPLETIONS_ENDPOINT.to_owned(),
            )
        );
        assert_eq!(
            resolve_env_api_and_endpoint(
                Some("https://api.example.com/v1"),
                Some(OpenAiApiKind::ChatCompletions),
            )
            .unwrap(),
            (
                OpenAiApiKind::ChatCompletions,
                "https://api.example.com/v1/chat/completions".to_owned(),
            )
        );
        assert_eq!(
            resolve_env_api_and_endpoint(None, None).unwrap(),
            (
                OpenAiApiKind::Responses,
                DEFAULT_OPENAI_RESPONSES_ENDPOINT.to_owned(),
            )
        );
    }

    #[test]
    fn env_provider_defaults_chat_completions_endpoint_and_rejects_ssrf_or_credential_urls() {
        assert_eq!(
            resolve_env_api_and_endpoint(None, Some(OpenAiApiKind::ChatCompletions)).unwrap(),
            (
                OpenAiApiKind::ChatCompletions,
                DEFAULT_OPENAI_CHAT_COMPLETIONS_ENDPOINT.to_owned(),
            )
        );

        let store = SqliteSessionStore::open_in_memory().unwrap();
        let epochs = LiveEpochFence::default();
        let thinking_cb: ThinkingCallback = Arc::new(|_| {});

        for bad in [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "http://api.example.com/v1/responses",
            "https://u:secretpass-env@api.example.com/v1/responses",
            "https://api.example.com/v1/responses?api_key=sk-query-env",
        ] {
            let run_args = RunArgs {
                data_dir: std::path::PathBuf::from("."),
                workspace: std::path::PathBuf::from("."),
                prompt: "hello".to_owned(),
                session_id: None,
                resume: false,
                modules: Vec::new(),
                endpoint: Some(bad.to_owned()),
                model: None,
                api: "auto".to_owned(),
                oms_catalog: false,
                oms_agent_dir: None,
                api_key_env: "OPENAI_API_KEY".to_owned(),
                memory_notes: Vec::new(),
                context: None,
                auto_approve: false,
                daemon_socket: None,
            };
            let Err(err) = build_env_key_provider(
                &run_args,
                None,
                &epochs,
                &store,
                SessionId::initial(),
                Arc::clone(&thinking_cb),
            ) else {
                panic!("unsafe --endpoint `{bad}` must fail closed");
            };
            assert!(!err.contains("secretpass-env"), "leaked password: {err}");
            assert!(!err.contains("sk-query-env"), "leaked query secret: {err}");
        }
    }
}
