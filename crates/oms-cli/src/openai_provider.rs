//! Builds the `oms-provider-openai` provider for `oms run` and `oms tui` from the model catalog.

use std::sync::Arc;

use oms_contracts::{
    BlobRef, CapabilitySpec, NetworkProtocol, RedirectPolicy, SecretHandleId, SessionId,
};
use oms_model_catalog::{LoadedLiveModelProfile, redact_url_for_debug, validate_catalog_base_url};
use oms_provider_openai::{
    AnyOpenAiProvider, CodexResponsesProvider, OpenAiApiKind, OpenAiChatCompletionsProvider,
    OpenAiResponsesProvider, ThinkingCallback,
};
use oms_provider_support::media::{ImagePayloadLookup, ImagePayloadResolver};
use oms_runtime::{SqliteContributionResolver, SqliteReplayPayloadStore};
use oms_sdk::{ContributionResolver, EpochProvider, HttpCredentialBroker};
use oms_security_runtime::{LiveEpochFence, canonical_origin};
use oms_storage_sqlite::{SqliteSessionStore, session_blob_scope};
use url::Url;

/// Session-scoped image blob resolver loading multimodal `ImageRef` bytes from
/// [`SqliteSessionStore`] under `session_blob_scope(session_id)`.
struct SessionImageBlobAdapter {
    store: SqliteSessionStore,
    session_id: SessionId,
}

impl ImagePayloadResolver for SessionImageBlobAdapter {
    fn resolve_image_bytes(
        &self,
        blob_ref: &BlobRef,
        _media_type: &str,
        max_bytes: usize,
    ) -> ImagePayloadLookup {
        let scope = session_blob_scope(self.session_id);
        match self.store.load_blob_scoped(blob_ref, &scope) {
            Ok(bytes) if bytes.len() > max_bytes => ImagePayloadLookup::TooLarge {
                byte_len: bytes.len(),
            },
            Ok(bytes) => ImagePayloadLookup::Found(bytes),
            Err(_) => ImagePayloadLookup::Missing,
        }
    }
}

pub(crate) fn session_image_resolver(
    store: &SqliteSessionStore,
    session_id: SessionId,
) -> Arc<dyn ImagePayloadResolver> {
    Arc::new(SessionImageBlobAdapter {
        store: store.clone(),
        session_id,
    })
}

use crate::CliResult;

pub(crate) fn parse_cli_api_flag(raw: &str) -> CliResult<Option<OpenAiApiKind>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(None),
        _ => raw.parse::<OpenAiApiKind>().map(Some).map_err(|_| {
            format!(
                "unsupported --api `{raw}` (expected `auto`, `responses`, `codex-responses`, or `chat-completions`)"
            )
        }),
    }
}

pub(crate) fn apply_catalog_overrides(
    loaded: &mut LoadedLiveModelProfile,
    endpoint_override: Option<&str>,
    api_override: Option<OpenAiApiKind>,
) -> CliResult<()> {
    let explicit_endpoint = endpoint_override.map(str::trim);
    if explicit_endpoint == Some("") {
        return Err("--endpoint must not be empty".to_owned());
    }

    let effective_api = match api_override {
        Some(api) => {
            let switches_codex_family = (loaded.profile.api_kind == OpenAiApiKind::CodexResponses)
                != (api == OpenAiApiKind::CodexResponses);
            if switches_codex_family && explicit_endpoint.is_none() {
                return Err(format!(
                    "cannot switch catalog profile from `{}` to `{api}` without an explicit `--endpoint`; add `--endpoint <url>` because Codex and standard OpenAI APIs use different hosts and credentials",
                    loaded.profile.api_kind
                ));
            }
            Some(api)
        }
        None => explicit_endpoint.and_then(OpenAiApiKind::from_endpoint),
    };
    if explicit_endpoint.is_none() && api_override.is_none() {
        return Ok(());
    }

    let base_candidate = if let Some(explicit) = explicit_endpoint {
        validate_catalog_base_url(&loaded.profile.provider_id, explicit)
            .map_err(|error| format!("invalid --endpoint override: {error}"))?
    } else {
        let trimmed = loaded.profile.endpoint_url.trim().trim_end_matches('/');
        trimmed
            .strip_suffix("/chat/completions")
            .or_else(|| trimmed.strip_suffix("/codex/responses"))
            .or_else(|| trimmed.strip_suffix("/responses"))
            .unwrap_or(trimmed)
            .to_owned()
    };

    let target_api = effective_api.unwrap_or(loaded.profile.api_kind);
    let resolved_url = target_api.resolve_endpoint(&base_candidate);

    if resolved_url != loaded.profile.endpoint_url {
        loaded.retarget_endpoint(&resolved_url).map_err(|error| {
            format!(
                "failed to use overridden endpoint `{}`: {error}",
                redact_url_for_debug(&resolved_url)
            )
        })?;
    }
    loaded.profile.api_kind = target_api;

    Ok(())
}

/// What the provider needs for requests to `endpoint_url`. The runtime checks it before each
/// request.
pub(crate) fn provider_capabilities(
    endpoint_url: &str,
    secret_handle: &SecretHandleId,
) -> CliResult<Vec<CapabilitySpec>> {
    let parsed = Url::parse(endpoint_url).map_err(|error| {
        format!(
            "invalid provider endpoint URL `{}`: {error}",
            redact_url_for_debug(endpoint_url)
        )
    })?;
    let origin = canonical_origin(&parsed).map_err(|error| {
        format!(
            "invalid provider endpoint origin `{}`: {error}",
            redact_url_for_debug(endpoint_url)
        )
    })?;
    Ok(vec![
        CapabilitySpec::NetworkConnect {
            origin: origin.clone(),
            protocol: if parsed.scheme() == "https" {
                NetworkProtocol::Https
            } else {
                NetworkProtocol::Http
            },
            redirect_policy: RedirectPolicy::DenyAll,
        },
        CapabilitySpec::SecretUse {
            secret_handle: secret_handle.clone(),
            destination_origin: origin,
            operation: "POST".to_owned(),
        },
    ])
}

pub(crate) fn build_any_openai_provider_from_loaded(
    loaded: &LoadedLiveModelProfile,
    epochs: LiveEpochFence,
    session_store: SqliteSessionStore,
    session_id: SessionId,
    thinking_cb: Option<ThinkingCallback>,
    instructions_override: Option<String>,
) -> CliResult<AnyOpenAiProvider> {
    let epoch_provider: Arc<dyn EpochProvider> = Arc::new(epochs);
    let replay_store = Arc::new(
        SqliteReplayPayloadStore::new(session_store.clone(), session_id)
            .with_redactor(loaded.redactor.clone()),
    );
    let image_resolver = session_image_resolver(&session_store, session_id);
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
                .with_contribution_resolver(contrib_resolver)
                .with_replay_store(replay_store);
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
                .with_contribution_resolver(contrib_resolver)
                .with_replay_store(replay_store);
            AnyOpenAiProvider::Responses(responses_provider)
        }
        OpenAiApiKind::CodexResponses => {
            let mut cfg = loaded
                .profile
                .to_codex_responses_config()
                .map_err(|error| format!("invalid Codex Responses catalog config: {error}"))?;
            cfg.instructions_override = instructions_override;
            let codex_provider = CodexResponsesProvider::new(cfg, broker)
                .map_err(|error| format!("failed to construct CodexResponsesProvider: {error}"))?
                .with_epoch_provider(epoch_provider)
                .with_contribution_resolver(contrib_resolver)
                .with_replay_store(replay_store);
            AnyOpenAiProvider::CodexResponses(codex_provider)
        }
    };
    Ok(any_provider.with_image_resolver(image_resolver))
}

#[cfg(test)]
mod tests {
    use oms_model_catalog::load_live_model_from_yaml_strs;

    use super::*;

    #[test]
    fn an_endpoint_override_moves_the_profile_and_the_declared_origin() {
        let mut loaded = load_live_model_from_yaml_strs(
            Some("modelRoles:\n  default: local/mock\n"),
            "providers:\n  local:\n    baseUrl: \"http://127.0.0.1:1/v1\"\n    api: openai-completions\n    apiKey: \"sk-override-test\"\n    models:\n      - id: mock\n",
            None,
            None,
        )
        .unwrap();
        apply_catalog_overrides(&mut loaded, Some("https://api.example.com/v1"), None).unwrap();
        assert_eq!(
            loaded.profile.endpoint_url,
            "https://api.example.com/v1/chat/completions"
        );

        let capabilities =
            provider_capabilities(&loaded.profile.endpoint_url, &loaded.profile.secret_handle)
                .unwrap();
        assert!(capabilities.iter().any(|capability| matches!(
            capability,
            CapabilitySpec::NetworkConnect { origin, protocol: NetworkProtocol::Https, .. }
                if origin.starts_with("https://api.example.com")
        )));
        assert!(capabilities.iter().any(|capability| matches!(
            capability,
            CapabilitySpec::SecretUse { secret_handle, .. }
                if *secret_handle == loaded.profile.secret_handle
        )));
    }

    #[test]
    fn a_refused_endpoint_override_leaves_the_profile_unchanged() {
        let mut loaded = load_live_model_from_yaml_strs(
            Some("modelRoles:\n  default: local/mock\n"),
            "providers:\n  local:\n    baseUrl: \"http://127.0.0.1:1/v1\"\n    api: openai-completions\n    apiKey: \"sk-override-test\"\n    models:\n      - id: mock\n",
            None,
            None,
        )
        .unwrap();
        let endpoint_url = loaded.profile.endpoint_url.clone();

        for refused in ["", "  ", "not a url"] {
            apply_catalog_overrides(&mut loaded, Some(refused), Some(OpenAiApiKind::Responses))
                .expect_err(refused);
            assert_eq!(loaded.profile.api_kind, OpenAiApiKind::ChatCompletions);
            assert_eq!(loaded.profile.endpoint_url, endpoint_url);
        }
    }

    #[test]
    fn parse_cli_api_flag_and_catalog_overrides_handle_codex_responses() {
        assert_eq!(parse_cli_api_flag("auto").unwrap(), None);
        assert_eq!(
            parse_cli_api_flag("responses").unwrap(),
            Some(OpenAiApiKind::Responses)
        );
        assert_eq!(
            parse_cli_api_flag("openai-responses").unwrap(),
            Some(OpenAiApiKind::Responses)
        );
        assert_eq!(
            parse_cli_api_flag("codex-responses").unwrap(),
            Some(OpenAiApiKind::CodexResponses)
        );
        assert_eq!(
            parse_cli_api_flag("openai-codex-responses").unwrap(),
            Some(OpenAiApiKind::CodexResponses)
        );
        let invalid = parse_cli_api_flag("bogus").unwrap_err();
        assert!(invalid.contains("codex-responses"), "{invalid}");

        let mut loaded = load_live_model_from_yaml_strs(
            Some("modelRoles:\n  default: codex/gpt-5.4:high\n"),
            "providers:\n  codex:\n    baseUrl: \"https://chatgpt.com/backend-api\"\n    api: openai-codex-responses\n    apiKey: \"oauth-codex-token-0123456789\"\n    models:\n      - id: gpt-5.4\n        reasoning: true\n",
            None,
            None,
        )
        .unwrap();
        assert_eq!(loaded.profile.api_kind, OpenAiApiKind::CodexResponses);
        assert_eq!(
            loaded.profile.endpoint_url,
            "https://chatgpt.com/backend-api/codex/responses"
        );

        apply_catalog_overrides(
            &mut loaded,
            Some("https://proxy.example.com/backend-api"),
            Some(OpenAiApiKind::CodexResponses),
        )
        .unwrap();
        assert_eq!(
            loaded.profile.endpoint_url,
            "https://proxy.example.com/backend-api/codex/responses"
        );

        let store = SqliteSessionStore::open_in_memory().unwrap();
        let provider = build_any_openai_provider_from_loaded(
            &loaded,
            loaded.epochs.clone(),
            store,
            SessionId::initial(),
            None,
            Some("Be concise.".to_owned()),
        )
        .unwrap();
        assert_eq!(provider.api_kind(), OpenAiApiKind::CodexResponses);
        assert_eq!(
            provider.endpoint_url(),
            "https://proxy.example.com/backend-api/codex/responses"
        );

        let missing_endpoint_err =
            apply_catalog_overrides(&mut loaded, None, Some(OpenAiApiKind::Responses)).unwrap_err();
        assert!(
            missing_endpoint_err.contains("--endpoint"),
            "{missing_endpoint_err}"
        );
        assert_eq!(loaded.profile.api_kind, OpenAiApiKind::CodexResponses);

        apply_catalog_overrides(
            &mut loaded,
            Some("https://api.openai.com/v1"),
            Some(OpenAiApiKind::Responses),
        )
        .unwrap();
        assert_eq!(loaded.profile.api_kind, OpenAiApiKind::Responses);
        assert_eq!(
            loaded.profile.endpoint_url,
            "https://api.openai.com/v1/responses"
        );

        let reverse_err =
            apply_catalog_overrides(&mut loaded, None, Some(OpenAiApiKind::CodexResponses))
                .unwrap_err();
        assert!(reverse_err.contains("--endpoint"), "{reverse_err}");
        assert_eq!(loaded.profile.api_kind, OpenAiApiKind::Responses);

        // Explicit `--endpoint` without `--api` infers dialect when the URL names one.
        apply_catalog_overrides(&mut loaded, Some("https://chatgpt.com/backend-api"), None)
            .unwrap();
        assert_eq!(loaded.profile.api_kind, OpenAiApiKind::CodexResponses);
        assert_eq!(
            loaded.profile.endpoint_url,
            "https://chatgpt.com/backend-api/codex/responses"
        );

        apply_catalog_overrides(
            &mut loaded,
            Some("https://api.openai.com/v1/responses"),
            None,
        )
        .unwrap();
        assert_eq!(loaded.profile.api_kind, OpenAiApiKind::Responses);
        assert_eq!(
            loaded.profile.endpoint_url,
            "https://api.openai.com/v1/responses"
        );
    }

    #[test]
    fn catalog_endpoint_override_blocks_ssrf_and_redacts_secrets_in_errors() {
        let mut loaded = load_live_model_from_yaml_strs(
            Some("modelRoles:\n  default: local/mock\n"),
            "providers:\n  local:\n    baseUrl: \"http://127.0.0.1:1/v1\"\n    api: openai-completions\n    apiKey: \"sk-override-test\"\n    models:\n      - id: mock\n",
            None,
            None,
        )
        .unwrap();
        let original = loaded.profile.endpoint_url.clone();

        for bad in [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "http://api.example.com/v1",
            "https://u:secretpass-cli@api.example.com/v1",
            "https://api.example.com/v1?api_key=sk-query-cli",
        ] {
            let err = apply_catalog_overrides(&mut loaded, Some(bad), None)
                .expect_err("unsafe CLI --endpoint override must fail closed");
            assert!(!err.contains("secretpass-cli"), "leaked password: {err}");
            assert!(!err.contains("sk-query-cli"), "leaked query secret: {err}");
            assert_eq!(loaded.profile.endpoint_url, original);
        }

        let cap_err = provider_capabilities(
            "https://u:secretpass-cli@api.example.com/v1?api_key=sk-query-cli",
            &loaded.profile.secret_handle,
        )
        .expect_err("userinfo endpoint must fail closed in provider_capabilities");
        assert!(!cap_err.contains("secretpass-cli"), "{cap_err}");
        assert!(!cap_err.contains("sk-query-cli"), "{cap_err}");
    }
}
