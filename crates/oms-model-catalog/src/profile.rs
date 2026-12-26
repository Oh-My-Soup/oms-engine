//! Resolved model profile, and the bundle of profile, credential broker and redactor that the
//! loader returns.

use std::{fmt, sync::Arc};

use oms_contracts::{ProviderAccountAffinity, RedirectPolicy, SecretHandleId};
use oms_provider_openai::{
    AnyOpenAiProvider, ChatCompletionsCompat, CodexResponsesConfig, CodexResponsesProvider,
    OpenAiApiKind, OpenAiChatCompletionsConfig, OpenAiChatCompletionsProvider, OpenAiError,
    OpenAiResponsesConfig, OpenAiResponsesProvider,
};
use oms_sdk::{EpochProvider, HttpCredentialBroker};
use oms_security_runtime::{
    LiveEpochFence, ProtectedSecret, ScopedHttpCredentialBroker, StreamingLiteralRedactor,
};
use serde::{Deserialize, Serialize};

use crate::{
    credentials::{bound_secret_entry, sanitize_bounded_id},
    multi_api::{redact_url_for_debug, validate_catalog_base_url},
};

/// Secret-safe resolved live model profile discovered from `~/.oms/agent/{config.yml, models.yml}`
/// or environment fallback (`OPENAI_API_KEY` + `OPENAI_BASE_URL` / `OMS_MODEL`).
///
/// Never stores raw API keys; holds only an opaque [`SecretHandleId`] registered inside the
/// companion [`ScopedHttpCredentialBroker`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLiveModelProfile {
    pub provider_id: String,
    pub model_id: String,
    pub display_name: String,
    pub thinking_effort: String,
    pub context_window_tokens: u64,
    pub max_output_tokens: u64,
    pub api_kind: OpenAiApiKind,
    pub endpoint_url: String,
    pub compat: ChatCompletionsCompat,
    pub secret_handle: SecretHandleId,
    /// One-way tag of the API key, which keeps the accounts of one provider apart.
    #[serde(default)]
    pub account_tag: String,
}

impl fmt::Debug for ResolvedLiveModelProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedLiveModelProfile")
            .field("provider_id", &self.provider_id)
            .field("model_id", &self.model_id)
            .field("display_name", &self.display_name)
            .field("thinking_effort", &self.thinking_effort)
            .field("context_window_tokens", &self.context_window_tokens)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("api_kind", &self.api_kind)
            .field("endpoint_url", &redact_url_for_debug(&self.endpoint_url))
            .field("compat", &self.compat)
            .field("secret_handle", &self.secret_handle)
            .field("account_tag", &self.account_tag)
            .field("api_key", &"<redacted>")
            .finish()
    }
}

impl ResolvedLiveModelProfile {
    /// Derive a bounded [`ProviderAccountAffinity`] scoped to `provider_id` and the account of
    /// its API key.
    pub fn account_affinity(&self) -> Result<ProviderAccountAffinity, OpenAiError> {
        let sanitized = sanitize_bounded_id(&format!(
            "oms-catalog-{}-{}",
            self.account_tag, self.provider_id
        ));
        Ok(ProviderAccountAffinity::new(sanitized)?)
    }

    /// Build a validated [`OpenAiChatCompletionsConfig`] from this resolved profile.
    pub fn to_chat_completions_config(&self) -> Result<OpenAiChatCompletionsConfig, OpenAiError> {
        let max_out = u32::try_from(self.max_output_tokens).unwrap_or(u32::MAX);
        let mut cfg = OpenAiChatCompletionsConfig::new(
            self.endpoint_url.clone(),
            self.model_id.clone(),
            self.account_affinity()?,
            self.secret_handle.clone(),
        )
        .with_compat(self.compat.clone())
        .with_max_output_tokens(max_out)
        .with_redirect_policy(RedirectPolicy::DenyAll);

        if !self.thinking_effort.trim().is_empty() {
            // Preserve catalog-defined `self.compat` verbatim (including `supportsReasoningEffort: false`)
            // rather than auto-enabling reasoning_effort on catalog entries that did not opt in.
            cfg.reasoning_effort = Some(self.thinking_effort.trim().to_owned());
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Build a validated [`OpenAiResponsesConfig`] from this resolved profile.
    pub fn to_responses_config(&self) -> Result<OpenAiResponsesConfig, OpenAiError> {
        let max_out = u32::try_from(self.max_output_tokens).unwrap_or(u32::MAX);
        let mut cfg = OpenAiResponsesConfig::new(
            self.endpoint_url.clone(),
            self.model_id.clone(),
            self.account_affinity()?,
            self.secret_handle.clone(),
        )
        .with_max_output_tokens(max_out)
        .with_redirect_policy(RedirectPolicy::DenyAll);
        if !self.thinking_effort.trim().is_empty() {
            cfg = cfg.with_reasoning_effort(self.thinking_effort.trim());
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Build a validated [`CodexResponsesConfig`] from this resolved profile.
    pub fn to_codex_responses_config(&self) -> Result<CodexResponsesConfig, OpenAiError> {
        let mut cfg = CodexResponsesConfig::new(
            self.model_id.clone(),
            self.account_affinity()?,
            self.secret_handle.clone(),
        )
        .with_redirect_policy(RedirectPolicy::DenyAll);
        cfg.endpoint_url.clone_from(&self.endpoint_url);
        if !self.thinking_effort.trim().is_empty() {
            cfg = cfg.with_reasoning_effort(self.thinking_effort.trim());
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Instantiate the matching [`AnyOpenAiProvider`] (`Responses`, `ChatCompletions`, or
    /// `CodexResponses`) over a caller-supplied [`HttpCredentialBroker`].
    pub fn build_provider(
        &self,
        http_broker: Arc<dyn HttpCredentialBroker>,
    ) -> Result<AnyOpenAiProvider, OpenAiError> {
        match self.api_kind {
            OpenAiApiKind::ChatCompletions => {
                let cfg = self.to_chat_completions_config()?;
                let provider = OpenAiChatCompletionsProvider::new(cfg, http_broker)?;
                Ok(AnyOpenAiProvider::ChatCompletions(provider))
            }
            OpenAiApiKind::Responses => {
                let cfg = self.to_responses_config()?;
                let provider = OpenAiResponsesProvider::new(cfg, http_broker)?;
                Ok(AnyOpenAiProvider::Responses(provider))
            }
            OpenAiApiKind::CodexResponses => {
                let cfg = self.to_codex_responses_config()?;
                let provider = CodexResponsesProvider::new(cfg, http_broker)?;
                Ok(AnyOpenAiProvider::CodexResponses(provider))
            }
        }
    }
}

/// Complete brokered bundle returned when loading `~/.oms/agent/{config.yml, models.yml}`
/// or environment fallback credentials.
pub struct LoadedLiveModelProfile {
    pub profile: ResolvedLiveModelProfile,
    pub http_broker: Arc<ScopedHttpCredentialBroker>,
    pub redactor: StreamingLiteralRedactor,
    pub protected_secret: ProtectedSecret,
    pub epochs: LiveEpochFence,
}

impl fmt::Debug for LoadedLiveModelProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedLiveModelProfile")
            .field("profile", &self.profile)
            .field("http_broker", &self.http_broker)
            .field("redactor", &self.redactor)
            .field("protected_secret", &"<redacted>")
            .field("epochs", &self.epochs)
            .finish()
    }
}

impl LoadedLiveModelProfile {
    /// Move the profile and its API key to another endpoint URL.
    ///
    /// The key is then allowed for that URL only, and stays bound to the same provider and
    /// account.
    pub fn retarget_endpoint(&mut self, endpoint_url: &str) -> Result<(), OpenAiError> {
        let validated_endpoint = validate_catalog_base_url(&self.profile.provider_id, endpoint_url)
            .map_err(|error| OpenAiError::InvalidConfig(error.to_string()))?;
        let api_key =
            String::from_utf8(self.protected_secret.literal.clone()).map_err(|error| {
                OpenAiError::InvalidConfig(format!("brokered API key is not valid UTF-8: {error}"))
            })?;
        self.http_broker.register_secret(bound_secret_entry(
            &self.profile,
            &validated_endpoint,
            api_key,
        )?)?;
        self.profile.endpoint_url = validated_endpoint;
        Ok(())
    }

    /// Construct a ready-to-stream [`AnyOpenAiProvider`] wired to this bundle's
    /// [`ScopedHttpCredentialBroker`] and [`LiveEpochFence`].
    pub fn build_provider(&self) -> Result<AnyOpenAiProvider, OpenAiError> {
        let epoch_provider: Arc<dyn EpochProvider> = Arc::new(self.epochs.clone());
        let broker: Arc<dyn HttpCredentialBroker> = Arc::clone(&self.http_broker) as _;
        match self.profile.api_kind {
            OpenAiApiKind::ChatCompletions => {
                let cfg = self.profile.to_chat_completions_config()?;
                let provider = OpenAiChatCompletionsProvider::new(cfg, broker)?
                    .with_epoch_provider(epoch_provider);
                Ok(AnyOpenAiProvider::ChatCompletions(provider))
            }
            OpenAiApiKind::Responses => {
                let cfg = self.profile.to_responses_config()?;
                let provider =
                    OpenAiResponsesProvider::new(cfg, broker)?.with_epoch_provider(epoch_provider);
                Ok(AnyOpenAiProvider::Responses(provider))
            }
            OpenAiApiKind::CodexResponses => {
                let cfg = self.profile.to_codex_responses_config()?;
                let provider =
                    CodexResponsesProvider::new(cfg, broker)?.with_epoch_provider(epoch_provider);
                Ok(AnyOpenAiProvider::CodexResponses(provider))
            }
        }
    }
}
