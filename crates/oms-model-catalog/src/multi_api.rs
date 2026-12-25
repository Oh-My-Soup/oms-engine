//! Multi-API `models.yml` custom models and `modelOverrides` loader across ALL provider API
//! kinds.

mod overrides;

use std::{
    collections::BTreeMap,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use oms_provider_openai::{ChatCompletionsCompat, OpenAiApiKind, is_official_codex_endpoint};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::{Host, Url};

use self::overrides::{apply_model_override_value, parse_catalog_model_from_value};
use crate::{
    bundled::{CatalogModel, ModelCapabilities, bundled_catalog, normalize_provider_id},
    compat_presets::find_openai_compat_preset,
    discovery::{
        DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS, DEFAULT_CATALOG_MAX_OUTPUT_TOKENS, ModelCatalog,
    },
    error::CatalogError,
    pricing::ModelPricing,
    selection::apply_compat_overlay,
};

/// Canonical upstream wire API family supported in `models.yml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CatalogApiKind {
    #[serde(rename = "openai-completions")]
    OpenAiCompletions,
    #[serde(rename = "openai-responses")]
    OpenAiResponses,
    #[serde(rename = "openai-codex-responses")]
    OpenAiCodexResponses,
    #[serde(rename = "anthropic-messages")]
    AnthropicMessages,
    #[serde(rename = "google-generative-ai")]
    GoogleGenerativeAi,
    #[serde(rename = "google-vertex")]
    GoogleVertex,
    #[serde(rename = "amazon-bedrock")]
    AmazonBedrock,
    #[serde(rename = "ollama")]
    Ollama,
    #[serde(rename = "azure-openai")]
    AzureOpenAi,
}

impl CatalogApiKind {
    /// Parse an explicit `api:` string from `models.yml` fail-closed (`CS-34`).
    pub fn parse(raw: &str) -> Result<Self, CatalogError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openai-completions" | "openai-chat-completions" | "chat-completions" => {
                Ok(Self::OpenAiCompletions)
            }
            "openai-responses" | "responses" => Ok(Self::OpenAiResponses),
            "openai-codex-responses" | "codex-responses" => Ok(Self::OpenAiCodexResponses),
            "anthropic-messages" | "anthropic" => Ok(Self::AnthropicMessages),
            "google-generative-ai" | "google" | "gemini" => Ok(Self::GoogleGenerativeAi),
            "google-vertex" | "vertex" | "vertex-ai" => Ok(Self::GoogleVertex),
            "amazon-bedrock" | "bedrock" | "bedrock-converse-stream" => Ok(Self::AmazonBedrock),
            "ollama" => Ok(Self::Ollama),
            "azure-openai" | "azure-openai-responses" | "azure" => Ok(Self::AzureOpenAi),
            other => Err(CatalogError::InvalidArgument(format!(
                "unsupported catalog `api` kind `{other}`"
            ))),
        }
    }

    /// Infer the default [`CatalogApiKind`] from canonical provider ID and optional `baseUrl`.
    pub fn infer(provider_id: &str, base_url: Option<&str>) -> Self {
        let canonical = normalize_provider_id(provider_id);

        // Azure OpenAI endpoints (including `/openai/v1/responses`) ALWAYS infer `AzureOpenAi`
        // rather than generic `OpenAiResponses`.
        if canonical == "azure" || base_url.is_some_and(is_azure_openai_url) {
            return Self::AzureOpenAi;
        }

        if canonical == "openai-codex" {
            return Self::OpenAiCodexResponses;
        }

        if let Some(url) = base_url {
            let trimmed = url.trim().trim_end_matches('/');
            if is_official_codex_endpoint(trimmed)
                || trimmed.ends_with("/codex/responses")
                || trimmed.ends_with("/codex")
            {
                return Self::OpenAiCodexResponses;
            }
            if trimmed.ends_with("/responses") {
                return Self::OpenAiResponses;
            }
        }

        match canonical.as_str() {
            "anthropic" => Self::AnthropicMessages,
            "google" => Self::GoogleGenerativeAi,
            "vertex" => Self::GoogleVertex,
            "bedrock" => Self::AmazonBedrock,
            "ollama" => Self::Ollama,
            _ => Self::OpenAiCompletions,
        }
    }

    /// Canonical wire/config identifier for this API kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiCompletions => "openai-completions",
            Self::OpenAiResponses => "openai-responses",
            Self::OpenAiCodexResponses => "openai-codex-responses",
            Self::AnthropicMessages => "anthropic-messages",
            Self::GoogleGenerativeAi => "google-generative-ai",
            Self::GoogleVertex => "google-vertex",
            Self::AmazonBedrock => "amazon-bedrock",
            Self::Ollama => "ollama",
            Self::AzureOpenAi => "azure-openai",
        }
    }

    /// Convert into [`OpenAiApiKind`] if this entry speaks an OpenAI-family dialect.
    pub const fn to_openai_api_kind(self) -> Option<OpenAiApiKind> {
        match self {
            Self::OpenAiCompletions => Some(OpenAiApiKind::ChatCompletions),
            Self::OpenAiResponses => Some(OpenAiApiKind::Responses),
            Self::OpenAiCodexResponses => Some(OpenAiApiKind::CodexResponses),
            Self::AnthropicMessages
            | Self::GoogleGenerativeAi
            | Self::GoogleVertex
            | Self::AmazonBedrock
            | Self::Ollama
            | Self::AzureOpenAi => None,
        }
    }
}

/// Resolved model entry loaded from `models.yml` across any [`CatalogApiKind`], after applying
/// provider-level `modelOverrides` and built-in preset defaults.
#[derive(Clone, PartialEq)]
pub struct CustomCatalogEntry {
    pub provider_id: String,
    pub api_kind: CatalogApiKind,
    pub base_url: Option<String>,
    pub model: CatalogModel,
    pub compat: Option<ChatCompletionsCompat>,
    pub has_model_override: bool,
}

impl fmt::Debug for CustomCatalogEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_base_url = self.base_url.as_deref().map(redact_url_for_debug);
        f.debug_struct("CustomCatalogEntry")
            .field("provider_id", &self.provider_id)
            .field("api_kind", &self.api_kind)
            .field("base_url", &safe_base_url)
            .field("model", &self.model)
            .field("compat", &self.compat)
            .field("has_model_override", &self.has_model_override)
            .finish()
    }
}

/// Validate a catalog `baseUrl` fail-closed (`CS-34`, `CS-54`):
/// - Must parse as a valid absolute URL with a host and no fragment.
/// - Must NOT embed userinfo (`username`/`password`).
/// - Must use `https://`, except `http://` is permitted strictly for loopback hosts
///   (`localhost`, `127.0.0.0/8`, `::1`).
/// - Must NOT target link-local, unspecified, multicast, broadcast, or cloud-metadata SSRF hosts.
pub(crate) fn validate_catalog_base_url(
    provider_id: &str,
    raw_url: &str,
) -> Result<String, CatalogError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(CatalogError::InvalidArgument(format!(
            "provider `{provider_id}` baseUrl must not be empty"
        )));
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        CatalogError::InvalidArgument(format!(
            "provider `{provider_id}` baseUrl is not a valid URL"
        ))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CatalogError::InvalidArgument(format!(
            "provider `{provider_id}` baseUrl must not contain embedded credentials"
        )));
    }
    if parsed.query().is_some() {
        return Err(CatalogError::InvalidArgument(format!(
            "provider `{provider_id}` baseUrl must not contain a query string"
        )));
    }
    if parsed.fragment().is_some() {
        return Err(CatalogError::InvalidArgument(format!(
            "provider `{provider_id}` baseUrl must not contain a URL fragment"
        )));
    }

    let Some(host) = parsed.host() else {
        return Err(CatalogError::InvalidArgument(format!(
            "provider `{provider_id}` baseUrl is missing a host"
        )));
    };

    if is_forbidden_ssrf_host(&host) {
        return Err(CatalogError::PolicyDenied(format!(
            "provider `{provider_id}` baseUrl targets a forbidden link-local or metadata host"
        )));
    }

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !is_loopback_host(&host) {
                return Err(CatalogError::PolicyDenied(format!(
                    "provider `{provider_id}` baseUrl must start with `https://` for non-loopback hosts"
                )));
            }
        }
        scheme => {
            return Err(CatalogError::InvalidArgument(format!(
                "provider `{provider_id}` baseUrl uses unsupported scheme `{scheme}`"
            )));
        }
    }

    let normalized = parsed.as_str();
    if parsed.path() == "/" && !trimmed.ends_with('/') {
        Ok(normalized.trim_end_matches('/').to_owned())
    } else {
        Ok(normalized.to_owned())
    }
}

pub(crate) fn is_loopback_url(raw_url: &str) -> bool {
    Url::parse(raw_url.trim())
        .ok()
        .and_then(|url| url.host().map(|host| is_loopback_host(&host)))
        .unwrap_or(false)
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_forbidden_ssrf_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => is_forbidden_ssrf_ipv4(*ip),
        Host::Ipv6(ip) => is_forbidden_ssrf_ipv6(*ip),
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "metadata"
                    | "metadata.google.internal"
                    | "metadata.goog"
                    | "metadata.azure.internal"
                    | "instance-data"
                    | "instance-data.ec2.internal"
            ) || lower.ends_with(".metadata.google.internal")
        }
    }
}

const fn is_forbidden_ssrf_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // Entire 0.0.0.0/8 ("this network"), link-local 169.254.0.0/16, multicast, broadcast,
    // and Alibaba Cloud metadata 100.100.100.200.
    octets[0] == 0
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || matches!(octets, [100, 100, 100, 200])
}

fn is_forbidden_ssrf_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() {
        return false;
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let segments = ip.segments();
    // Unicast link-local (`fe80::/10`)
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // AWS IPv6 IMDS (`fd00:ec2::254`)
    if segments == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return true;
    }
    // IPv4-mapped (`::ffff:0:0/96`)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ssrf_ipv4(v4);
    }
    // IPv4-compatible (`::0:0/96`, excluding `::1` handled above)
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        let v4 = ipv4_from_segments(segments[6], segments[7]);
        return is_forbidden_ssrf_ipv4(v4);
    }
    // IPv4-translated (`::ffff:0:0:0/96`)
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0xffff
        && segments[5] == 0
    {
        let v4 = ipv4_from_segments(segments[6], segments[7]);
        return is_forbidden_ssrf_ipv4(v4);
    }
    // NAT64 well-known (`64:ff9b::/96`) and local-use (`64:ff9b:1::/48`)
    let is_nat64_well_known = segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0;
    let is_nat64_local = segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001;
    if is_nat64_well_known || is_nat64_local {
        let v4 = ipv4_from_segments(segments[6], segments[7]);
        return is_forbidden_ssrf_ipv4(v4) || v4.is_loopback();
    }
    // 6to4 (`2002::/16`)
    if segments[0] == 0x2002 {
        let v4 = ipv4_from_segments(segments[1], segments[2]);
        return is_forbidden_ssrf_ipv4(v4) || v4.is_loopback();
    }
    // Teredo (`2001:0000::/32`)
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        let v4 = ipv4_from_segments(!segments[6], !segments[7]);
        return is_forbidden_ssrf_ipv4(v4) || v4.is_loopback();
    }
    false
}

const fn ipv4_from_segments(hi: u16, lo: u16) -> Ipv4Addr {
    let hi_bytes = hi.to_be_bytes();
    let lo_bytes = lo.to_be_bytes();
    Ipv4Addr::new(hi_bytes[0], hi_bytes[1], lo_bytes[0], lo_bytes[1])
}

fn is_azure_openai_url(raw_url: &str) -> bool {
    Url::parse(raw_url.trim())
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| {
            host.ends_with(".openai.azure.com") || host.ends_with(".cognitiveservices.azure.com")
        })
}

fn redact_url_for_debug(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut url) => {
            if (!url.username().is_empty() || url.password().is_some())
                && (url.set_username("<redacted>").is_err() || url.set_password(None).is_err())
            {
                return "<redacted-url>".to_owned();
            }
            let had_query = url.query().is_some();
            url.set_query(None);
            url.set_fragment(None);
            let mut rendered = url.to_string();
            if had_query {
                rendered.push_str("?<redacted>");
            }
            rendered
        }
        Err(_) => "<invalid-url>".to_owned(),
    }
}

impl ModelCatalog {
    /// Parse `models.yml` (and optional `config.yml`) directly from strings for multi-API model
    /// discovery, `modelOverrides`, and routing.
    pub fn parse_yaml(config_yaml: Option<&str>, models_yaml: &str) -> Result<Self, CatalogError> {
        Self::parse(config_yaml, models_yaml)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))
    }

    /// Extract all custom models and `modelOverrides`-patched models across EVERY provider and
    /// EVERY [`CatalogApiKind`] declared in `models.yml`.
    ///
    /// - Supports custom `models:` lists for Anthropic, Google, Vertex, Bedrock, Ollama, Azure,
    ///   `OpenAI`, and all OpenAI-compatible endpoints.
    /// - Seeds curated OpenAI-compatible preset `default_models` when a preset provider omits
    ///   `models:`.
    /// - Applies `providers.<provider>.modelOverrides.<model_id>` onto custom models, bundled
    ///   catalog models, or built-in OpenAI-compatible preset models without producing duplicates.
    pub fn catalog_models(&self) -> Result<Vec<CustomCatalogEntry>, CatalogError> {
        let mut results = Vec::new();
        let bundled = bundled_catalog();

        for (raw_provider_id, provider_val) in self.providers_map() {
            let provider_obj = provider_val.as_object().ok_or_else(|| {
                CatalogError::InvalidArgument(format!(
                    "provider `{raw_provider_id}` in models.yml must be a mapping"
                ))
            })?;
            let canonical_provider = normalize_provider_id(raw_provider_id);
            let preset = find_openai_compat_preset(&canonical_provider);

            let base_url = match provider_obj.get("baseUrl") {
                None | Some(Value::Null) => preset.as_ref().map(|entry| entry.base_url.to_owned()),
                Some(Value::String(raw_url)) => {
                    Some(validate_catalog_base_url(raw_provider_id, raw_url)?)
                }
                Some(_) => {
                    return Err(CatalogError::InvalidArgument(format!(
                        "provider `{raw_provider_id}` `baseUrl` must be a string"
                    )));
                }
            };

            let provider_api = match provider_obj.get("api") {
                None | Some(Value::Null) => {
                    CatalogApiKind::infer(&canonical_provider, base_url.as_deref())
                }
                Some(Value::String(raw_api)) if !raw_api.trim().is_empty() => {
                    CatalogApiKind::parse(raw_api)?
                }
                Some(_) => {
                    return Err(CatalogError::InvalidArgument(format!(
                        "provider `{raw_provider_id}` `api` must be a non-empty string"
                    )));
                }
            };

            let provider_compat = build_compat(
                preset.as_ref().map(|entry| entry.compat.clone()),
                provider_obj.get("compat"),
                None,
            )?;

            let overrides_map = match provider_obj.get("modelOverrides") {
                None | Some(Value::Null) => None,
                Some(Value::Object(map)) => Some(map),
                Some(_) => {
                    return Err(CatalogError::InvalidArgument(format!(
                        "provider `{raw_provider_id}` `modelOverrides` must be a mapping"
                    )));
                }
            };

            let mut provider_entries: BTreeMap<String, CustomCatalogEntry> = BTreeMap::new();

            // 1. Parse explicit custom `models:` list, or seed from curated preset `default_models`
            //    when `models:` is omitted on a curated preset provider.
            match provider_obj.get("models") {
                Some(Value::Array(models_arr)) => {
                    for model_val in models_arr {
                        let model_id = model_val
                            .get("id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .ok_or_else(|| {
                                CatalogError::InvalidArgument(format!(
                                    "provider `{raw_provider_id}` has a model entry missing `id`"
                                ))
                            })?;
                        let api_kind = parse_optional_api_field(
                            raw_provider_id,
                            model_id,
                            model_val.get("api"),
                            provider_api,
                        )?;
                        let model =
                            parse_catalog_model_from_value(raw_provider_id, model_id, model_val)?;
                        let compat =
                            build_compat(provider_compat.clone(), None, model_val.get("compat"))?;
                        model.validate()?;
                        let key = model.id.to_ascii_lowercase();
                        provider_entries.insert(
                            key,
                            CustomCatalogEntry {
                                provider_id: raw_provider_id.clone(),
                                api_kind,
                                base_url: base_url.clone(),
                                model,
                                compat,
                                has_model_override: false,
                            },
                        );
                    }
                }
                None | Some(Value::Null) => {
                    if let Some(preset_entry) = &preset {
                        for preset_model in &preset_entry.default_models {
                            let mut model = preset_model.clone();
                            model.provider.clone_from(raw_provider_id);
                            let key = model.id.to_ascii_lowercase();
                            provider_entries.insert(
                                key,
                                CustomCatalogEntry {
                                    provider_id: raw_provider_id.clone(),
                                    api_kind: provider_api,
                                    base_url: base_url.clone(),
                                    model,
                                    compat: provider_compat.clone(),
                                    has_model_override: false,
                                },
                            );
                        }
                    }
                }
                Some(_) => {
                    return Err(CatalogError::InvalidArgument(format!(
                        "provider `{raw_provider_id}` `models` must be a sequence"
                    )));
                }
            }

            // 2. Apply ALL `modelOverrides` uniformly (matching existing custom/preset models by
            //    case-insensitive ID, alias, or bundled canonical ID so case/alias overrides never
            //    emit duplicate entries and override `api`/`compat`/`pricing` always take effect).
            if let Some(overrides) = overrides_map {
                for (override_key, override_val) in overrides {
                    let trimmed_key = override_key.trim();
                    if trimmed_key.is_empty() {
                        return Err(CatalogError::InvalidArgument(format!(
                            "provider `{raw_provider_id}` `modelOverrides` contains an empty model key"
                        )));
                    }

                    let bundled_match = bundled.find_model(&canonical_provider, trimmed_key);
                    let existing_key = find_existing_entry_key(
                        &provider_entries,
                        trimmed_key,
                        bundled_match.map(|model| model.id.as_str()),
                    );

                    if let Some(key) = existing_key {
                        if let Some(entry) = provider_entries.get_mut(&key) {
                            apply_override_to_entry(
                                entry,
                                raw_provider_id,
                                trimmed_key,
                                override_val,
                            )?;
                        }
                        continue;
                    }

                    let mut base_model = bundled_match
                        .cloned()
                        .or_else(|| {
                            preset.as_ref().and_then(|preset_entry| {
                                preset_entry
                                    .default_models
                                    .iter()
                                    .find(|candidate| {
                                        candidate.id.eq_ignore_ascii_case(trimmed_key)
                                            || candidate.aliases.iter().any(|alias| {
                                                alias.eq_ignore_ascii_case(trimmed_key)
                                            })
                                    })
                                    .cloned()
                            })
                        })
                        .unwrap_or_else(|| CatalogModel {
                            provider: raw_provider_id.clone(),
                            id: trimmed_key.to_owned(),
                            aliases: Vec::new(),
                            display_name: trimmed_key.to_owned(),
                            context_window_tokens: DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS,
                            max_output_tokens: DEFAULT_CATALOG_MAX_OUTPUT_TOKENS,
                            capabilities: ModelCapabilities::default(),
                            thinking_efforts: Vec::new(),
                            default_thinking_effort: None,
                            pricing: ModelPricing::default(),
                            route_suffix: None,
                            upstream_pin: None,
                        });
                    base_model.provider.clone_from(raw_provider_id);

                    let key = base_model.id.to_ascii_lowercase();
                    if let Some(entry) = provider_entries.get_mut(&key) {
                        apply_override_to_entry(entry, raw_provider_id, trimmed_key, override_val)?;
                        continue;
                    }

                    let mut entry = CustomCatalogEntry {
                        provider_id: raw_provider_id.clone(),
                        api_kind: provider_api,
                        base_url: base_url.clone(),
                        model: base_model,
                        compat: provider_compat.clone(),
                        has_model_override: false,
                    };
                    apply_override_to_entry(
                        &mut entry,
                        raw_provider_id,
                        trimmed_key,
                        override_val,
                    )?;
                    provider_entries.insert(key, entry);
                }
            }

            results.extend(provider_entries.into_values());
        }

        Ok(results)
    }

    /// Resolve a `provider/model` or bare `model` entry across ALL configured API kinds in this
    /// `models.yml` catalog (including `modelOverrides`).
    ///
    /// When `selector` is provider-qualified (`provider/model`), lookup is strictly confined to
    /// that provider and never falls through to another provider (preventing cross-provider
    /// routing hijacks).
    pub fn resolve_catalog_entry(
        &self,
        selector: Option<&str>,
    ) -> Result<CustomCatalogEntry, CatalogError> {
        let entries = self.catalog_models()?;
        if entries.is_empty() {
            return Err(CatalogError::ModelNotFound {
                selector: selector.unwrap_or("<default>").to_owned(),
            });
        }
        let Some(raw) = selector.map(str::trim).filter(|value| !value.is_empty()) else {
            return entries
                .into_iter()
                .next()
                .ok_or_else(|| CatalogError::ModelNotFound {
                    selector: "<default>".to_owned(),
                });
        };

        if let Some((prov, model_id)) = raw.split_once('/') {
            let prov_trimmed = prov.trim();
            let prov_norm = normalize_provider_id(prov_trimmed);
            let target_model = model_id.trim();
            return entries
                .into_iter()
                .find(|entry| {
                    let prov_matches = entry.provider_id.eq_ignore_ascii_case(prov_trimmed)
                        || normalize_provider_id(&entry.provider_id) == prov_norm;
                    let model_matches = entry.model.id.eq_ignore_ascii_case(target_model)
                        || entry
                            .model
                            .aliases
                            .iter()
                            .any(|alias| alias.eq_ignore_ascii_case(target_model));
                    prov_matches && model_matches
                })
                .ok_or_else(|| CatalogError::ModelNotFound {
                    selector: raw.to_owned(),
                });
        }

        entries
            .into_iter()
            .find(|entry| {
                entry.model.id.eq_ignore_ascii_case(raw)
                    || entry
                        .model
                        .aliases
                        .iter()
                        .any(|alias| alias.eq_ignore_ascii_case(raw))
            })
            .ok_or_else(|| CatalogError::ModelNotFound {
                selector: raw.to_owned(),
            })
    }
}

pub(crate) fn merge_model_override_json(
    base_model: &Value,
    provider_val: &Value,
    model_id: &str,
) -> Result<Value, oms_provider_openai::OpenAiError> {
    overrides::validate_model_json_value(model_id, base_model)
        .map_err(|error| oms_provider_openai::OpenAiError::InvalidConfig(error.to_string()))?;

    let overrides_map = match provider_val.get("modelOverrides") {
        None | Some(Value::Null) => return Ok(base_model.clone()),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(oms_provider_openai::OpenAiError::InvalidConfig(
                "`modelOverrides` must be a mapping".to_owned(),
            ));
        }
    };
    let aliases: Vec<&str> = base_model
        .get("aliases")
        .and_then(Value::as_array)
        .map_or_default(|items| items.iter().filter_map(Value::as_str).collect());

    let mut matching_overrides: Vec<&Map<String, Value>> = Vec::new();
    for (key, val) in overrides_map {
        let trimmed = key.trim();
        let matches = trimmed.eq_ignore_ascii_case(model_id)
            || aliases
                .iter()
                .any(|alias| alias.trim().eq_ignore_ascii_case(trimmed));
        if !matches {
            continue;
        }
        let Some(override_obj) = val.as_object() else {
            return Err(oms_provider_openai::OpenAiError::InvalidConfig(format!(
                "modelOverrides.`{trimmed}` must be a mapping"
            )));
        };
        overrides::validate_model_json_value(trimmed, val)
            .map_err(|error| oms_provider_openai::OpenAiError::InvalidConfig(error.to_string()))?;
        matching_overrides.push(override_obj);
    }
    if matching_overrides.is_empty() {
        return Ok(base_model.clone());
    }

    let mut merged = match base_model {
        Value::Object(map) => map.clone(),
        _ => {
            return Err(oms_provider_openai::OpenAiError::InvalidConfig(format!(
                "model `{model_id}` entry must be a mapping"
            )));
        }
    };
    for override_obj in matching_overrides {
        for (key, value) in override_obj {
            if matches!(key.as_str(), "compat" | "cost" | "pricing") {
                if value.is_null() {
                    merged.insert(key.clone(), Value::Null);
                    continue;
                }
                let Some(ov_sub) = value.as_object() else {
                    return Err(oms_provider_openai::OpenAiError::InvalidConfig(format!(
                        "model override `{key}` for `{model_id}` must be a mapping"
                    )));
                };
                let mut sub_map = merged
                    .get(key)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                for (sub_key, sub_val) in ov_sub {
                    sub_map.insert(sub_key.clone(), sub_val.clone());
                }
                merged.insert(key.clone(), Value::Object(sub_map));
            } else {
                if let Some(sibling) = paired_model_alias_key(key.as_str()) {
                    if value.is_null() && merged.contains_key(sibling) {
                        continue;
                    }
                    merged.remove(sibling);
                }
                merged.insert(key.clone(), value.clone());
            }
        }
    }
    let result = Value::Object(merged);
    overrides::validate_model_json_value(model_id, &result)
        .map_err(|error| oms_provider_openai::OpenAiError::InvalidConfig(error.to_string()))?;
    Ok(result)
}

fn paired_model_alias_key(key: &str) -> Option<&'static str> {
    match key {
        "contextWindow" => Some("context_window_tokens"),
        "context_window_tokens" => Some("contextWindow"),
        "maxTokens" => Some("max_output_tokens"),
        "max_output_tokens" => Some("maxTokens"),
        "toolUse" => Some("tool_use"),
        "tool_use" => Some("toolUse"),
        "cachePersistence" => Some("cache_persistence"),
        "cache_persistence" => Some("cachePersistence"),
        _ => None,
    }
}

fn find_existing_entry_key(
    provider_entries: &BTreeMap<String, CustomCatalogEntry>,
    override_key: &str,
    bundled_canonical_id: Option<&str>,
) -> Option<String> {
    let lower_key = override_key.to_ascii_lowercase();
    if provider_entries.contains_key(&lower_key) {
        return Some(lower_key);
    }
    if let Some(canonical_id) = bundled_canonical_id {
        let lower_canonical = canonical_id.to_ascii_lowercase();
        if provider_entries.contains_key(&lower_canonical) {
            return Some(lower_canonical);
        }
    }
    provider_entries
        .iter()
        .find(|(_, entry)| {
            entry
                .model
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(override_key))
        })
        .map(|(key, _)| key.clone())
}

fn apply_override_to_entry(
    entry: &mut CustomCatalogEntry,
    raw_provider_id: &str,
    override_key: &str,
    override_val: &Value,
) -> Result<(), CatalogError> {
    let Some(override_obj) = override_val.as_object() else {
        return Err(CatalogError::InvalidArgument(format!(
            "modelOverrides.`{override_key}` under provider `{raw_provider_id}` must be a mapping"
        )));
    };
    entry.api_kind = parse_optional_api_field(
        raw_provider_id,
        override_key,
        override_obj.get("api"),
        entry.api_kind,
    )?;
    apply_model_override_value(&mut entry.model, override_val)?;
    if let Some(ov_compat) = override_obj.get("compat") {
        entry.compat = build_compat(entry.compat.clone(), None, Some(ov_compat))?;
    }
    entry.has_model_override = true;
    entry.model.validate()?;
    Ok(())
}

fn parse_optional_api_field(
    provider_id: &str,
    model_id: &str,
    raw_field: Option<&Value>,
    fallback: CatalogApiKind,
) -> Result<CatalogApiKind, CatalogError> {
    match raw_field {
        None | Some(Value::Null) => Ok(fallback),
        Some(Value::String(raw_api)) if !raw_api.trim().is_empty() => {
            CatalogApiKind::parse(raw_api)
        }
        Some(_) => Err(CatalogError::InvalidArgument(format!(
            "model `{model_id}` under provider `{provider_id}` has invalid non-string or empty `api`"
        ))),
    }
}

fn build_compat(
    base: Option<ChatCompletionsCompat>,
    provider_overlay: Option<&Value>,
    model_overlay: Option<&Value>,
) -> Result<Option<ChatCompletionsCompat>, CatalogError> {
    if base.is_none() && provider_overlay.is_none() && model_overlay.is_none() {
        return Ok(None);
    }
    let mut compat = base.unwrap_or_default();
    if let Some(overlay) = provider_overlay {
        compat = apply_compat_overlay(compat, overlay)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))?;
    }
    if let Some(overlay) = model_overlay {
        compat = apply_compat_overlay(compat, overlay)
            .map_err(|error| CatalogError::InvalidArgument(error.to_string()))?;
    }
    Ok(Some(compat))
}
