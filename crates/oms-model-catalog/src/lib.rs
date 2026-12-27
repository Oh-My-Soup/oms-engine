//! Brokered `~/.oms/agent/{config.yml, models.yml}` live model catalog loader, curated
//! multi-provider bundled catalog, exact checked `u128` micro-USD pricing, SQLite discovery
//! cache (`models.db`), live provider discovery parsers, and `@role`/fuzzy routing engine.
//!
//! # Security Invariants (`R19`, `B5`)
//! - Raw `apiKey` values from `models.yml` or `OPENAI_API_KEY` are registered directly into
//!   [`oms_security_runtime::ScopedHttpCredentialBroker`] (bound to
//!   `canonical_origin(endpoint_url)` + endpoint path, `POST`, the `OpenAI` provider and the
//!   account, with [`oms_contracts::RedirectPolicy::DenyAll`]) and
//!   [`oms_security_runtime::ProtectedSecret`] /
//!   [`oms_security_runtime::StreamingLiteralRedactor`].
//! - [`ResolvedLiveModelProfile`] holds **only** an opaque [`oms_contracts::SecretHandleId`]
//!   (zero raw secret fields) and implements a custom [`std::fmt::Debug`] printing
//!   `"<redacted>"`.
//! - YAML parse diagnostics report line numbers and structural errors only, never echoing raw
//!   source lines that might contain credentials.
//! - Merging project-level [`ModelRoutingPolicy`] onto global policy via
//!   [`ModelRoutingPolicy::merge_project`] strictly attenuates access (union of
//!   `disabled_providers`, intersection of `enabled_models`).

#![forbid(unsafe_code)]

mod bundled;
#[cfg(feature = "provider-building")]
mod cache_db;
#[cfg(feature = "provider-building")]
mod compat_presets;
#[cfg(feature = "provider-building")]
mod credentials;
#[cfg(feature = "provider-building")]
mod discovery;
#[cfg(feature = "provider-building")]
mod discovery_parsers;
mod effort;
mod error;
#[cfg(feature = "provider-building")]
mod multi_api;
#[cfg(feature = "provider-building")]
mod presets;
mod pricing;
#[cfg(feature = "provider-building")]
mod profile;
mod role_resolver;
#[cfg(feature = "provider-building")]
mod selection;
#[cfg(feature = "provider-building")]
mod yaml;

pub use bundled::{
    BUNDLED_MODELS_JSON, BUNDLED_PROVIDERS, BundledCatalog, CatalogModel, ModelCapabilities,
    OFFICIAL_PROVIDERS, bundled_catalog, bundled_catalog_fingerprint, normalize_provider_id,
};
#[cfg(feature = "provider-building")]
pub use cache_db::{DEFAULT_MODEL_CACHE_TTL_MS, MAX_CACHED_MODELS_PER_PROVIDER, ModelCacheDb};
#[cfg(feature = "provider-building")]
pub use compat_presets::{
    OPENAI_COMPAT_PRESET_PROVIDERS, OpenAiCompatProviderPreset, builtin_openai_compat_presets,
    find_openai_compat_preset,
};
#[cfg(feature = "provider-building")]
pub use discovery::{
    DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS, DEFAULT_CATALOG_MAX_OUTPUT_TOKENS,
    DEFAULT_ENV_MODEL_SPEC, DEFAULT_ENV_OPENAI_BASE_URL, ModelCatalog, default_oms_agent_dir,
    load_default_oms_live_model, load_live_model_from_agent_dir,
    load_live_model_from_agent_dir_with_env, load_live_model_from_files,
    load_live_model_from_yaml_strs,
};
#[cfg(feature = "provider-building")]
pub use discovery_parsers::{
    MAX_DISCOVERY_MODELS_PER_RESPONSE, MAX_DISCOVERY_PAYLOAD_BYTES,
    parse_anthropic_models_response, parse_bedrock_models_response, parse_google_models_response,
    parse_ollama_tags_response, parse_openai_models_response, parse_provider_discovery_response,
};
pub use effort::{
    ClampedEffortResult, clamp_effort_for_model, clamp_effort_for_model_with_parent,
    gemini_25_thinking_budget, supported_efforts_for_model,
};
pub use error::CatalogError;
#[cfg(feature = "provider-building")]
pub use multi_api::{
    CatalogApiKind, CustomCatalogEntry, redact_url_for_debug, validate_catalog_base_url,
};
#[cfg(feature = "provider-building")]
pub use presets::{
    MAX_MODEL_PRESETS, MAX_PRESETS_FILE_BYTES, ModelPresetRegistry, ResolvedModelPreset,
};
pub use pricing::{
    CostBreakdown, MICRO_USD_PER_USD, MULTIPLIER_BPS_DENOM, ModelPricing, PricingCalculator,
    TOKENS_PER_MILLION,
};
#[cfg(feature = "provider-building")]
pub use profile::{LoadedLiveModelProfile, ResolvedLiveModelProfile};
pub use role_resolver::{
    DEFAULT_ROLE_SHORTHAND, LEGACY_ROLE_SELECTOR_PREFIX, ModelMatchKind, ModelRoleResolver,
    ModelRoutingPolicy, ParsedModelSelector, ROLE_SELECTOR_PREFIX, ResolvedModelSelection,
    parse_model_selector,
};
#[cfg(feature = "provider-building")]
pub use selection::apply_compat_overlay_with_warnings;
#[cfg(feature = "provider-building")]
pub use yaml::parse_yaml_to_json;
