//! Brokered `~/.oms/agent/{config.yml, models.yml}` live model catalog loader with
//! pure-Rust indentation-aware YAML parsing, secret-isolated
//! [`oms_security_runtime::ScopedHttpCredentialBroker`] registration,
//! [`oms_security_runtime::StreamingLiteralRedactor`] construction, and environment fallback
//! (`OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OMS_MODEL`).
//!
//! # Security Invariants (`R19`, `B5`)
//! - Raw `apiKey` values from `models.yml` or `OPENAI_API_KEY` are registered directly into
//!   [`oms_security_runtime::ScopedHttpCredentialBroker`] (bound to
//!   `canonical_origin(endpoint_url)` + endpoint path, `POST`, the `OpenAI` provider and the
//!   account, with [`oms_contracts::RedirectPolicy::DenyAll`]) and [`oms_security_runtime::ProtectedSecret`] /
//!   [`oms_security_runtime::StreamingLiteralRedactor`].
//! - [`ResolvedLiveModelProfile`] holds **only** an opaque [`oms_contracts::SecretHandleId`]
//!   (zero raw secret fields) and implements a custom [`std::fmt::Debug`] printing
//!   `"<redacted>"`.
//! - YAML parse diagnostics report line numbers and structural errors only, never echoing raw
//!   source lines that might contain credentials.

#![forbid(unsafe_code)]

mod credentials;
mod discovery;
mod profile;
mod selection;
mod yaml;

pub use discovery::{
    DEFAULT_CATALOG_CONTEXT_WINDOW_TOKENS, DEFAULT_CATALOG_MAX_OUTPUT_TOKENS,
    DEFAULT_ENV_MODEL_SPEC, DEFAULT_ENV_OPENAI_BASE_URL, ModelCatalog, default_oms_agent_dir,
    load_default_oms_live_model, load_live_model_from_agent_dir,
    load_live_model_from_agent_dir_with_env, load_live_model_from_files,
    load_live_model_from_yaml_strs,
};
pub use profile::{LoadedLiveModelProfile, ResolvedLiveModelProfile};
pub use yaml::parse_yaml_to_json;
