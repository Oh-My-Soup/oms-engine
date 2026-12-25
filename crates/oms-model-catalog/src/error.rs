//! Typed fail-closed error surface for the OMS model catalog, pricing, cache, discovery
//! parsers, and role/fuzzy routing engine.

use oms_contracts::ContractError;
use thiserror::Error;

/// Unified error type returned by bundled catalog, pricing, cache, discovery, and role
/// resolution APIs.
#[derive(Debug, Error)]
pub enum CatalogError {
    /// Invalid selector, pricing parameter, or catalog configuration.
    #[error("invalid catalog argument: {0}")]
    InvalidArgument(String),

    /// Contract identifier or role validation failed.
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    /// Arithmetic overflow or non-finite rate while computing exact micro-USD costs.
    #[error("pricing calculation error: {0}")]
    PricingOverflow(String),

    /// Live provider discovery payload was malformed or exceeded safety bounds.
    #[error("discovery payload parse error ({provider}): {reason}")]
    DiscoveryParse { provider: String, reason: String },

    /// Model or provider denied by active routing policy (`disabled_providers` / `enabled_models`).
    #[error("model selection denied by policy: {0}")]
    PolicyDenied(String),

    /// Role binding cycle detected while resolving `@role` indirections.
    #[error("model role resolution cycle detected: {0}")]
    RoleCycle(String),

    /// Requested model, alias, or role could not be resolved to any allowed model.
    #[error("no allowed model matched selector `{selector}`")]
    ModelNotFound { selector: String },

    /// SQLite model cache failure.
    #[error("model cache database error: {0}")]
    CacheDb(String),

    /// JSON serialization or deserialization failure.
    #[error("catalog json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem I/O failure while preparing or reading cache storage.
    #[error("catalog io error: {0}")]
    Io(#[from] std::io::Error),
}
