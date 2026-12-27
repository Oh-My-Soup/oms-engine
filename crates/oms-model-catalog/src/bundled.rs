//! Curated compile-time bundled multi-provider model catalog loaded from
//! `bundled_models.json` via `include_str!`.
//!
//! Covers all 9 official OMS providers (`openai`, `anthropic`, `google`, `bedrock`,
//! `ollama`, `azure`, `vertex`, `openrouter`, `xai`) plus `openai-codex` and
//! `github-copilot`, with deterministic SHA-256 content fingerprinting for cache
//! invalidation.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::CatalogError,
    pricing::ModelPricing,
    role_resolver::{parse_openrouter_route_suffix, parse_openrouter_upstream_pin},
};

/// Raw compile-time JSON bytes of the curated bundled catalog.
pub const BUNDLED_MODELS_JSON: &str = include_str!("bundled_models.json");

/// The 9 official OMS model providers in canonical priority order.
pub const OFFICIAL_PROVIDERS: &[&str] = &[
    "openai",
    "anthropic",
    "google",
    "bedrock",
    "ollama",
    "azure",
    "vertex",
    "openrouter",
    "xai",
];

/// All providers bundled in the curated static catalog (official providers plus
/// `openai-codex` and `github-copilot`).
pub const BUNDLED_PROVIDERS: &[&str] = &[
    "openai",
    "anthropic",
    "google",
    "bedrock",
    "ollama",
    "azure",
    "vertex",
    "openrouter",
    "xai",
    "openai-codex",
    "github-copilot",
];

/// Structured model modality, reasoning, tool-use, and prompt-cache capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "capability flags represent independent model features and serialize as flat JSON booleans"
)]
pub struct ModelCapabilities {
    #[serde(default = "default_true")]
    pub text: bool,
    #[serde(default)]
    pub vision: bool,
    #[serde(default)]
    pub audio: bool,
    #[serde(default)]
    pub reasoning: bool,
    #[serde(default = "default_true")]
    pub tool_use: bool,
    #[serde(default)]
    pub cache_persistence: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for ModelCapabilities {
    fn default() -> Self {
        Self {
            text: true,
            vision: false,
            audio: false,
            reasoning: false,
            tool_use: true,
            cache_persistence: false,
        }
    }
}

/// Curated or dynamically discovered metadata record for one provider model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogModel {
    pub provider: String,
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub display_name: String,
    pub context_window_tokens: u64,
    pub max_output_tokens: u64,
    #[serde(default)]
    pub capabilities: ModelCapabilities,
    #[serde(default)]
    pub thinking_efforts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_thinking_effort: Option<String>,
    /// Explicit catalog marker indicating a compact, low-latency tier model suitable for
    /// lightweight roles (`@smol`, `@commit`, `@title`, `@summary`).
    #[serde(default)]
    pub small_fast: bool,
    /// Known USD-per-million-token pricing rate card, or `None` when pricing is unknown for a
    /// dynamically discovered model (never silently treated as `$0.00`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing: Option<ModelPricing>,
    /// Optional OpenRouter/aggregator route suffix (e.g. `"nitro"`, `"free"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_suffix: Option<String>,
    /// Optional pinned upstream provider name for aggregator routing (`@upstream`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_pin: Option<String>,
}

impl CatalogModel {
    /// Canonical `provider/id` key.
    pub fn qualified_id(&self) -> String {
        format!("{}/{}", self.provider, self.id)
    }

    /// Canonical `provider/id[@upstream]` routing key.
    pub fn qualified_id_with_routing(&self) -> String {
        match &self.upstream_pin {
            Some(upstream) => format!("{}/{}@{upstream}", self.provider, self.id),
            None => self.qualified_id(),
        }
    }

    /// Whether prompt-cache persistence is supported for this model.
    pub const fn supports_cache_persistence(&self) -> bool {
        self.capabilities.cache_persistence
    }

    /// Whether the model accepts image inputs.
    pub const fn supports_vision(&self) -> bool {
        self.capabilities.vision
    }

    /// Whether the model accepts audio inputs.
    pub const fn supports_audio(&self) -> bool {
        self.capabilities.audio
    }

    /// Whether the model supports reasoning / extended thinking.
    pub const fn supports_reasoning(&self) -> bool {
        self.capabilities.reasoning
    }

    /// Compute exact micro-USD cost breakdown for `usage`, or `Ok(None)` when this model has no
    /// known pricing rate card.
    pub fn calculate_cost(
        &self,
        usage: oms_contracts::TokenUsage,
    ) -> Result<Option<crate::pricing::CostBreakdown>, CatalogError> {
        self.pricing
            .as_ref()
            .map(|pricing| crate::pricing::PricingCalculator::calculate(usage, pricing))
            .transpose()
    }

    /// Validate catalog invariants fail-closed.
    pub fn validate(&self) -> Result<(), CatalogError> {
        if self.provider.trim().is_empty() {
            return Err(CatalogError::InvalidArgument(
                "catalog model provider must not be empty".to_owned(),
            ));
        }
        if self.id.trim().is_empty() {
            return Err(CatalogError::InvalidArgument(
                "catalog model id must not be empty".to_owned(),
            ));
        }
        if self.context_window_tokens == 0 {
            return Err(CatalogError::InvalidArgument(format!(
                "catalog model `{}/{}` context_window_tokens must be > 0",
                self.provider, self.id
            )));
        }
        if self.max_output_tokens == 0 {
            return Err(CatalogError::InvalidArgument(format!(
                "catalog model `{}/{}` max_output_tokens must be > 0",
                self.provider, self.id
            )));
        }
        if let Some(pricing) = &self.pricing {
            pricing.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct BundledModelsDocument {
    schema_version: u32,
    models: Vec<CatalogModel>,
}

/// Immutable parsed view over the compile-time bundled catalog and its SHA-256 fingerprint.
#[derive(Debug, Clone)]
pub struct BundledCatalog {
    schema_version: u32,
    fingerprint: String,
    models: Vec<CatalogModel>,
}

impl BundledCatalog {
    /// Parse and validate a bundled catalog JSON document.
    pub fn from_json_str(raw: &str) -> Result<Self, CatalogError> {
        let doc: BundledModelsDocument = serde_json::from_str(raw)?;
        if doc.schema_version != 1 {
            return Err(CatalogError::InvalidArgument(format!(
                "unsupported bundled catalog schema_version {}",
                doc.schema_version
            )));
        }
        for model in &doc.models {
            model.validate()?;
        }
        let fingerprint = sha256_hex(raw.as_bytes());
        Ok(Self {
            schema_version: doc.schema_version,
            fingerprint,
            models: doc.models,
        })
    }

    /// Schema version of the bundled catalog payload.
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Lowercase 64-character SHA-256 hex digest of the bundled catalog source bytes.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Borrow all bundled models across every provider.
    pub fn models(&self) -> &[CatalogModel] {
        &self.models
    }

    /// Return all bundled models for `provider` (accepting provider aliases such as
    /// `"amazon-bedrock"` -> `"bedrock"` and `"google-vertex"` -> `"vertex"`).
    pub fn models_for_provider(&self, provider: &str) -> Vec<CatalogModel> {
        let canonical = normalize_provider_id(provider);
        self.models
            .iter()
            .filter(|model| model.provider == canonical)
            .cloned()
            .collect()
    }

    /// Look up a bundled model by provider and exact model ID or alias (case-insensitive).
    pub fn find_model(&self, provider: &str, id_or_alias: &str) -> Option<&CatalogModel> {
        let canonical = normalize_provider_id(provider);
        let needle = id_or_alias.trim();
        if needle.is_empty() {
            return None;
        }
        self.models
            .iter()
            .find(|model| model.provider == canonical && model.id.eq_ignore_ascii_case(needle))
            .or_else(|| {
                self.models.iter().find(|model| {
                    model.provider == canonical
                        && model
                            .aliases
                            .iter()
                            .any(|alias| alias.eq_ignore_ascii_case(needle))
                })
            })
    }

    /// Look up a bundled model after removing request-only routing decorations.
    ///
    /// `OpenRouter` requests may carry an outer `openrouter/` prefix, an `@upstream` pin, or a
    /// documented route suffix such as `:free`; none of those decorations change model
    /// capabilities. Unknown decorations remain part of the ID and therefore fail closed.
    pub fn find_model_for_request(
        &self,
        provider: &str,
        request_model_id: &str,
    ) -> Option<&CatalogModel> {
        let canonical = normalize_provider_id(provider);
        let mut model_id = request_model_id.trim();
        if let Some((prefix, rest)) = model_id.split_once('/') {
            if normalize_provider_id(prefix) == canonical {
                model_id = rest.trim();
            }
        }
        if canonical == "openrouter" {
            let (without_upstream, _upstream) = parse_openrouter_upstream_pin(model_id).ok()?;
            let (without_route, _route) = parse_openrouter_route_suffix(without_upstream);
            model_id = without_route;
        }
        self.find_model(&canonical, model_id)
    }

    /// Unique canonical provider IDs present in this catalog in declaration order.
    pub fn provider_ids(&self) -> Vec<&str> {
        let mut seen = Vec::new();
        for model in &self.models {
            let provider = model.provider.as_str();
            if !seen.contains(&provider) {
                seen.push(provider);
            }
        }
        seen
    }
}

/// Normalize well-known provider spelling aliases onto canonical OMS provider IDs.
pub fn normalize_provider_id(raw: &str) -> String {
    let lowered = raw.trim().to_ascii_lowercase();
    match lowered.as_str() {
        "amazon-bedrock" | "aws-bedrock" => "bedrock".to_owned(),
        "google-vertex" | "vertex-ai" | "vertexai" => "vertex".to_owned(),
        "azure-openai" | "azure-openai-responses" => "azure".to_owned(),
        "google-gemini" | "gemini" => "google".to_owned(),
        "x-ai" => "xai".to_owned(),
        "copilot" => "github-copilot".to_owned(),
        "codex" => "openai-codex".to_owned(),
        "deepseek-ai" => "deepseek".to_owned(),
        "fireworks-ai" => "fireworks".to_owned(),
        "mistral-ai" => "mistral".to_owned(),
        "together-ai" => "together".to_owned(),
        "kimi" | "moonshot-ai" => "moonshot".to_owned(),
        "mini-max" => "minimax".to_owned(),
        "lm-studio" => "lmstudio".to_owned(),
        _ => lowered,
    }
}

/// Return the shared compile-time [`BundledCatalog`] singleton.
pub fn bundled_catalog() -> &'static BundledCatalog {
    static CATALOG: OnceLock<BundledCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        #[expect(
            clippy::expect_used,
            reason = "compile-time bundled_models.json is validated by unit tests and ships inside the binary"
        )]
        BundledCatalog::from_json_str(BUNDLED_MODELS_JSON)
            .expect("bundled_models.json must be valid")
    })
}

/// Lowercase 64-character SHA-256 fingerprint of the compile-time bundled catalog.
pub fn bundled_catalog_fingerprint() -> &'static str {
    bundled_catalog().fingerprint()
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::bundled_catalog;

    fn request_model_id(provider: &str, request: &str) -> Option<&'static str> {
        bundled_catalog()
            .find_model_for_request(provider, request)
            .map(|model| model.id.as_str())
    }

    #[test]
    fn request_lookup_accepts_matching_provider_prefixes() {
        assert_eq!(
            request_model_id("anthropic", "anthropic/claude-sonnet-4-6"),
            Some("claude-sonnet-4-6")
        );
        assert_eq!(
            request_model_id("amazon-bedrock", "bedrock/anthropic.claude-sonnet-4-6-v1"),
            Some("anthropic.claude-sonnet-4-6-v1")
        );
        assert_eq!(
            request_model_id("openrouter", "openrouter/anthropic/claude-sonnet-4-6"),
            Some("anthropic/claude-sonnet-4-6")
        );
        assert_eq!(
            request_model_id("anthropic", "openai/claude-sonnet-4-6"),
            None
        );
    }

    #[test]
    fn request_lookup_accepts_documented_openrouter_routing() {
        for suffix in ["nitro", "free", "floor", "online", "exacto", "extended"] {
            let request = format!("anthropic/claude-sonnet-4-6:{suffix}");
            assert_eq!(
                request_model_id("openrouter", &request),
                Some("anthropic/claude-sonnet-4-6")
            );
        }
        assert_eq!(
            request_model_id("openrouter", "anthropic/claude-sonnet-4-6@anthropic"),
            Some("anthropic/claude-sonnet-4-6")
        );
        assert_eq!(
            request_model_id(
                "openrouter",
                "openrouter/anthropic/claude-sonnet-4-6:free@anthropic"
            ),
            Some("anthropic/claude-sonnet-4-6")
        );
    }

    #[test]
    fn request_lookup_rejects_unknown_or_invalid_openrouter_routing() {
        assert_eq!(
            request_model_id("openrouter", "anthropic/claude-sonnet-4-6:unrecognized"),
            None
        );
        assert_eq!(
            request_model_id("openrouter", "anthropic/claude-sonnet-4-6@bad upstream"),
            None
        );
        assert_eq!(
            request_model_id("openrouter", "anthropic/claude-sonnet-4-6@"),
            None
        );

        let overlong = format!("anthropic/claude-sonnet-4-6@{}", "a".repeat(65));
        assert_eq!(request_model_id("openrouter", &overlong), None);
    }

    #[test]
    fn request_lookup_preserves_ollama_colon_tags() {
        assert_eq!(request_model_id("ollama", "qwen3:32b"), Some("qwen3:32b"));
        assert_eq!(
            request_model_id("ollama", "ollama/llama3.3:70b"),
            Some("llama3.3:70b")
        );
    }

    #[test]
    fn request_lookup_rejects_unknown_models() {
        assert_eq!(
            request_model_id("anthropic", "anthropic/claude-unknown"),
            None
        );
        assert_eq!(
            request_model_id("openrouter", "acme/not-bundled:free@acme"),
            None
        );
        assert_eq!(request_model_id("unknown-provider", "gpt-5.4"), None);
    }
}
