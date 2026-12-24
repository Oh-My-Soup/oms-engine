//! Integration tests for multi-API `models.yml` loading, `modelOverrides`, curated built-in
//! OpenAI-compatible presets, model-aware effort clamping (including Gemini 2.5 budgets and
//! subagent ceilings), and named `ModelPresetRegistry`.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use oms_contracts::{
    CacheRetention, EffortPolicy, ModelPreset, ModelPresetName, ServiceTier, ThinkingEffort,
};
use oms_model_catalog::{
    CatalogApiKind, CatalogModel, ModelCapabilities, ModelCatalog, ModelPresetRegistry,
    ModelPricing, ModelRoleResolver, ModelRoutingPolicy, OPENAI_COMPAT_PRESET_PROVIDERS,
    builtin_openai_compat_presets, clamp_effort_for_model, clamp_effort_for_model_with_parent,
    find_openai_compat_preset, gemini_25_thinking_budget, load_live_model_from_yaml_strs,
};

#[test]
fn multi_api_models_yml_loads_all_api_kinds_and_applies_model_overrides() {
    let models_yml = r#"
providers:
  anthropic:
    api: anthropic-messages
    models:
      - id: claude-custom-internal
        name: Claude Custom Internal
        contextWindow: 500000
        maxTokens: 32768
        reasoning: true
        thinking:
          efforts: [low, medium, high, max]
    modelOverrides:
      claude-sonnet-4-6:
        contextWindow: 1000000
        maxTokens: 64000
  google:
    api: google-generative-ai
    models:
      - id: gemini-2.5-pro-custom
        contextWindow: 1048576
        maxTokens: 65536
        reasoning: true
  bedrock:
    api: amazon-bedrock
    models:
      - id: anthropic.claude-3-7-sonnet-20250219-v1:0
        contextWindow: 200000
        maxTokens: 16384
  ollama:
    api: ollama
    baseUrl: http://127.0.0.1:11434
    models:
      - id: qwen3:32b
        contextWindow: 65536
        maxTokens: 8192
  deepseek:
    apiKey: "sk-deepseek-test-0123456789"
    models:
      - id: deepseek-reasoner
        reasoning: true
    modelOverrides:
      deepseek-reasoner:
        contextWindow: 256000
        maxTokens: 32768
"#;

    let catalog = ModelCatalog::parse_yaml(None, models_yml).unwrap();
    let entries = catalog.catalog_models().unwrap();

    let anthropic_custom = catalog
        .resolve_catalog_entry(Some("anthropic/claude-custom-internal"))
        .unwrap();
    assert_eq!(anthropic_custom.api_kind, CatalogApiKind::AnthropicMessages);
    assert_eq!(anthropic_custom.model.context_window_tokens, 500_000);
    assert!(anthropic_custom.model.capabilities.reasoning);

    let anthropic_override = catalog
        .resolve_catalog_entry(Some("anthropic/claude-sonnet-4-6"))
        .unwrap();
    assert!(anthropic_override.has_model_override);
    assert_eq!(
        anthropic_override.api_kind,
        CatalogApiKind::AnthropicMessages
    );
    assert_eq!(anthropic_override.model.context_window_tokens, 1_000_000);
    assert_eq!(anthropic_override.model.max_output_tokens, 64_000);

    let google_entry = catalog
        .resolve_catalog_entry(Some("google/gemini-2.5-pro-custom"))
        .unwrap();
    assert_eq!(google_entry.api_kind, CatalogApiKind::GoogleGenerativeAi);

    let bedrock_entry = catalog
        .resolve_catalog_entry(Some("bedrock/anthropic.claude-3-7-sonnet-20250219-v1:0"))
        .unwrap();
    assert_eq!(bedrock_entry.api_kind, CatalogApiKind::AmazonBedrock);

    let ollama_entry = catalog
        .resolve_catalog_entry(Some("ollama/qwen3:32b"))
        .unwrap();
    assert_eq!(ollama_entry.api_kind, CatalogApiKind::Ollama);

    let deepseek_entry = catalog
        .resolve_catalog_entry(Some("deepseek/deepseek-reasoner"))
        .unwrap();
    assert_eq!(deepseek_entry.api_kind, CatalogApiKind::OpenAiCompletions);
    assert_eq!(
        deepseek_entry.base_url.as_deref(),
        Some("https://api.deepseek.com/v1")
    );
    assert_eq!(deepseek_entry.model.context_window_tokens, 256_000);
    assert!(entries.len() >= 6);

    // Loading DeepSeek via OpenAI live loader picks up preset baseUrl + modelOverrides!
    let loaded =
        load_live_model_from_yaml_strs(None, models_yml, Some("deepseek/deepseek-reasoner"), None)
            .unwrap();
    assert_eq!(loaded.profile.context_window_tokens, 256_000);
    assert_eq!(loaded.profile.max_output_tokens, 32_768);
    assert_eq!(
        loaded.profile.endpoint_url,
        "https://api.deepseek.com/v1/chat/completions"
    );
}

#[test]
fn builtin_openai_compat_presets_cover_all_ten_providers_and_aliases() {
    let presets = builtin_openai_compat_presets();
    assert_eq!(presets.len(), 10);
    for &provider in OPENAI_COMPAT_PRESET_PROVIDERS {
        let preset = find_openai_compat_preset(provider)
            .unwrap_or_else(|| panic!("missing OpenAI-compat preset for `{provider}`"));
        assert_eq!(preset.provider_id, provider);
        assert_ne!(preset.base_url, "");
        assert_ne!(preset.default_models.len(), 0);
        for model in &preset.default_models {
            model.validate().unwrap();
        }
    }

    assert_eq!(
        find_openai_compat_preset("lm-studio").unwrap().provider_id,
        "lmstudio"
    );
    assert_eq!(
        find_openai_compat_preset("kimi").unwrap().provider_id,
        "moonshot"
    );
    assert_eq!(
        find_openai_compat_preset("together-ai")
            .unwrap()
            .provider_id,
        "together"
    );
    assert_eq!(
        find_openai_compat_preset("fireworks-ai")
            .unwrap()
            .provider_id,
        "fireworks"
    );
    assert!(!find_openai_compat_preset("vllm").unwrap().requires_api_key);
    assert!(
        !find_openai_compat_preset("sglang")
            .unwrap()
            .requires_api_key
    );
    assert!(
        !find_openai_compat_preset("lmstudio")
            .unwrap()
            .requires_api_key
    );
}

#[test]
fn effort_clamping_respects_model_ladder_subagent_ceiling_and_gemini_25_budgets() {
    let gemini_pro = CatalogModel {
        provider: "google".to_owned(),
        id: "gemini-2.5-pro".to_owned(),
        aliases: Vec::new(),
        display_name: "Gemini 2.5 Pro".to_owned(),
        context_window_tokens: 1_048_576,
        max_output_tokens: 65_536,
        capabilities: ModelCapabilities {
            reasoning: true,
            ..ModelCapabilities::default()
        },
        thinking_efforts: vec!["low".to_owned(), "medium".to_owned(), "high".to_owned()],
        default_thinking_effort: Some("high".to_owned()),
        pricing: ModelPricing::default(),
        route_suffix: None,
        upstream_pin: None,
    };

    // Requesting `Max` clamps down to `High` (16_384 budget) on Gemini 2.5 Pro.
    let clamped_max = clamp_effort_for_model(
        &gemini_pro,
        EffortPolicy::Persistent(ThinkingEffort::Max),
        None,
    );
    assert_eq!(clamped_max.effective_effort, ThinkingEffort::High);
    assert!(clamped_max.was_clamped);
    assert_eq!(clamped_max.gemini_thinking_budget_tokens, Some(16_384));

    // Requesting `Off` on Gemini 2.5 Pro clamps up to its minimum supported `Low` (2_048 budget).
    let clamped_off = clamp_effort_for_model(
        &gemini_pro,
        EffortPolicy::Persistent(ThinkingEffort::Off),
        None,
    );
    assert_eq!(clamped_off.effective_effort, ThinkingEffort::Low);
    assert!(clamped_off.was_clamped);
    assert_eq!(clamped_off.gemini_thinking_budget_tokens, Some(2_048));

    // Subagent ceiling caps `Auto` (`High`) down to `Medium` (8_192 budget).
    let capped_subagent = clamp_effort_for_model(
        &gemini_pro,
        EffortPolicy::Auto,
        Some(ThinkingEffort::Medium),
    );
    assert_eq!(capped_subagent.effective_effort, ThinkingEffort::Medium);
    assert!(capped_subagent.was_clamped);
    assert_eq!(capped_subagent.gemini_thinking_budget_tokens, Some(8_192));

    // `Inherit` uses parent effort capped by subagent ceiling.
    let inherited = clamp_effort_for_model_with_parent(
        &gemini_pro,
        EffortPolicy::Inherit,
        Some(ThinkingEffort::High),
        Some(ThinkingEffort::Low),
    );
    assert_eq!(inherited.effective_effort, ThinkingEffort::Low);
    assert!(inherited.was_clamped);

    // Non-reasoning models always clamp to `Off` and have no Gemini thinking budget.
    let plain_model = CatalogModel {
        provider: "openai".to_owned(),
        id: "gpt-4o-mini".to_owned(),
        aliases: Vec::new(),
        display_name: "GPT-4o mini".to_owned(),
        context_window_tokens: 128_000,
        max_output_tokens: 16_384,
        capabilities: ModelCapabilities {
            reasoning: false,
            ..ModelCapabilities::default()
        },
        thinking_efforts: Vec::new(),
        default_thinking_effort: None,
        pricing: ModelPricing::default(),
        route_suffix: None,
        upstream_pin: None,
    };
    let plain_res = clamp_effort_for_model(
        &plain_model,
        EffortPolicy::Persistent(ThinkingEffort::High),
        None,
    );
    assert_eq!(plain_res.effective_effort, ThinkingEffort::Off);
    assert!(plain_res.was_clamped);
    assert_eq!(
        gemini_25_thinking_budget(&plain_model, ThinkingEffort::High),
        None
    );
}

#[test]
fn model_preset_registry_upserts_lists_persists_and_resolves_against_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let preset_file = dir.path().join("presets.json");

    let mut registry = ModelPresetRegistry::new();
    let deep = ModelPreset::new(ModelPresetName::new("deep_code").unwrap(), "openai/gpt-5.4")
        .unwrap()
        .with_effort(EffortPolicy::Persistent(ThinkingEffort::Xhigh))
        .with_service_tier(ServiceTier::Fast)
        .with_cache_retention(CacheRetention::Persistent);
    let quick = ModelPreset::new(ModelPresetName::new("quick").unwrap(), "@smol")
        .unwrap()
        .with_effort(EffortPolicy::Persistent(ThinkingEffort::Low));

    assert!(registry.upsert_preset(deep.clone()).unwrap().is_none());
    assert!(registry.upsert_preset(quick.clone()).unwrap().is_none());
    assert_eq!(registry.list_presets().len(), 2);
    assert_eq!(registry.resolve_preset("deep_code").unwrap(), &deep);

    registry.save_to_file(&preset_file).unwrap();
    let reloaded = ModelPresetRegistry::load_from_file(&preset_file).unwrap();
    assert_eq!(reloaded, registry);

    let role_resolver = ModelRoleResolver::from_bundled(ModelRoutingPolicy::default());
    let resolved = reloaded
        .resolve_preset_with_catalog("deep_code", &role_resolver, Some(ThinkingEffort::Medium))
        .unwrap();
    assert_eq!(resolved.preset, deep);
    assert_eq!(
        resolved.clamped_effort.effective_effort,
        ThinkingEffort::Medium
    );
    assert!(resolved.clamped_effort.was_clamped);
}
