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
    apply_compat_overlay_with_warnings, builtin_openai_compat_presets, clamp_effort_for_model,
    clamp_effort_for_model_with_parent, find_openai_compat_preset, gemini_25_thinking_budget,
    load_live_model_from_yaml_strs,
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
      - id: deepseek-v4-pro
        reasoning: true
    modelOverrides:
      deepseek-v4-pro:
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
        .resolve_catalog_entry(Some("deepseek/deepseek-v4-pro"))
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
        load_live_model_from_yaml_strs(None, models_yml, Some("deepseek/deepseek-v4-pro"), None)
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
        pricing: Some(ModelPricing::default()),
        small_fast: false,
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
        pricing: Some(ModelPricing::default()),
        small_fast: true,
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

#[test]
fn effort_inherit_never_elevates_ceiling_never_bypassed_and_reasoning_false_disables_thinking() {
    let low_default_model = CatalogModel {
        provider: "openai".to_owned(),
        id: "gpt-low-default".to_owned(),
        aliases: Vec::new(),
        display_name: "Low Default".to_owned(),
        context_window_tokens: 128_000,
        max_output_tokens: 16_384,
        capabilities: ModelCapabilities {
            reasoning: true,
            ..ModelCapabilities::default()
        },
        thinking_efforts: vec!["off".to_owned(), "low".to_owned(), "high".to_owned()],
        default_thinking_effort: Some("low".to_owned()),
        pricing: Some(ModelPricing::default()),
        small_fast: false,
        route_suffix: None,
        upstream_pin: None,
    };

    // Inherit with no parent effort must NOT elevate up to subagent_ceiling (`High`).
    let inherited = clamp_effort_for_model(
        &low_default_model,
        EffortPolicy::Inherit,
        Some(ThinkingEffort::High),
    );
    assert_eq!(inherited.effective_effort, ThinkingEffort::Low);
    assert!(!inherited.was_clamped);

    // Subagent ceiling below a model's minimum supported effort (`Low` on Gemini 2.5 Pro)
    // must NEVER bypass the ceiling via upward fallback to `supported.first()`.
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
        pricing: Some(ModelPricing::default()),
        small_fast: false,
        route_suffix: None,
        upstream_pin: None,
    };
    let capped_off = clamp_effort_for_model(
        &gemini_pro,
        EffortPolicy::Persistent(ThinkingEffort::High),
        Some(ThinkingEffort::Off),
    );
    assert_eq!(capped_off.effective_effort, ThinkingEffort::Off);
    assert!(capped_off.was_clamped);

    let capped_minimal = clamp_effort_for_model(
        &gemini_pro,
        EffortPolicy::Auto,
        Some(ThinkingEffort::Minimal),
    );
    assert_eq!(capped_minimal.effective_effort, ThinkingEffort::Off);
    assert!(capped_minimal.was_clamped);

    // reasoning=false override must disable thinking even if thinking_efforts is non-empty.
    let disabled_reasoning = CatalogModel {
        capabilities: ModelCapabilities {
            reasoning: false,
            ..ModelCapabilities::default()
        },
        ..gemini_pro
    };
    let res = clamp_effort_for_model(
        &disabled_reasoning,
        EffortPolicy::Persistent(ThinkingEffort::High),
        None,
    );
    assert_eq!(res.supported_efforts, vec![ThinkingEffort::Off]);
    assert_eq!(res.effective_effort, ThinkingEffort::Off);
    assert_eq!(res.gemini_thinking_budget_tokens, None);
}

#[test]
fn api_kind_roundtrip_inference_base_url_validation_and_override_semantics() {
    // 1. All CatalogApiKind variants round-trip serde matching as_str() and parse().
    for kind in [
        CatalogApiKind::OpenAiCompletions,
        CatalogApiKind::OpenAiResponses,
        CatalogApiKind::OpenAiCodexResponses,
        CatalogApiKind::AnthropicMessages,
        CatalogApiKind::GoogleGenerativeAi,
        CatalogApiKind::GoogleVertex,
        CatalogApiKind::AmazonBedrock,
        CatalogApiKind::Ollama,
        CatalogApiKind::AzureOpenAi,
    ] {
        let serialized = serde_json::to_string(&kind).unwrap();
        assert_eq!(serialized, format!("\"{}\"", kind.as_str()));
        let back: CatalogApiKind = serde_json::from_str(&serialized).unwrap();
        assert_eq!(back, kind);
        assert_eq!(CatalogApiKind::parse(kind.as_str()).unwrap(), kind);
    }

    // 2. Codex official URL and Azure /responses URL infer accurately.
    assert_eq!(
        CatalogApiKind::infer("openai", Some("https://chatgpt.com/backend-api")),
        CatalogApiKind::OpenAiCodexResponses
    );
    assert_eq!(
        CatalogApiKind::infer(
            "azure",
            Some("https://my-res.openai.azure.com/openai/v1/responses")
        ),
        CatalogApiKind::AzureOpenAi
    );
    assert_eq!(
        CatalogApiKind::infer(
            "custom",
            Some("https://my-res.openai.azure.com/openai/v1/responses")
        ),
        CatalogApiKind::AzureOpenAi
    );

    // 3. Base URL rejects userinfo, plain http to public hosts, and SSRF cloud metadata hosts.
    for bad_url in [
        "https://user:secretpass@api.example.com/v1",
        "http://api.example.com/v1",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal/computeMetadata/v1",
        "file:///etc/passwd",
    ] {
        let yaml = format!(
            "providers:\n  custom:\n    baseUrl: \"{bad_url}\"\n    models:\n      - id: m1\n"
        );
        let cat = ModelCatalog::parse_yaml(None, &yaml).unwrap();
        let err = cat.catalog_models().unwrap_err();
        assert!(
            !err.to_string().contains("secretpass"),
            "error must not leak credentials: {err}"
        );
    }

    // 4. Cross-provider hijack prevention in resolve_catalog_entry.
    let or_yaml = r"
providers:
  openrouter:
    baseUrl: https://openrouter.ai/api/v1
    models:
      - id: anthropic/claude-sonnet-4-6
";
    let or_cat = ModelCatalog::parse_yaml(None, or_yaml).unwrap();
    assert!(
        or_cat
            .resolve_catalog_entry(Some("anthropic/claude-sonnet-4-6"))
            .is_err(),
        "qualified anthropic/ selector must never hijack onto openrouter"
    );
    assert_eq!(
        or_cat
            .resolve_catalog_entry(Some("openrouter/anthropic/claude-sonnet-4-6"))
            .unwrap()
            .provider_id,
        "openrouter"
    );

    // 5. Partial camelCase cost override preserves untouched bundled pricing, clears input
    //    modalities on explicit `input: ["text"]`, honors Step 1 override `api`, and deduplicates
    //    case/alias overrides without emitting duplicates.
    let override_yaml = r"
providers:
  anthropic:
    models:
      - id: claude-sonnet-4-6
        aliases: [sonnet-4.6]
        vision: true
        cost:
          input: 3.0
          output: 15.0
          cacheRead: 0.3
          cacheWrite: 3.75
    modelOverrides:
      Claude-Sonnet-4-6:
        api: google-vertex
        input: [text]
        cost:
          output: 18.0
";
    let cat = ModelCatalog::parse_yaml(None, override_yaml).unwrap();
    let entries = cat.catalog_models().unwrap();
    assert_eq!(entries.len(), 1, "case override must not duplicate model");
    let entry = &entries[0];
    assert_eq!(entry.api_kind, CatalogApiKind::GoogleVertex);
    assert!(
        !entry.model.capabilities.vision,
        "input: [text] must clear vision"
    );
    let entry_pricing = entry
        .model
        .pricing
        .expect("bundled model pricing preserved");
    assert!((entry_pricing.input_usd_per_mtok - 3.0).abs() < 1e-9);
    assert!((entry_pricing.output_usd_per_mtok - 18.0).abs() < 1e-9);
    assert!((entry_pricing.cache_read_usd_per_mtok - 0.3).abs() < 1e-9);
    assert!((entry_pricing.cache_write_usd_per_mtok - 3.75).abs() < 1e-9);

    // Unknown cost sub-key warns while preserving bundled pricing; mistyped known cost key fails closed.
    let unknown_cost_yaml = r"
providers:
  anthropic:
    modelOverrides:
      claude-sonnet-4-6:
        cost:
          bogusField: 12.0
";
    let (cost_entries, cost_warnings) = ModelCatalog::parse_yaml(None, unknown_cost_yaml)
        .unwrap()
        .catalog_models_with_warnings()
        .unwrap();
    assert_eq!(cost_entries.len(), 1);
    assert!(
        cost_entries[0]
            .model
            .pricing
            .expect("bundled pricing preserved")
            .input_usd_per_mtok
            > 0.0,
        "unsupported cost sub-key must not wipe bundled pricing"
    );
    assert!(
        cost_warnings
            .iter()
            .any(|warning| warning.contains("bogusField")),
        "expected warning for unsupported cost sub-key, got {cost_warnings:?}"
    );

    let mistyped_cost_yaml = r#"
providers:
  anthropic:
    modelOverrides:
      claude-sonnet-4-6:
        cost:
          input: "not-a-number"
"#;
    assert!(
        ModelCatalog::parse_yaml(None, mistyped_cost_yaml)
            .unwrap()
            .catalog_models()
            .is_err()
    );

    // discovery.rs must reject contextWindow=0 and maxTokens=0 fail-closed.
    let zero_ctx_yaml = r#"
providers:
  own:
    baseUrl: https://own.example/v1
    apiKey: "sk-own-0123456789"
    models:
      - id: bad
        contextWindow: 0
"#;
    assert!(load_live_model_from_yaml_strs(None, zero_ctx_yaml, Some("own/bad"), None).is_err());
}

#[test]
fn presets_validation_selector_effort_and_curated_preset_wiring() {
    let dir = tempfile::tempdir().unwrap();

    // Unknown-field JSON must fail closed (never accepted as empty or fallen back to YAML).
    let bad_json = dir.path().join("bad.json");
    std::fs::write(&bad_json, r#"{"unknown": true}"#).unwrap();
    assert!(ModelPresetRegistry::load_from_file(&bad_json).is_err());

    // Invalid JSON preset must NOT silently fall back to YAML.
    let bad_preset_json = dir.path().join("bad_preset.json");
    std::fs::write(
        &bad_preset_json,
        r#"{"presets": [{"name": "", "model": "x"}]}"#,
    )
    .unwrap();
    assert!(ModelPresetRegistry::load_from_file(&bad_preset_json).is_err());

    // YAML map inner `name` shadowing must fail closed.
    let shadowing_yaml = r"
presets:
  alias_a:
    name: alias_b
    model: openai/gpt-5.4
";
    assert!(ModelPresetRegistry::from_yaml_str(shadowing_yaml).is_err());

    // YAML duplicate keys must fail closed (no silent clobbering).
    let dup_yaml = r"
presets:
  fast:
    model: openai/gpt-5.4
  fast:
    model: openai/gpt-5.4-mini
";
    assert!(ModelPresetRegistry::from_yaml_str(dup_yaml).is_err());

    // resolve_preset_with_catalog preserves selector/role thinking_effort when preset effort is Auto.
    let mut reg = ModelPresetRegistry::new();
    let auto_low = ModelPreset::new(
        ModelPresetName::new("explicit_low").unwrap(),
        "openai/gpt-5.4:low",
    )
    .unwrap();
    reg.upsert_preset(auto_low).unwrap();
    let role_resolver = ModelRoleResolver::from_bundled(ModelRoutingPolicy::default());
    let resolved = reg
        .resolve_preset_with_catalog("explicit_low", &role_resolver, None)
        .unwrap();
    assert_eq!(
        resolved.clamped_effort.effective_effort,
        ThinkingEffort::Low
    );

    // Curated presets: local vllm requires_api_key=false + default_models + provider aliases!
    let vllm_yaml = "providers:\n  vllm: {}\n  lmstudio: {}\n";
    let loaded_vllm =
        load_live_model_from_yaml_strs(None, vllm_yaml, Some("vllm/local-model"), None).unwrap();
    assert_eq!(
        loaded_vllm.profile.endpoint_url,
        "http://127.0.0.1:8000/v1/chat/completions"
    );
    // Provider alias `lm-studio` resolves `lmstudio` in selection.rs!
    let loaded_lm =
        load_live_model_from_yaml_strs(None, vllm_yaml, Some("lm-studio/local-model"), None)
            .unwrap();
    assert_eq!(loaded_lm.profile.provider_id, "lmstudio");

    // DeepSeek preset does not ship dead `thinking_format = "deepseek"`, enables reasoning_effort,
    // and reads DEEPSEEK_API_KEY.
    let ds_preset = find_openai_compat_preset("deepseek").unwrap();
    assert_eq!(ds_preset.compat.thinking_format, None);
    assert!(ds_preset.compat.supports_reasoning_effort);
    let ds_yaml = "providers:\n  deepseek: {}\n";
    let ds_dir = tempfile::tempdir().unwrap();
    std::fs::write(ds_dir.path().join("models.yml"), ds_yaml).unwrap();
    let loaded_ds = oms_model_catalog::load_live_model_from_agent_dir_with_env(
        ds_dir.path(),
        Some("deepseek-ai/deepseek-v4-pro"),
        None,
        |key| (key == "DEEPSEEK_API_KEY").then(|| "sk-ds-env-0123456789".to_owned()),
    )
    .unwrap();
    assert_eq!(loaded_ds.profile.provider_id, "deepseek");
    assert_eq!(loaded_ds.profile.model_id, "deepseek-v4-pro");
    assert_eq!(loaded_ds.protected_secret.literal, b"sk-ds-env-0123456789");
}

#[test]
fn base_url_normalization_ssrf_ranges_and_debug_redaction() {
    // 1. Uppercase scheme/host must normalize so official codex endpoint detection works.
    let uppercase_codex_yaml = r#"
providers:
  codex:
    baseUrl: "HTTPS://CHATGPT.COM/backend-api"
    apiKey: "sk-codex-0123456789"
    models:
      - id: gpt-5-codex
"#;
    let cat = ModelCatalog::parse_yaml(None, uppercase_codex_yaml).unwrap();
    let entries = cat.catalog_models().unwrap();
    assert_eq!(
        entries[0].base_url.as_deref(),
        Some("https://chatgpt.com/backend-api")
    );
    let loaded =
        load_live_model_from_yaml_strs(None, uppercase_codex_yaml, Some("codex/gpt-5-codex"), None)
            .unwrap();
    assert_eq!(
        loaded.profile.api_kind,
        oms_provider_openai::OpenAiApiKind::CodexResponses
    );

    // 2. Extended IPv4/IPv6 SSRF ranges must fail closed.
    for bad_url in [
        "https://0.1.2.3/v1",
        "https://0.127.0.0.1/v1",
        "https://[::169.254.169.254]/v1",
        "https://[::0.1.2.3]/v1",
        "https://[64:ff9b::169.254.169.254]/v1",
        "https://[64:ff9b::127.0.0.1]/v1",
        "https://[64:ff9b:1::169.254.169.254]/v1",
        "https://[::ffff:0:169.254.169.254]/v1",
        "https://[2002:a9fe:a9fe::1]/v1",
    ] {
        let yaml = format!(
            "providers:\n  custom:\n    baseUrl: \"{bad_url}\"\n    models:\n      - id: m1\n"
        );
        let parsed = ModelCatalog::parse_yaml(None, &yaml).unwrap();
        assert!(
            parsed.catalog_models().is_err(),
            "expected baseUrl `{bad_url}` to be rejected"
        );
    }

    // 3. Debug formatting of CustomCatalogEntry must redact URL query strings and credentials.
    let entry_with_query = oms_model_catalog::CustomCatalogEntry {
        provider_id: "custom".to_owned(),
        api_kind: CatalogApiKind::OpenAiCompletions,
        base_url: Some("https://user:pass@api.example.com/v1?api_key=sk-leaked-query".to_owned()),
        model: oms_model_catalog::bundled_catalog()
            .find_model("openai", "gpt-5.4")
            .unwrap()
            .clone(),
        compat: None,
        has_model_override: false,
    };
    let dbg = format!("{entry_with_query:?}");
    assert!(
        !dbg.contains("sk-leaked-query"),
        "query secret leaked: {dbg}"
    );
    assert!(!dbg.contains("pass"), "password leaked: {dbg}");
}

#[test]
fn unsupported_model_and_compat_fields_warn_while_mistyped_fields_and_unknown_presets_fail_closed()
{
    // 1. Documented unsupported model fields (`headers`, `maxContextWindow`, `imageInputDecoder`),
    //    unsupported `thinking` / `cost` sub-keys, and unsupported `compat` fields
    //    (`openRouterRouting`, `extraBody`) load cleanly AND emit structured warnings.
    let documented_unsupported_yaml = r#"
providers:
  own:
    baseUrl: https://own.example/v1
    apiKey: "sk-own-0123456789"
    compat:
      supportsDeveloperRole: false
      openRouterRouting:
        order: [anthropic]
    models:
      - id: m1
        contextWindow: 200000
        headers:
          X-Custom: "abc"
        maxContextWindow: 1000000
        imageInputDecoder: "native"
        thinking:
          efforts: [low, high]
          unsupportedThinkingFlag: true
        compat:
          extraBody:
            top_k: 40
    modelOverrides:
      m1:
        unrecognizedOverrideKey: 42
        cost:
          input: 1.5
          futureBillingTier: 9.0
"#;
    let catalog = ModelCatalog::parse_yaml(None, documented_unsupported_yaml).unwrap();
    let (entries, warnings) = catalog.catalog_models_with_warnings().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].model.context_window_tokens, 200_000);
    assert!(
        (entries[0]
            .model
            .pricing
            .expect("override pricing populated")
            .input_usd_per_mtok
            - 1.5)
            .abs()
            < 1e-9
    );
    assert!(!entries[0].compat.as_ref().unwrap().supports_developer_role);
    for expected_key in [
        "openRouterRouting",
        "headers",
        "maxContextWindow",
        "imageInputDecoder",
        "unsupportedThinkingFlag",
        "extraBody",
        "unrecognizedOverrideKey",
        "futureBillingTier",
    ] {
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains(expected_key)),
            "expected warning for unsupported field `{expected_key}`, got {warnings:?}"
        );
    }

    let loaded =
        load_live_model_from_yaml_strs(None, documented_unsupported_yaml, Some("own/m1"), None)
            .expect("live loader must tolerate documented unsupported model & compat fields");
    assert_eq!(loaded.profile.context_window_tokens, 200_000);
    assert!(!loaded.profile.compat.supports_developer_role);

    // Direct `apply_compat_overlay_with_warnings` preserves known flags and warns on unsupported keys.
    let (compat, compat_warnings) = apply_compat_overlay_with_warnings(
        oms_provider_openai::ChatCompletionsCompat::default(),
        &serde_json::json!({
            "supportsDeveloperRole": false,
            "openRouterRouting": { "order": ["openai"] },
            "extraBody": { "seed": 7 }
        }),
    )
    .unwrap();
    assert!(!compat.supports_developer_role);
    assert!(
        compat_warnings
            .iter()
            .any(|warning| warning.contains("openRouterRouting"))
    );
    assert!(
        compat_warnings
            .iter()
            .any(|warning| warning.contains("extraBody"))
    );

    // 2. Mistyped known model fields (`reasoning`, `contextWindow`, `maxTokens`, `input`) still fail closed.
    for bad_field in [
        "reasoning: \"false\"",
        "contextWindow: \"bad\"",
        "maxTokens: 0",
        "input: [hologram]",
    ] {
        let yaml = format!(
            "providers:\n  own:\n    baseUrl: https://own.example/v1\n    apiKey: \"sk-own-0123456789\"\n    models:\n      - id: m1\n        {bad_field}\n"
        );
        assert!(
            ModelCatalog::parse_yaml(None, &yaml)
                .unwrap()
                .catalog_models()
                .is_err(),
            "expected catalog_models to reject mistyped known field `{bad_field}`"
        );
        assert!(
            load_live_model_from_yaml_strs(None, &yaml, Some("own/m1"), None).is_err(),
            "expected live loader to reject mistyped known field `{bad_field}`"
        );
    }

    // 3. Non-object compat and mistyped known compat fields still fail closed.
    for bad_compat in [
        "compat: true",
        "compat:\n          supportsDeveloperRole: \"no\"",
        "compat:\n          maxTokensField: \"bogus_tokens_field\"",
    ] {
        let yaml = format!(
            "providers:\n  own:\n    baseUrl: https://own.example/v1\n    apiKey: \"sk-own-0123456789\"\n    models:\n      - id: m1\n        {bad_compat}\n"
        );
        assert!(
            ModelCatalog::parse_yaml(None, &yaml)
                .unwrap()
                .catalog_models()
                .is_err(),
            "expected catalog_models to reject `{bad_compat}`"
        );
        assert!(
            load_live_model_from_yaml_strs(None, &yaml, Some("own/m1"), None).is_err(),
            "expected live loader to reject `{bad_compat}`"
        );
    }

    // 4. UTF-8 BOM presets JSON file loads cleanly, and unknown fields inside preset entries fail closed.
    let dir = tempfile::tempdir().unwrap();
    let bom_json = dir.path().join("bom_presets.json");
    std::fs::write(
        &bom_json,
        "\u{feff}{\"presets\":[{\"name\":\"fast\",\"model\":\"openai/gpt-5.4\"}]}",
    )
    .unwrap();
    let loaded_bom = ModelPresetRegistry::load_from_file(&bom_json).unwrap();
    assert!(loaded_bom.resolve_preset("fast").is_ok());

    let unknown_preset_json =
        r#"{"presets":[{"name":"fast","model":"openai/gpt-5.4","bogus":123}]}"#;
    assert!(ModelPresetRegistry::from_json_str(unknown_preset_json).is_err());

    let unknown_preset_yaml = r"
presets:
  fast:
    model: openai/gpt-5.4
    bogus: 123
";
    assert!(ModelPresetRegistry::from_yaml_str(unknown_preset_yaml).is_err());
}

#[test]
fn builtin_openai_compat_presets_contain_no_retired_models_and_ship_active_defaults() {
    const RETIRED_MODEL_IDS: &[&str] = &[
        "deepseek-chat",
        "deepseek-reasoner",
        "llama-3.3-70b-versatile",
        "qwen/qwen3-32b",
        "kimi-k2-0711-preview",
        "kimi-k2-thinking",
        "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "Qwen/Qwen3-235B-A22B-fp8-tput",
    ];

    let presets = builtin_openai_compat_presets();
    for preset in &presets {
        for model in &preset.default_models {
            assert!(
                !RETIRED_MODEL_IDS
                    .iter()
                    .any(|retired| model.id.eq_ignore_ascii_case(retired)),
                "retired model `{}` still present in preset `{}`",
                model.id,
                preset.provider_id
            );
            assert!(
                !model.id.to_ascii_lowercase().starts_with("kimi-k2-"),
                "retired kimi-k2 model `{}` still present in preset `{}`",
                model.id,
                preset.provider_id
            );
        }
    }

    let deepseek = find_openai_compat_preset("deepseek").unwrap();
    assert!(deepseek.compat.supports_reasoning_effort);
    assert_eq!(deepseek.default_models[0].id, "deepseek-flash");
    assert_eq!(deepseek.default_models[0].context_window_tokens, 1_000_000);
    assert_eq!(deepseek.default_models[0].max_output_tokens, 384_000);
    assert_eq!(deepseek.default_models[1].id, "deepseek-v4-pro");

    let groq = find_openai_compat_preset("groq").unwrap();
    assert_eq!(groq.default_models[0].id, "openai/gpt-oss-120b");
    assert_eq!(groq.default_models[0].max_output_tokens, 65_536);
    assert_eq!(groq.default_models[1].id, "llama-3.1-8b-instant");
    assert_eq!(groq.default_models[1].max_output_tokens, 131_072);

    let moonshot = find_openai_compat_preset("moonshot").unwrap();
    assert!(moonshot.compat.supports_reasoning_effort);
    assert_eq!(moonshot.default_models[0].id, "kimi-k3.1-pro");
    assert_eq!(moonshot.default_models[0].context_window_tokens, 1_048_576);
    assert_eq!(moonshot.default_models[1].id, "kimi-k3.1-pro-highspeed");

    let together = find_openai_compat_preset("together").unwrap();
    assert_eq!(
        together.default_models[0].id,
        "deepseek-ai/DeepSeek-V4.1-Flash"
    );
    assert_eq!(together.default_models[0].context_window_tokens, 1_000_000);
    assert_eq!(together.default_models[1].id, "Qwen/Qwen3.5-9B");
    assert_eq!(together.default_models[1].context_window_tokens, 262_144);
}

#[test]
fn model_overrides_validate_both_alias_keys_and_reject_duplicate_or_mistyped_aliases() {
    // 1. Mistyped alternate keys and duplicate/conflicting camelCase + snake_case pairs must fail
    //    closed in both `catalog_models()` and `load_live_model_from_yaml_strs()`.
    for (label, fields_yaml) in [
        (
            "mistyped_tool_use_with_valid_primary",
            "toolUse: true\n        tool_use: \"bad\"",
        ),
        (
            "mistyped_cache_persistence_with_valid_primary",
            "cachePersistence: false\n        cache_persistence: \"bad\"",
        ),
        (
            "mistyped_context_window_tokens_with_null_primary",
            "contextWindow: null\n        context_window_tokens: \"bad\"",
        ),
        (
            "zero_max_output_tokens_with_null_primary",
            "maxTokens: null\n        max_output_tokens: 0",
        ),
        (
            "null_primary_masking_valid_alternate_context_window",
            "contextWindow: null\n        context_window_tokens: 128000",
        ),
        (
            "null_primary_masking_valid_alternate_tool_use",
            "toolUse: null\n        tool_use: false",
        ),
        (
            "conflicting_duplicate_tool_use_aliases",
            "toolUse: true\n        tool_use: false",
        ),
        (
            "duplicate_identical_tool_use_aliases",
            "toolUse: true\n        tool_use: true",
        ),
        (
            "conflicting_duplicate_context_window_aliases",
            "contextWindow: 128000\n        context_window_tokens: 256000",
        ),
        (
            "conflicting_duplicate_max_tokens_aliases",
            "maxTokens: 8192\n        max_output_tokens: 16384",
        ),
    ] {
        let model_entry_yaml = format!(
            "providers:\n  own:\n    baseUrl: https://own.example/v1\n    apiKey: \"sk-own-0123456789\"\n    models:\n      - id: m1\n        {fields_yaml}\n"
        );
        assert!(
            ModelCatalog::parse_yaml(None, &model_entry_yaml)
                .unwrap()
                .catalog_models()
                .is_err(),
            "{label}: expected catalog_models() to reject model entry"
        );
        assert!(
            load_live_model_from_yaml_strs(None, &model_entry_yaml, Some("own/m1"), None).is_err(),
            "{label}: expected live loader to reject model entry"
        );

        let override_yaml = format!(
            "providers:\n  own:\n    baseUrl: https://own.example/v1\n    apiKey: \"sk-own-0123456789\"\n    models:\n      - id: m1\n    modelOverrides:\n      m1:\n        {fields_yaml}\n"
        );
        assert!(
            ModelCatalog::parse_yaml(None, &override_yaml)
                .unwrap()
                .catalog_models()
                .is_err(),
            "{label}: expected catalog_models() to reject modelOverrides"
        );
        assert!(
            load_live_model_from_yaml_strs(None, &override_yaml, Some("own/m1"), None).is_err(),
            "{label}: expected live loader to reject modelOverrides"
        );
    }

    // 2. Single snake_case alternate keys alone remain valid, and overriding a camelCase base key
    //    with its snake_case alias in `modelOverrides` cleanly replaces the base value.
    let snake_override_yaml = r#"
providers:
  own:
    baseUrl: https://own.example/v1
    apiKey: "sk-own-0123456789"
    models:
      - id: m1
        contextWindow: 64000
        maxTokens: 4096
        toolUse: true
        cachePersistence: false
    modelOverrides:
      m1:
        context_window_tokens: 256000
        max_output_tokens: 16384
        tool_use: false
        cache_persistence: true
"#;
    let catalog = ModelCatalog::parse_yaml(None, snake_override_yaml).unwrap();
    let entry = catalog.resolve_catalog_entry(Some("own/m1")).unwrap();
    assert_eq!(entry.model.context_window_tokens, 256_000);
    assert_eq!(entry.model.max_output_tokens, 16_384);
    assert!(!entry.model.capabilities.tool_use);
    assert!(entry.model.capabilities.cache_persistence);

    let loaded =
        load_live_model_from_yaml_strs(None, snake_override_yaml, Some("own/m1"), None).unwrap();
    assert_eq!(loaded.profile.context_window_tokens, 256_000);
    assert_eq!(loaded.profile.max_output_tokens, 16_384);
}

#[test]
fn model_overrides_honor_default_thinking_effort_deep_merge_thinking_preserve_null_and_reject_alias_duplicates()
 {
    // 1. Overriding a curated preset reasoning model via `defaultThinkingEffort` updates
    //    `profile.thinking_effort` in the live loader just like `catalog_models()`.
    let deepseek_override_yaml = r#"
providers:
  deepseek:
    apiKey: "sk-0123456789"
    modelOverrides:
      deepseek-v4-pro:
        defaultThinkingEffort: low
"#;
    let ds_cat = ModelCatalog::parse_yaml(None, deepseek_override_yaml).unwrap();
    let ds_entry = ds_cat
        .resolve_catalog_entry(Some("deepseek/deepseek-v4-pro"))
        .unwrap();
    assert_eq!(
        ds_entry.model.default_thinking_effort.as_deref(),
        Some("low")
    );
    let ds_loaded = load_live_model_from_yaml_strs(
        None,
        deepseek_override_yaml,
        Some("deepseek/deepseek-v4-pro"),
        None,
    )
    .unwrap();
    assert_eq!(ds_loaded.profile.thinking_effort, "low");

    // 2. `thinkingEfforts` without explicit `reasoning: true` still infers reasoning effort.
    let efforts_only_yaml = r#"
providers:
  own:
    baseUrl: https://own.example/v1
    apiKey: "sk-own-0123456789"
    models:
      - id: m1
        thinkingEfforts: [low, medium]
"#;
    let efforts_loaded =
        load_live_model_from_yaml_strs(None, efforts_only_yaml, Some("own/m1"), None).unwrap();
    assert_eq!(efforts_loaded.profile.thinking_effort, "medium");

    // 3. Duplicate/conflicting alias pairs for thinking, cost/pricing, and pricing sub-aliases
    //    must fail closed in BOTH `catalog_models()` and `load_live_model_from_yaml_strs()`.
    for (label, fields_yaml) in [
        (
            "thinking_efforts_duplicate",
            "thinking:\n          efforts: [low]\n        thinkingEfforts: [high]",
        ),
        (
            "thinking_default_duplicate",
            "thinking:\n          default: low\n        defaultThinkingEffort: high",
        ),
        (
            "cost_and_pricing_duplicate",
            "cost:\n          input: 1.0\n        pricing:\n          input: 2.0",
        ),
        (
            "cost_null_and_pricing_duplicate",
            "cost: null\n        pricing:\n          input: 2.0",
        ),
        (
            "pricing_input_subalias_duplicate",
            "cost:\n          input: 2.0\n          input_usd_per_mtok: 10.0",
        ),
        (
            "pricing_output_subalias_duplicate",
            "cost:\n          output: 2.0\n          outputUsdPerMtok: 10.0",
        ),
        (
            "pricing_cache_read_subalias_duplicate",
            "cost:\n          cacheRead: 0.1\n          cache_read_usd_per_mtok: 0.5",
        ),
        (
            "pricing_cache_write_subalias_duplicate",
            "cost:\n          cacheWrite: 0.2\n          cache_write: 0.6",
        ),
        (
            "pricing_long_ctx_threshold_subalias_duplicate",
            "cost:\n          longContextThreshold: 100000\n          long_context_threshold: 200000",
        ),
        (
            "pricing_long_ctx_multiplier_subalias_duplicate",
            "cost:\n          longContextMultiplier: 1.5\n          long_context_multiplier: 2.0",
        ),
    ] {
        let model_yaml = format!(
            "providers:\n  own:\n    baseUrl: https://own.example/v1\n    apiKey: \"sk-own-0123456789\"\n    models:\n      - id: m1\n        {fields_yaml}\n"
        );
        assert!(
            ModelCatalog::parse_yaml(None, &model_yaml)
                .unwrap()
                .catalog_models()
                .is_err(),
            "{label}: catalog_models() must reject duplicate aliases"
        );
        assert!(
            load_live_model_from_yaml_strs(None, &model_yaml, Some("own/m1"), None).is_err(),
            "{label}: live loader must reject duplicate aliases"
        );
    }

    // 4. Merging `{ cost: { input: 2.0 } }` over `{ cost: { input_usd_per_mtok: 10.0 } }` (and
    //    `pricing` over `cost`) clears the replaced sibling key instead of reverting via
    //    alphabetical BTreeMap order or triggering a false duplicate-alias rejection.
    let pricing_merge_yaml = r#"
providers:
  own:
    baseUrl: https://own.example/v1
    apiKey: "sk-own-0123456789"
    models:
      - id: m1
        cost:
          input_usd_per_mtok: 10.0
          output_usd_per_mtok: 30.0
    modelOverrides:
      m1:
        cost:
          input: 2.0
"#;
    let pricing_cat = ModelCatalog::parse_yaml(None, pricing_merge_yaml).unwrap();
    let pricing_entry = pricing_cat.resolve_catalog_entry(Some("own/m1")).unwrap();
    let pricing = pricing_entry
        .model
        .pricing
        .expect("merged pricing populated");
    assert!((pricing.input_usd_per_mtok - 2.0).abs() < 1e-9);
    assert!((pricing.output_usd_per_mtok - 30.0).abs() < 1e-9);
    load_live_model_from_yaml_strs(None, pricing_merge_yaml, Some("own/m1"), None)
        .expect("live loader clears replaced pricing sub-alias during merge");

    let cross_pricing_yaml = r#"
providers:
  own:
    baseUrl: https://own.example/v1
    apiKey: "sk-own-0123456789"
    models:
      - id: m1
        cost:
          input_usd_per_mtok: 10.0
          output_usd_per_mtok: 30.0
    modelOverrides:
      m1:
        pricing:
          input: 4.0
"#;
    let cross_entry = ModelCatalog::parse_yaml(None, cross_pricing_yaml)
        .unwrap()
        .resolve_catalog_entry(Some("own/m1"))
        .unwrap();
    let cross_pricing = cross_entry
        .model
        .pricing
        .expect("cross-merged pricing populated");
    assert!((cross_pricing.input_usd_per_mtok - 4.0).abs() < 1e-9);
    assert!((cross_pricing.output_usd_per_mtok - 30.0).abs() < 1e-9);
    load_live_model_from_yaml_strs(None, cross_pricing_yaml, Some("own/m1"), None)
        .expect("live loader merges pricing override onto base cost without alias collision");

    // 5. `contextWindow: null` in `modelOverrides` preserves base `contextWindow: 500000`, and
    //    `thinking: { default: low }` deep-merges to preserve `thinking.efforts`.
    let null_and_thinking_merge_yaml = r#"
providers:
  own:
    baseUrl: https://own.example/v1
    apiKey: "sk-own-0123456789"
    models:
      - id: m1
        contextWindow: 500000
        maxTokens: 32000
        thinking:
          efforts: [low, medium]
          default: medium
    modelOverrides:
      m1:
        contextWindow: null
        thinking:
          default: low
"#;
    let nt_entry = ModelCatalog::parse_yaml(None, null_and_thinking_merge_yaml)
        .unwrap()
        .resolve_catalog_entry(Some("own/m1"))
        .unwrap();
    assert_eq!(nt_entry.model.context_window_tokens, 500_000);
    assert_eq!(nt_entry.model.thinking_efforts, vec!["low", "medium"]);
    assert_eq!(
        nt_entry.model.default_thinking_effort.as_deref(),
        Some("low")
    );

    let nt_loaded =
        load_live_model_from_yaml_strs(None, null_and_thinking_merge_yaml, Some("own/m1"), None)
            .unwrap();
    assert_eq!(nt_loaded.profile.context_window_tokens, 500_000);
    assert_eq!(nt_loaded.profile.thinking_effort, "low");

    // Deep-merging `thinking: { mode: adaptive }` preserves `thinking.efforts` so effort inference
    // still sees the model as a reasoning model with `medium`.
    let mode_only_yaml = r#"
providers:
  own:
    baseUrl: https://own.example/v1
    apiKey: "sk-own-0123456789"
    models:
      - id: m1
        thinking:
          efforts: [low, medium]
    modelOverrides:
      m1:
        thinking:
          mode: adaptive
"#;
    let mode_loaded =
        load_live_model_from_yaml_strs(None, mode_only_yaml, Some("own/m1"), None).unwrap();
    assert_eq!(mode_loaded.profile.thinking_effort, "medium");
}

#[test]
fn nat64_local_use_prefix_rejects_all_rfc6052_embedded_ipv4_layouts() {
    for bad_url in [
        // RFC 6052 /48 encoding of 169.254.169.254 with non-link-local suffix 0101:0101
        "https://[64:ff9b:1:a9fe:a9:fe00:0101:0101]/v1",
        // RFC 6052 /56 encoding of 169.254.169.254 with non-link-local suffix 0101:0101
        "https://[64:ff9b:1:00a9:00fe:a9fe:0101:0101]/v1",
        // RFC 6052 /64 encoding of 169.254.169.254 with non-link-local suffix
        "https://[64:ff9b:1:0000:00a9:fea9:fe00:0101]/v1",
        // RFC 6052 /96 encoding inside RFC 8215 local-use prefix
        "https://[64:ff9b:1::169.254.169.254]/v1",
        "https://[64:ff9b:1::1.1.1.1]/v1",
    ] {
        assert!(
            oms_model_catalog::validate_catalog_base_url("custom", bad_url).is_err(),
            "validate_catalog_base_url must reject RFC 8215 NAT64 local-use URL `{bad_url}`"
        );
        let yaml = format!(
            "providers:\n  custom:\n    baseUrl: \"{bad_url}\"\n    models:\n      - id: m1\n"
        );
        let parsed = ModelCatalog::parse_yaml(None, &yaml).unwrap();
        assert!(
            parsed.catalog_models().is_err(),
            "catalog_models must reject RFC 8215 NAT64 local-use URL `{bad_url}`"
        );
    }
}

#[test]
fn plain_http_reaches_private_networks_but_neither_public_nor_metadata_hosts() {
    let load = |base_url: &str| {
        let yaml = format!(
            "providers:\n  own:\n    baseUrl: \"{base_url}\"\n    api: openai-completions\n    apiKey: \"sk-own-0123456789\"\n    models:\n      - id: m1\n"
        );
        let listed = ModelCatalog::parse_yaml(None, &yaml)
            .unwrap()
            .catalog_models()
            .is_ok();
        let loaded = load_live_model_from_yaml_strs(None, &yaml, Some("own/m1"), None)
            .map(|live| live.profile.endpoint_url);
        assert_eq!(listed, loaded.is_ok(), "`{base_url}`");
        loaded
    };

    for host in [
        "localhost",
        "127.0.0.1",
        "[::1]",
        "10.0.0.5",
        "172.16.4.2",
        "192.168.1.20",
        "[fd12:3456:789a::1]",
        "[::ffff:192.168.1.20]",
        "100.64.0.1",
        "100.127.255.254",
        "gpu-box",
        "gpu-box.local",
        "gpu-box.lan",
        "gpu-box.home.arpa",
        "gpu-box.tail1234.ts.net",
        "host.docker.internal",
    ] {
        let endpoint = load(&format!("http://{host}:11434/v1"))
            .unwrap_or_else(|error| panic!("`{host}` must load: {error}"));
        assert!(
            endpoint.ends_with(":11434/v1/chat/completions"),
            "{endpoint}"
        );
    }

    for host in [
        "api.example.com",
        "203.0.113.7",
        "100.63.255.255",
        "100.128.0.1",
        "172.32.0.1",
        "local.example.com",
        "[2001:db8::1]",
    ] {
        assert!(load(&format!("http://{host}/v1")).is_err(), "`{host}`");
    }

    for host in [
        "169.254.169.254",
        "169.254.0.7",
        "100.100.100.200",
        "metadata",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data.ec2.internal",
        "[fe80::1]",
        "[fd00:ec2::254]",
        "[::ffff:169.254.169.254]",
        "0.0.0.0",
    ] {
        for scheme in ["http", "https"] {
            let base_url = format!("{scheme}://{host}/v1");
            assert!(load(&base_url).is_err(), "`{base_url}`");
        }
    }
}

#[test]
fn a_query_in_a_base_url_stays_behind_the_endpoint_path() {
    let yaml = r#"
providers:
  gateway:
    baseUrl: "https://gateway.example.com/v1/responses?api-version=preview"
    apiKey: "sk-own-0123456789"
    models:
      - id: m1
  root:
    baseUrl: "https://root.example.com?api-version=preview"
    api: openai-completions
    apiKey: "sk-own-0123456789"
    models:
      - id: m1
"#;
    let entries = ModelCatalog::parse_yaml(None, yaml)
        .unwrap()
        .catalog_models()
        .unwrap();
    let gateway = entries
        .iter()
        .find(|entry| entry.provider_id == "gateway")
        .unwrap();
    assert_eq!(gateway.api_kind, CatalogApiKind::OpenAiResponses);

    for (selector, endpoint) in [
        (
            "gateway/m1",
            "https://gateway.example.com/v1/responses?api-version=preview",
        ),
        (
            "root/m1",
            "https://root.example.com/v1/chat/completions?api-version=preview",
        ),
    ] {
        let loaded = load_live_model_from_yaml_strs(None, yaml, Some(selector), None).unwrap();
        assert_eq!(loaded.profile.endpoint_url, endpoint);
    }
}
