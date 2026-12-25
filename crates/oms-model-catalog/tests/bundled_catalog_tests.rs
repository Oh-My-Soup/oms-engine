//! Integration tests for bundled multi-provider catalog, exact micro-USD pricing, SQLite
//! discovery cache invalidation, live discovery parsers, and `@role`/fuzzy/policy routing.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Barrier,
    thread,
};

use oms_contracts::{ModelRole, ModelRoleSlug, TokenUsage};
use oms_model_catalog::{
    BUNDLED_PROVIDERS, CatalogError, CatalogModel, DEFAULT_MODEL_CACHE_TTL_MS, ModelCacheDb,
    ModelMatchKind, ModelPricing, ModelRoleResolver, ModelRoutingPolicy, OFFICIAL_PROVIDERS,
    PricingCalculator, bundled_catalog, bundled_catalog_fingerprint,
    parse_anthropic_models_response, parse_bedrock_models_response, parse_google_models_response,
    parse_model_selector, parse_ollama_tags_response, parse_openai_models_response,
    parse_provider_discovery_response,
};
use serde_json::json;

#[test]
fn bundled_catalog_covers_all_official_and_companion_providers() {
    let catalog = bundled_catalog();
    assert_eq!(catalog.schema_version(), 1);
    assert_eq!(bundled_catalog_fingerprint().len(), 64);

    let providers = catalog.provider_ids();
    for official in OFFICIAL_PROVIDERS {
        assert!(
            providers.contains(official),
            "missing official provider `{official}` from bundled catalog"
        );
        assert!(
            !catalog.models_for_provider(official).is_empty(),
            "official provider `{official}` has zero bundled models"
        );
    }
    for bundled in BUNDLED_PROVIDERS {
        assert!(
            providers.contains(bundled),
            "missing bundled provider `{bundled}`"
        );
    }

    // Provider alias normalization resolves `amazon-bedrock` -> `bedrock` and `google-vertex` -> `vertex`.
    let bedrock_sonnet = catalog
        .find_model("amazon-bedrock", "anthropic.claude-sonnet-4-6-v1")
        .expect("amazon-bedrock alias resolves");
    assert_eq!(bedrock_sonnet.provider, "bedrock");
    assert!(bedrock_sonnet.supports_vision());
    assert!(bedrock_sonnet.supports_reasoning());
    assert!(bedrock_sonnet.supports_cache_persistence());

    let vertex_gemini = catalog
        .find_model("google-vertex", "gemini-2.5-pro")
        .expect("google-vertex alias resolves");
    assert_eq!(vertex_gemini.provider, "vertex");
    assert!(vertex_gemini.supports_audio());
    assert_eq!(
        vertex_gemini
            .pricing
            .expect("bundled pricing")
            .long_context_threshold,
        Some(200_000)
    );
    assert!(!vertex_gemini.small_fast);
}

#[test]
fn pricing_calculator_computes_exact_micro_usd_with_cache_and_long_context() {
    let sonnet = bundled_catalog()
        .find_model("anthropic", "claude-sonnet-4-6")
        .expect("claude-sonnet-4-6 bundled");

    // 100k input (40k cached, 60k uncached), 10k output, 20k cache write -> total prompt 120k (<= 200k threshold).
    // Uncached input: 60_000 * $3 / 1M = $0.18 = 180_000 micro-USD
    // Output: 10_000 * $15 / 1M = $0.15 = 150_000 micro-USD
    // Cache read: 40_000 * $0.30 / 1M = $0.012 = 12_000 micro-USD
    // Cache write: 20_000 * $3.75 / 1M = $0.075 = 75_000 micro-USD
    // Total: 417_000 micro-USD = $0.417000
    let usage = TokenUsage {
        input_tokens: 100_000,
        output_tokens: 10_000,
        cached_input_tokens: 40_000,
        reasoning_tokens: 2_000,
    };
    let sonnet_pricing = sonnet.pricing.expect("sonnet bundled pricing");
    let normal = PricingCalculator::calculate_with_cache_write(usage, 20_000, &sonnet_pricing)
        .expect("normal tier cost");
    assert!(!normal.long_context_applied);
    assert_eq!(normal.input_micro_usd, 180_000);
    assert_eq!(normal.output_micro_usd, 150_000);
    assert_eq!(normal.cache_read_micro_usd, 12_000);
    assert_eq!(normal.cache_write_micro_usd, 75_000);
    assert_eq!(normal.total_micro_usd, 417_000);
    assert_eq!(normal.format_usd(), "$0.417000");

    // Cross the 200k long-context threshold (250k input -> 2.0x multiplier!).
    let long_usage = TokenUsage {
        input_tokens: 250_000,
        output_tokens: 10_000,
        cached_input_tokens: 50_000,
        reasoning_tokens: 0,
    };
    let long_cost =
        PricingCalculator::calculate(long_usage, &sonnet_pricing).expect("long context cost");
    assert!(long_cost.long_context_applied);
    // Uncached 200k * $6 = 1_200_000; cached 50k * $0.60 = 30_000; output 10k * $30 = 300_000.
    assert_eq!(long_cost.input_micro_usd, 1_200_000);
    assert_eq!(long_cost.cache_read_micro_usd, 30_000);
    assert_eq!(long_cost.output_micro_usd, 300_000);
    assert_eq!(long_cost.total_micro_usd, 1_530_000);
    assert_eq!(long_cost.format_usd(), "$1.530000");

    // Checked accumulation and invalid negative/NaN pricing fail closed.
    let combined = normal.checked_add(long_cost).expect("checked add");
    assert_eq!(combined.total_micro_usd, 1_947_000);

    let invalid_pricing = ModelPricing::new(-1.0, 5.0, 0.0, 0.0);
    assert!(PricingCalculator::calculate(usage, &invalid_pricing).is_err());

    let nan_pricing = ModelPricing::new(f64::NAN, 5.0, 0.0, 0.0);
    assert!(PricingCalculator::calculate(usage, &nan_pricing).is_err());
}

#[test]
fn model_cache_db_enforces_ttl_and_auto_invalidates_on_fingerprint_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("models.db");

    let initial_models = bundled_catalog().models_for_provider("openai");
    let cache = ModelCacheDb::open_with_fingerprint(&db_path, DEFAULT_MODEL_CACHE_TTL_MS, "fp-v1")
        .expect("open cache v1");
    cache
        .put_provider_models("openai", &initial_models, 1_000_000, Some(60_000))
        .expect("put models");

    // Unexpired read hits cache.
    let hit = cache
        .get_provider_models("openai", 1_059_999)
        .expect("read unexpired")
        .expect("cache hit");
    assert_eq!(hit.len(), initial_models.len());
    assert_eq!(
        cache.list_cached_providers(1_059_999).expect("list"),
        vec!["openai".to_owned()]
    );

    // Expired read misses cleanly without returning stale data.
    assert!(
        cache
            .get_provider_models("openai", 1_060_000)
            .expect("read expired")
            .is_none()
    );
    drop(cache);

    // Reopening the same SQLite DB with a NEW bundled catalog SHA-256 fingerprint invalidates cache!
    let upgraded_cache =
        ModelCacheDb::open_with_fingerprint(&db_path, DEFAULT_MODEL_CACHE_TTL_MS, "fp-v2")
            .expect("open cache v2");
    assert!(
        upgraded_cache
            .get_provider_models("openai", 1_000_001)
            .expect("read after fingerprint change")
            .is_none(),
        "changing bundled catalog fingerprint must auto-invalidate cached provider rows"
    );
}

#[test]
fn an_older_build_neither_lists_nor_changes_the_cache_of_a_newer_one() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("models.db");
    let models = bundled_catalog().models_for_provider("openai");
    let open = |fingerprint| {
        ModelCacheDb::open_with_fingerprint(&db_path, DEFAULT_MODEL_CACHE_TTL_MS, fingerprint)
            .unwrap()
    };
    let older = open("fp-v1");
    let newer = open("fp-v2");

    older
        .put_provider_models("openai", &models, 1_000, None)
        .unwrap();
    assert_eq!(newer.get_provider_models("openai", 1_001).unwrap(), None);

    newer
        .put_provider_models("openai", &models, 1_000, None)
        .unwrap();
    assert_eq!(older.list_cached_providers(1_001).unwrap(), [] as [&str; 0]);
    assert_eq!(older.invalidate_provider("openai").unwrap(), 0);
    assert_eq!(older.prune_expired(u64::from(u32::MAX)).unwrap(), 0);
    assert_eq!(older.invalidate_all().unwrap(), 0);
    assert_eq!(newer.list_cached_providers(1_001).unwrap(), ["openai"]);
    assert_eq!(newer.invalidate_all().unwrap(), models.len());
}

/// SQLite does not wait for other connections when it switches a new database to WAL mode.
#[test]
fn a_new_cache_can_be_opened_many_times_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let start = Barrier::new(8);
    for round in 0..50 {
        let path = dir.path().join(format!("{round}.db"));
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    ModelCacheDb::open(&path, DEFAULT_MODEL_CACHE_TTL_MS).unwrap();
                });
            }
        });
    }
}

#[test]
fn a_model_whose_supported_parameters_lack_tools_cannot_use_tools() {
    let payload = serde_json::to_vec(&json!({
        "data": [
            { "id": "acme/no-tools", "supported_parameters": ["temperature"] },
            { "id": "acme/tools", "supported_parameters": ["tools"] },
            { "id": "acme/unknown" }
        ]
    }))
    .unwrap();
    let tool_use: Vec<bool> = parse_openai_models_response("openrouter", &payload)
        .unwrap()
        .iter()
        .map(|model| model.capabilities.tool_use)
        .collect();
    assert_eq!(tool_use, [false, true, true]);
}

#[test]
fn discovery_parsers_decode_all_official_provider_payload_formats() {
    // 1. OpenRouter `/v1/models` with per-token pricing and modalities.
    let openrouter_payload = serde_json::to_vec(&json!({
        "data": [{
            "id": "acme/super-coder-1",
            "name": "Acme Super Coder",
            "context_length": 262_144,
            "top_provider": { "max_completion_tokens": 32768 },
            "architecture": { "input_modalities": ["text", "image"] },
            "supported_parameters": ["tools", "reasoning"],
            "pricing": { "prompt": "0.0000015", "completion": "0.000006", "input_cache_read": "0.0000003" }
        }]
    }))
    .unwrap();
    let or_models = parse_openai_models_response("openrouter", &openrouter_payload).unwrap();
    assert_eq!(or_models.len(), 1);
    assert_eq!(or_models[0].id, "acme/super-coder-1");
    assert_eq!(or_models[0].context_window_tokens, 262_144);
    assert_eq!(or_models[0].max_output_tokens, 32_768);
    assert!(or_models[0].supports_vision());
    assert!(or_models[0].supports_reasoning());
    assert!(
        (or_models[0]
            .pricing
            .expect("openrouter pricing parsed")
            .input_usd_per_mtok
            - 1.5)
            .abs()
            < 1e-9
    );

    // 2. Anthropic `/v1/models` enriched from bundled catalog.
    let anthropic_payload = serde_json::to_vec(&json!({
        "data": [
            { "id": "claude-sonnet-4-6", "display_name": "Claude Sonnet 4.6" },
            { "id": "claude-future-5", "display_name": "Claude Future 5", "max_input_tokens": 500_000, "max_tokens": 64_000 }
        ]
    }))
    .unwrap();
    let ant_models = parse_anthropic_models_response(&anthropic_payload).unwrap();
    assert_eq!(ant_models.len(), 2);
    assert_eq!(ant_models[0].context_window_tokens, 1_000_000);
    assert_eq!(ant_models[1].context_window_tokens, 500_000);

    // 3. Google / Vertex models list (stripping prefixes & skipping embedding-only models).
    let google_payload = serde_json::to_vec(&json!({
        "models": [
            {
                "name": "models/gemini-2.5-pro",
                "displayName": "Gemini 2.5 Pro",
                "inputTokenLimit": 1_048_576,
                "outputTokenLimit": 65_536,
                "supportedGenerationMethods": ["generateContent", "countTokens"],
                "thinking": true
            },
            {
                "name": "models/text-embedding-004",
                "supportedGenerationMethods": ["embedContent"]
            }
        ]
    }))
    .unwrap();
    let google_models = parse_google_models_response("google", &google_payload).unwrap();
    assert_eq!(google_models.len(), 1);
    assert_eq!(google_models[0].id, "gemini-2.5-pro");
    assert!(google_models[0].supports_reasoning());

    // 4. Ollama `/api/tags`.
    let ollama_payload = serde_json::to_vec(&json!({
        "models": [
            { "name": "qwen3:32b", "details": { "parameter_size": "32B" } },
            { "name": "llava-vision:13b", "details": { "parameter_size": "13B" } }
        ]
    }))
    .unwrap();
    let ollama_models = parse_ollama_tags_response(&ollama_payload).unwrap();
    assert_eq!(ollama_models.len(), 2);
    assert!(
        ollama_models[0]
            .pricing
            .expect("ollama local models have explicit free pricing")
            .is_zero_cost()
    );
    assert!(ollama_models[1].supports_vision());

    // 5. AWS Bedrock foundation models + unified dispatcher.
    let bedrock_payload = serde_json::to_vec(&json!({
        "modelSummaries": [{
            "modelId": "anthropic.claude-sonnet-4-6-v1",
            "modelName": "Claude Sonnet 4.6",
            "inputModalities": ["TEXT", "IMAGE"]
        }]
    }))
    .unwrap();
    let bedrock_models = parse_bedrock_models_response(&bedrock_payload).unwrap();
    assert_eq!(bedrock_models.len(), 1);
    assert!(bedrock_models[0].supports_vision());

    let dispatched = parse_provider_discovery_response("amazon-bedrock", &bedrock_payload).unwrap();
    assert_eq!(dispatched[0].provider, "bedrock");
}

#[test]
fn role_resolver_handles_all_sixteen_roles_fuzzy_openrouter_and_policy_attenuation() {
    let mut global = ModelRoutingPolicy::default();
    global.provider_order = vec![
        "anthropic".to_owned(),
        "openai".to_owned(),
        "openrouter".to_owned(),
    ];
    global.role_bindings.insert(
        ModelRole::Custom(ModelRoleSlug::new("security_audit").unwrap()),
        "anthropic/claude-opus-4-6:max".to_owned(),
    );

    let resolver = ModelRoleResolver::from_bundled(global);

    // Every single one of the 15 built-in roles + Custom (16 total) resolves cleanly!
    for role in ModelRole::BUILTIN_ROLES {
        let selection = resolver
            .resolve(&format!("@{role}"))
            .unwrap_or_else(|err| panic!("failed to resolve built-in role @{role}: {err}"));
        assert_eq!(selection.resolved_role.as_ref(), Some(role));
    }
    let custom_resolved = resolver.resolve("@security_audit").unwrap();
    assert_eq!(custom_resolved.model.id, "claude-opus-4-6");
    assert_eq!(custom_resolved.thinking_effort.as_deref(), Some("max"));
    assert_eq!(custom_resolved.match_kind, ModelMatchKind::RoleBinding);

    // Vision role must always choose a vision-capable model.
    let vision = resolver.resolve("@vision").unwrap();
    assert!(vision.model.supports_vision());

    // Legacy `pi/smol` and `*` shorthand work too.
    assert_eq!(
        resolver.resolve("pi/smol").unwrap().resolved_role,
        Some(ModelRole::Smol)
    );
    assert_eq!(
        resolver.resolve("*").unwrap().resolved_role,
        Some(ModelRole::Default)
    );

    // OpenRouter `:nitro`, `:free`, and `@upstream` routing suffixes preserve base metadata!
    let or_nitro = resolver
        .resolve("openrouter/anthropic/claude-sonnet-4-6:nitro:high@anthropic")
        .unwrap();
    assert_eq!(or_nitro.model.provider, "openrouter");
    assert_eq!(or_nitro.model.id, "anthropic/claude-sonnet-4-6:nitro");
    assert_eq!(or_nitro.route_suffix.as_deref(), Some("nitro"));
    assert_eq!(or_nitro.upstream_pin.as_deref(), Some("anthropic"));
    assert_eq!(or_nitro.thinking_effort.as_deref(), Some("high"));

    let or_free = resolver
        .resolve("openrouter/deepseek/deepseek-r1:free")
        .unwrap();
    assert_eq!(or_free.model.id, "deepseek/deepseek-r1:free");
    assert_eq!(or_free.route_suffix.as_deref(), Some("free"));

    // Fuzzy model-ID matching finds `claude-sonnet-4-6` from subsequence `clsn46`.
    let fuzzy = resolver.resolve("clsn46").unwrap();
    assert_eq!(fuzzy.model.id, "claude-sonnet-4-6");
    assert_eq!(fuzzy.match_kind, ModelMatchKind::Fuzzy);

    // Role cycle detection fails closed!
    let mut cyclic_policy = ModelRoutingPolicy::default();
    cyclic_policy
        .role_bindings
        .insert(ModelRole::Plan, "@slow".to_owned());
    cyclic_policy
        .role_bindings
        .insert(ModelRole::Slow, "@plan".to_owned());
    let cyclic_resolver = ModelRoleResolver::from_bundled(cyclic_policy);
    assert!(matches!(
        cyclic_resolver.resolve("@plan"),
        Err(CatalogError::RoleCycle(_))
    ));

    // Security invariant: merging project policy NEVER weakens global restrictions!
    let mut global_strict = ModelRoutingPolicy::default();
    global_strict.enabled_models = vec!["anthropic/*".to_owned(), "openai/gpt-5.4*".to_owned()];
    global_strict.disabled_providers = BTreeSet::from(["xai".to_owned()]);
    global_strict.provider_order = vec!["anthropic".to_owned(), "openai".to_owned()];
    global_strict.cycle_order = vec![ModelRole::Default, ModelRole::Plan];

    let mut project_attempt_widen = ModelRoutingPolicy::default();
    // Project tries to allow xai/* and openai/gpt-4o (outside global allowlist!) + keep anthropic/claude-sonnet-4-6.
    project_attempt_widen.enabled_models = vec![
        "xai/*".to_owned(),
        "openai/gpt-4o".to_owned(),
        "anthropic/claude-sonnet-4-6".to_owned(),
    ];
    // Project has only openai in disabled_providers (cannot re-enable globally disabled xai!).
    project_attempt_widen.disabled_providers = BTreeSet::from(["openai".to_owned()]);
    project_attempt_widen.provider_order = vec!["xai".to_owned(), "anthropic".to_owned()];
    project_attempt_widen.cycle_order = vec![ModelRole::Default, ModelRole::Smol];
    project_attempt_widen.role_bindings =
        BTreeMap::from([(ModelRole::Default, "xai/grok-4".to_owned())]);

    let merged_resolver =
        ModelRoleResolver::from_bundled(global_strict).with_project_policy(&project_attempt_widen);

    // Globally disabled `xai` stays denied even when project tries to bind `@default` to it.
    assert!(matches!(
        merged_resolver.resolve("@default"),
        Err(CatalogError::PolicyDenied(_))
    ));
    // Project-disabled `openai` is also denied (union of disabled_providers).
    assert!(matches!(
        merged_resolver.resolve("openai/gpt-5.4"),
        Err(CatalogError::PolicyDenied(_))
    ));
    // `anthropic/claude-opus-4-6` was in global allowlist, NOT in project allowlist -> denied (intersection).
    assert!(matches!(
        merged_resolver.resolve("anthropic/claude-opus-4-6"),
        Err(CatalogError::PolicyDenied(_))
    ));
    // `anthropic/claude-sonnet-4-6` is in BOTH allowlists and not disabled -> allowed!
    let allowed = merged_resolver
        .resolve("anthropic/claude-sonnet-4-6")
        .unwrap();
    assert_eq!(allowed.model.id, "claude-sonnet-4-6");
}

#[test]
fn provider_qualified_allowlist_cannot_be_bypassed_by_openrouter_nested_model_ids() {
    let mut global = ModelRoutingPolicy::default();
    global.enabled_models = vec!["anthropic/*".to_owned(), "openai/gpt-5.4".to_owned()];
    let resolver = ModelRoleResolver::from_bundled(global.clone());

    // Direct provider models are permitted.
    assert_eq!(
        resolver
            .resolve("anthropic/claude-sonnet-4-6")
            .unwrap()
            .model
            .provider,
        "anthropic"
    );
    assert_eq!(
        resolver.resolve("openai/gpt-5.4").unwrap().model.provider,
        "openai"
    );

    // OpenRouter models with nested `anthropic/...` or `openai/...` IDs MUST be denied!
    assert!(
        resolver
            .allowed_models()
            .iter()
            .all(|model| model.provider != "openrouter")
    );
    assert!(matches!(
        resolver.resolve("openrouter/anthropic/claude-sonnet-4-6"),
        Err(CatalogError::PolicyDenied(_))
    ));
    assert!(matches!(
        resolver.resolve("openrouter/openai/gpt-5.4"),
        Err(CatalogError::PolicyDenied(_))
    ));
    assert!(matches!(
        resolver.resolve("anthropic/claude-sonnet-4-6:nitro"),
        Err(CatalogError::PolicyDenied(_))
    ));

    // Even if a project policy tries to explicitly allow OpenRouter, global allowlist blocks it.
    let mut project_try_openrouter = ModelRoutingPolicy::default();
    project_try_openrouter.enabled_models =
        vec!["openrouter/anthropic/claude-sonnet-4-6".to_owned()];
    let merged =
        ModelRoleResolver::from_bundled(global).with_project_policy(&project_try_openrouter);
    assert_eq!(merged.allowed_models().len(), 0);
    assert!(matches!(
        merged.resolve("openrouter/anthropic/claude-sonnet-4-6"),
        Err(CatalogError::PolicyDenied(_))
    ));

    // Explicitly allowing `openrouter/anthropic/*` permits OpenRouter Anthropic routes cleanly.
    let mut explicit_or_policy = ModelRoutingPolicy::default();
    explicit_or_policy.enabled_models = vec!["openrouter/anthropic/*".to_owned()];
    let explicit_or = ModelRoleResolver::from_bundled(explicit_or_policy);
    let selected = explicit_or
        .resolve("openrouter/anthropic/claude-sonnet-4-6:nitro")
        .unwrap();
    assert_eq!(selected.model.provider, "openrouter");
    assert_eq!(selected.model.id, "anthropic/claude-sonnet-4-6:nitro");
}

#[test]
fn unprefixed_openrouter_suffix_and_single_provider_substring_resolve_cleanly() {
    // Both direct `anthropic` and `openrouter` are allowed: unprefixed `:nitro` and `@upstream`
    // MUST route to OpenRouter instead of failing with InvalidArgument on direct `anthropic`.
    let resolver = ModelRoleResolver::from_bundled(ModelRoutingPolicy::default());
    let unprefixed_nitro = resolver
        .resolve("anthropic/claude-sonnet-4-6:nitro")
        .unwrap();
    assert_eq!(unprefixed_nitro.model.provider, "openrouter");
    assert_eq!(
        unprefixed_nitro.model.id,
        "anthropic/claude-sonnet-4-6:nitro"
    );
    assert_eq!(unprefixed_nitro.route_suffix.as_deref(), Some("nitro"));
    assert_eq!(
        unprefixed_nitro.match_kind,
        ModelMatchKind::OpenRouterRouteVariant
    );

    let unprefixed_pin = resolver
        .resolve("anthropic/claude-sonnet-4-6@anthropic")
        .unwrap();
    assert_eq!(unprefixed_pin.model.provider, "openrouter");
    assert_eq!(unprefixed_pin.upstream_pin.as_deref(), Some("anthropic"));
    assert_eq!(
        unprefixed_pin.match_kind,
        ModelMatchKind::OpenRouterRouteVariant
    );

    // Single-provider allowlist: `provider/substring` MUST strip `provider/` and match `substring`.
    let mut single_provider_policy = ModelRoutingPolicy::default();
    single_provider_policy.enabled_models = vec!["anthropic/*".to_owned()];
    let single_provider_resolver = ModelRoleResolver::from_bundled(single_provider_policy);
    let sub = single_provider_resolver
        .resolve("anthropic/sonnet-4")
        .unwrap();
    assert_eq!(sub.model.provider, "anthropic");
    assert_eq!(sub.model.id, "claude-sonnet-4-6");
    assert_eq!(sub.match_kind, ModelMatchKind::Substring);
}

#[test]
fn discovery_parsers_clear_text_capability_for_image_or_audio_only_models() {
    let payload = serde_json::to_vec(&json!({
        "data": [
            {
                "id": "acme/image-only-1",
                "architecture": { "input_modalities": ["image"] }
            },
            {
                "id": "acme/audio-only-1",
                "architecture": { "input_modalities": ["audio"] }
            },
            {
                "id": "acme/text-and-image-1",
                "architecture": { "input_modalities": ["text", "image"] }
            }
        ]
    }))
    .unwrap();

    let models = parse_openai_models_response("openrouter", &payload).unwrap();
    assert_eq!(models.len(), 3);
    assert!(!models[0].capabilities.text);
    assert!(models[0].capabilities.vision);
    assert!(!models[1].capabilities.text);
    assert!(models[1].capabilities.audio);
    assert!(models[2].capabilities.text);
    assert!(models[2].capabilities.vision);
}

#[test]
fn role_resolver_parses_vertex_revisions_with_effort_aliases_and_bare_ids() {
    let resolver = ModelRoleResolver::from_bundled(ModelRoutingPolicy::default());

    let vertex_effort = resolver
        .resolve("vertex/claude-sonnet-4-6@default:high")
        .expect("vertex @default with :high effort must resolve");
    assert_eq!(vertex_effort.model.provider, "vertex");
    assert_eq!(vertex_effort.model.id, "claude-sonnet-4-6@default");
    assert_eq!(vertex_effort.thinking_effort.as_deref(), Some("high"));
    assert_eq!(vertex_effort.upstream_pin, None);
    assert_eq!(vertex_effort.match_kind, ModelMatchKind::ExactProviderId);

    for (selector, expected_id, expected_effort) in [
        (
            "vertex-ai/claude-sonnet-4-6@default",
            "claude-sonnet-4-6@default",
            Some("high"),
        ),
        (
            "vertexai/claude-opus-4-6@default:max",
            "claude-opus-4-6@default",
            Some("max"),
        ),
        (
            "google-vertex/claude-sonnet-4-6@default:low",
            "claude-sonnet-4-6@default",
            Some("low"),
        ),
        (
            "claude-sonnet-4-6@default",
            "claude-sonnet-4-6@default",
            Some("high"),
        ),
        (
            "claude-sonnet-4-6@default:medium",
            "claude-sonnet-4-6@default",
            Some("medium"),
        ),
    ] {
        let selection = resolver
            .resolve(selector)
            .unwrap_or_else(|err| panic!("selector `{selector}` must resolve: {err}"));
        assert_eq!(selection.model.provider, "vertex", "{selector}");
        assert_eq!(selection.model.id, expected_id, "{selector}");
        assert_eq!(
            selection.thinking_effort.as_deref(),
            expected_effort,
            "{selector}"
        );
        assert_eq!(selection.upstream_pin, None, "{selector}");
    }

    let dated_alias = parse_model_selector("vertex-ai/claude-sonnet-4-6@20251001:high")
        .expect("dated Vertex revision with alias and effort parses");
    assert_eq!(dated_alias.provider.as_deref(), Some("vertex"));
    assert_eq!(dated_alias.model_query, "claude-sonnet-4-6@20251001");
    assert_eq!(dated_alias.thinking_effort.as_deref(), Some("high"));
    assert_eq!(dated_alias.upstream_pin, None);

    let dated_bare = parse_model_selector("claude-sonnet-4-6@20251001:low")
        .expect("bare dated Vertex revision with effort parses");
    assert_eq!(dated_bare.provider, None);
    assert_eq!(dated_bare.model_query, "claude-sonnet-4-6@20251001");
    assert_eq!(dated_bare.thinking_effort.as_deref(), Some("low"));
    assert_eq!(dated_bare.upstream_pin, None);

    // Invalid suffix after `@default:` still fails closed.
    assert!(parse_model_selector("vertex/claude-sonnet-4-6@default:bogus").is_err());
}

#[test]
fn model_cache_db_handles_concurrent_wal_opens_without_spurious_busy_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("models.db");
    let models = bundled_catalog().models_for_provider("openai");

    let handles: Vec<_> = (0..6)
        .map(|worker_idx| {
            let path = db_path.clone();
            let batch = models.clone();
            thread::spawn(move || {
                let cache = ModelCacheDb::open_with_fingerprint(&path, 60_000, "fp-concurrent")
                    .unwrap_or_else(|err| panic!("worker {worker_idx} open failed: {err}"));
                cache
                    .put_provider_models("openai", &batch, 1_000_000 + worker_idx, None)
                    .unwrap_or_else(|err| panic!("worker {worker_idx} put failed: {err}"));
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("worker thread panicked");
    }

    let final_cache = ModelCacheDb::open_with_fingerprint(&db_path, 60_000, "fp-concurrent")
        .expect("reopen cache");
    assert!(
        final_cache
            .get_provider_models("openai", 1_000_010)
            .expect("read cache")
            .is_some()
    );
}

#[cfg(unix)]
#[test]
fn model_cache_db_rejects_sidecar_symlinks_non_regular_files_and_hardens_sidecar_modes() {
    use std::{
        os::unix::fs::{MetadataExt, symlink},
        path::PathBuf,
    };

    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Symlinked `-wal`, `-shm`, and `-journal` sidecars must be refused without clobbering
    //    their symlink target.
    for suffix in ["-wal", "-shm", "-journal"] {
        let case_dir = dir.path().join(format!("sidecar{suffix}"));
        std::fs::create_dir(&case_dir).expect("mkdir case");
        let victim = dir.path().join(format!("victim{suffix}.txt"));
        std::fs::write(&victim, b"DO-NOT-CLOBBER").expect("write victim");
        let db_path = case_dir.join("models.db");
        let sidecar = case_dir.join(format!("models.db{suffix}"));
        symlink(&victim, &sidecar).expect("symlink sidecar");

        let err = ModelCacheDb::open(&db_path, 60_000)
            .expect_err("symlinked SQLite sidecar must fail closed");
        assert!(
            matches!(err, CatalogError::InvalidArgument(_)),
            "unexpected error for {suffix}: {err}"
        );
        assert_eq!(
            std::fs::read(&victim).expect("read victim"),
            b"DO-NOT-CLOBBER",
            "symlink target must remain untouched"
        );
    }

    // 2. Non-regular DB path (directory) and non-regular `-wal` sidecar (directory) must fail closed.
    let dir_as_db = dir.path().join("dir_as_db");
    std::fs::create_dir(&dir_as_db).expect("mkdir dir_as_db");
    assert!(ModelCacheDb::open(&dir_as_db, 60_000).is_err());

    let bad_wal_dir = dir.path().join("nonregular_wal");
    std::fs::create_dir(&bad_wal_dir).expect("mkdir bad_wal_dir");
    std::fs::create_dir(bad_wal_dir.join("models.db-wal")).expect("mkdir wal dir");
    assert!(ModelCacheDb::open(bad_wal_dir.join("models.db"), 60_000).is_err());

    // 3. Symlinked parent directory (including trailing-slash, `/.`, and nested existing/new
    //    subdirectories under a symlinked ancestor) must fail closed.
    let real_parent = dir.path().join("real_parent");
    std::fs::create_dir(&real_parent).expect("mkdir real_parent");
    let existing_sub = real_parent.join("existing_sub");
    std::fs::create_dir(&existing_sub).expect("mkdir existing_sub");
    let link_parent = dir.path().join("link_parent");
    symlink(&real_parent, &link_parent).expect("symlink parent");
    assert!(ModelCacheDb::open(link_parent.join("models.db"), 60_000).is_err());
    assert!(
        ModelCacheDb::open(
            PathBuf::from(format!("{}/./models.db", link_parent.display())),
            60_000
        )
        .is_err()
    );
    assert!(
        ModelCacheDb::open(PathBuf::from(format!("{}/", link_parent.display())), 60_000).is_err()
    );
    assert!(
        ModelCacheDb::open(link_parent.join("existing_sub/models.db"), 60_000).is_err(),
        "existing subdirectory under symlinked ancestor must fail closed"
    );
    assert!(
        ModelCacheDb::open(link_parent.join("new_sub/models.db"), 60_000).is_err(),
        "new subdirectory under symlinked ancestor must fail closed"
    );
    assert!(
        ModelCacheDb::open(link_parent.join("existing_sub/new_sub/models.db"), 60_000).is_err(),
        "new subdirectory beneath existing subdirectory under symlinked ancestor must fail closed"
    );
    assert!(
        !existing_sub.join("models.db").exists() && !real_parent.join("new_sub").exists(),
        "symlink target must remain untouched"
    );

    // 4. Valid open hardens `models.db` and any existing `-wal`/`-shm` sidecars to `0600`.
    let good_dir = dir.path().join("good_cache");
    std::fs::create_dir(&good_dir).expect("mkdir good_cache");
    let good_db = good_dir.join("models.db");
    let cache = ModelCacheDb::open(&good_db, 60_000).expect("open valid cache");
    assert_eq!(
        std::fs::symlink_metadata(&good_db).unwrap().mode() & 0o777,
        0o600
    );
    for suffix in ["-wal", "-shm"] {
        let sidecar = good_dir.join(format!("models.db{suffix}"));
        if sidecar.exists() {
            assert_eq!(
                std::fs::symlink_metadata(&sidecar).unwrap().mode() & 0o777,
                0o600,
                "sidecar {suffix} must be restricted to 0600"
            );
        }
    }
    drop(cache);
}

#[test]
fn openai_discovery_filters_non_chat_models_and_unknown_pricing_sorts_last_without_matching_gemini()
{
    let payload = serde_json::to_vec(&json!({
        "data": [
            { "id": "gpt-4o-mini-transcribe" },
            { "id": "gpt-4o-mini-tts" },
            { "id": "whisper-1" },
            { "id": "tts-1-hd" },
            { "id": "dall-e-3" },
            { "id": "gpt-image-1" },
            { "id": "text-embedding-3-small" },
            { "id": "omni-moderation-latest" },
            { "id": "gpt-4o-realtime-preview" },
            { "id": "gpt-5.4-nano" },
            { "id": "gpt-9-unpriced-mini" }
        ]
    }))
    .unwrap();

    let discovered = parse_openai_models_response("openai", &payload).unwrap();
    let ids: Vec<&str> = discovered.iter().map(|model| model.id.as_str()).collect();
    assert_eq!(ids, vec!["gpt-5.4-nano", "gpt-9-unpriced-mini"]);
    assert!(discovered[0].pricing.is_some());
    assert!(discovered[1].pricing.is_none());
    assert_eq!(
        discovered[1]
            .calculate_cost(TokenUsage {
                input_tokens: 1_000,
                output_tokens: 500,
                cached_input_tokens: 0,
                reasoning_tokens: 0,
            })
            .unwrap(),
        None
    );

    // `@smol` / `@commit` / `@title` / `@summary` MUST pick priced `gpt-5.4-nano`, never an
    // unpriced discovered mini model or a filtered audio/transcribe endpoint!
    let mut pool = discovered;
    let google_pro = bundled_catalog()
        .find_model("google", "gemini-2.5-pro")
        .unwrap()
        .clone();
    let google_flash = bundled_catalog()
        .find_model("google", "gemini-2.5-flash")
        .unwrap()
        .clone();
    pool.push(google_pro.clone());
    pool.push(google_flash.clone());

    let openai_resolver = ModelRoleResolver::new(pool.clone(), ModelRoutingPolicy::default());
    for role in ["@smol", "@commit", "@title", "@summary"] {
        let picked = openai_resolver.resolve(role).unwrap();
        assert_eq!(
            picked.model.id, "gpt-5.4-nano",
            "role {role} must prefer known-price small model over unpriced discovered model"
        );
    }

    // `gemini-2.5-pro` must NOT match as a small/fast model just because "gemini" contains "mini".
    let google_only = ModelRoleResolver::new(
        vec![google_pro, google_flash],
        ModelRoutingPolicy::default(),
    );
    let google_smol = google_only.resolve("@smol").unwrap();
    assert_eq!(google_smol.model.id, "gemini-2.5-flash");

    // Even when `gemini-2.5-pro` is artificially cheaper than a true small/fast model, the
    // explicit `small_fast` catalog flag keeps `gemini-2.5-pro` out of small-model preference.
    let mut cheap_pro = bundled_catalog()
        .find_model("google", "gemini-2.5-pro")
        .unwrap()
        .clone();
    cheap_pro.pricing = Some(ModelPricing::new(0.01, 0.01, 0.0, 0.0));
    let expensive_haiku = bundled_catalog()
        .find_model("anthropic", "claude-haiku-4-5")
        .unwrap()
        .clone();
    let pro_vs_haiku = ModelRoleResolver::new(
        vec![cheap_pro, expensive_haiku],
        ModelRoutingPolicy::default(),
    );
    assert_eq!(
        pro_vs_haiku.resolve("@smol").unwrap().model.id,
        "claude-haiku-4-5"
    );
}

/// The only model that is found in a response with just `model`.
fn discover_one(provider: &str, model: &serde_json::Value) -> CatalogModel {
    let payload = serde_json::to_vec(&json!({ "data": [model] })).unwrap();
    parse_openai_models_response(provider, &payload)
        .unwrap()
        .remove(0)
}

#[test]
fn live_prices_keep_the_long_context_tier_of_the_catalog() {
    let discovered = discover_one(
        "openrouter",
        &json!({
            "id": "anthropic/claude-sonnet-4-6",
            "pricing": { "prompt": "0.000004", "completion": "0.000016" }
        }),
    );
    let pricing = discovered.pricing.unwrap();
    assert!((pricing.input_usd_per_mtok - 4.0).abs() < 1e-9);
    assert!((pricing.cache_read_usd_per_mtok - 0.3).abs() < 1e-9);
    assert_eq!(pricing.long_context_threshold, Some(200_000));
    assert_eq!(pricing.long_context_multiplier, Some(2.0));
}

#[test]
fn bedrock_models_that_do_not_write_text_are_left_out() {
    let payload = serde_json::to_vec(&json!({
        "modelSummaries": [
            { "modelId": "acme.embed", "inputModalities": ["TEXT"], "outputModalities": ["EMBEDDING"] },
            { "modelId": "acme.chat", "inputModalities": ["TEXT"], "outputModalities": ["TEXT"] },
            { "modelId": "acme.unknown" }
        ]
    }))
    .unwrap();
    let models = parse_bedrock_models_response(&payload).unwrap();
    let ids: Vec<&str> = models.iter().map(|model| model.id.as_str()).collect();
    assert_eq!(ids, ["acme.chat", "acme.unknown"]);
}

#[test]
fn a_discovered_model_gets_no_prices_of_another_model() {
    // Shorthands of the catalog for `gpt-5.4` and `gpt-5.4-mini`, but models of their own upstream.
    for id in ["gpt-5", "gpt-5-mini"] {
        let discovered = discover_one("openai", &json!({ "id": id }));
        assert_eq!(discovered.display_name, id);
        assert_eq!(discovered.pricing, None, "{id}");
    }

    // Other spellings of the ID still get their record.
    for (provider, id) in [
        ("openai", "gpt-4.1-2025-04-14"),
        ("openrouter", "anthropic/claude-sonnet-4.6"),
        ("github-copilot", "claude-sonnet-4.6"),
    ] {
        let discovered = discover_one(provider, &json!({ "id": id }));
        assert_eq!(discovered.id, id);
        assert!(discovered.pricing.is_some(), "{provider}/{id}");
    }
    let vertex = parse_google_models_response(
        "vertex",
        br#"{"publisherModels":[{"name":"publishers/anthropic/models/claude-sonnet-4-6"}]}"#,
    )
    .unwrap();
    assert!(vertex[0].pricing.is_some());
}

#[test]
fn a_list_of_modalities_replaces_those_of_the_catalog() {
    let id = "google/gemini-2.5-pro";
    let unlisted = discover_one("openrouter", &json!({ "id": id }));
    assert!(unlisted.supports_vision() && unlisted.supports_audio());

    let text_only = discover_one(
        "openrouter",
        &json!({ "id": id, "architecture": { "input_modalities": ["text"] } }),
    );
    assert!(text_only.capabilities.text);
    assert!(!text_only.supports_vision() && !text_only.supports_audio());
}

#[test]
fn vertex_revisions_work_with_an_effort_and_every_provider_spelling() {
    let resolver = ModelRoleResolver::from_bundled(ModelRoutingPolicy::default());
    for provider in ["vertex", "google-vertex", "vertex-ai", "vertexai"] {
        let plain = resolver
            .resolve(&format!("{provider}/claude-sonnet-4-6@default"))
            .unwrap();
        assert_eq!(
            plain.model.qualified_id(),
            "vertex/claude-sonnet-4-6@default"
        );
        assert_eq!(plain.upstream_pin, None);

        let with_effort = resolver
            .resolve(&format!("{provider}/claude-sonnet-4-6@default:high"))
            .unwrap();
        assert_eq!(with_effort.model.id, "claude-sonnet-4-6@default");
        assert_eq!(with_effort.thinking_effort.as_deref(), Some("high"));
    }
}

#[test]
fn a_listed_openrouter_route_is_used_as_it_is() {
    let paid = discover_one(
        "openrouter",
        &json!({ "id": "acme/chat", "pricing": { "prompt": "0.000001", "completion": "0.000002" } }),
    );
    let free = discover_one(
        "openrouter",
        &json!({ "id": "acme/chat:free", "pricing": { "prompt": "0", "completion": "0" } }),
    );

    for models in [vec![free.clone()], vec![paid, free]] {
        let resolver = ModelRoleResolver::new(models, ModelRoutingPolicy::default());
        for selector in ["openrouter/acme/chat:free", "chat:free"] {
            let selected = resolver.resolve(selector).unwrap();
            assert_eq!(selected.model.id, "acme/chat:free", "{selector}");
        }
        let selected = resolver.resolve("openrouter/acme/chat:free").unwrap();
        assert!(selected.model.pricing.unwrap().is_zero_cost());
        assert_eq!(selected.route_suffix.as_deref(), Some("free"));
    }
}

#[test]
fn a_denied_model_is_denied_in_every_spelling_of_its_revision() {
    let mut policy = ModelRoutingPolicy::default();
    policy.enabled_models = vec!["openai/gpt-4.1-mini".to_owned()];
    let resolver = ModelRoleResolver::from_bundled(policy);
    for selector in ["openai/gpt-4.1", "openai/gpt-4-1", "gpt-4.1", "gpt-4-1"] {
        let outcome = resolver.resolve(selector);
        assert!(
            matches!(outcome, Err(CatalogError::PolicyDenied(_))),
            "{selector}: {outcome:?}"
        );
    }
    // Azure has a denied model with the same ID.
    let allowed = resolver.resolve("gpt-4-1-mini").unwrap();
    assert_eq!(allowed.model.qualified_id(), "openai/gpt-4.1-mini");
}

#[test]
fn an_allowlist_can_name_a_single_openrouter_route() {
    let route = "openrouter/deepseek/deepseek-r1:free";
    let mut only_route = ModelRoutingPolicy::default();
    only_route.enabled_models = vec![route.to_owned()];
    let mut base_model = ModelRoutingPolicy::default();
    base_model.enabled_models = vec!["openrouter/deepseek/deepseek-r1".to_owned()];

    for policy in [only_route.clone(), base_model.merge_project(&only_route)] {
        let resolver = ModelRoleResolver::from_bundled(policy);
        let selected = resolver.resolve(route).unwrap();
        assert_eq!(selected.model.id, "deepseek/deepseek-r1:free");
        for denied in [
            "openrouter/deepseek/deepseek-r1",
            "openrouter/deepseek/deepseek-r1:nitro",
        ] {
            let outcome = resolver.resolve(denied);
            assert!(
                matches!(outcome, Err(CatalogError::PolicyDenied(_))),
                "{denied}: {outcome:?}"
            );
        }
    }

    let mut other = ModelRoutingPolicy::default();
    other.enabled_models = vec!["openrouter/anthropic/*".to_owned()];
    let refused = ModelRoleResolver::from_bundled(other.merge_project(&only_route)).resolve(route);
    assert!(matches!(refused, Err(CatalogError::PolicyDenied(_))));
}
