//! Curated built-in OpenAI-compatible provider endpoint and model presets.
//!
//! Covers hosted inference clouds (`deepseek`, `groq`, `fireworks`, `mistral`, `together`,
//! `moonshot`, `minimax`) and local inference servers (`lmstudio`, `vllm`, `sglang`).

use oms_provider_openai::{ChatCompletionsCompat, OpenAiApiKind};

use crate::{
    bundled::{CatalogModel, ModelCapabilities, normalize_provider_id},
    pricing::ModelPricing,
};

/// Canonical provider IDs shipped with built-in OpenAI-compatible endpoint/model presets.
pub const OPENAI_COMPAT_PRESET_PROVIDERS: &[&str] = &[
    "deepseek",
    "groq",
    "fireworks",
    "mistral",
    "together",
    "moonshot",
    "minimax",
    "lmstudio",
    "vllm",
    "sglang",
];

/// Curated OpenAI-compatible provider preset bundling default endpoint, auth env var,
/// chat-completions compatibility flags, and curated default models.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenAiCompatProviderPreset {
    pub provider_id: &'static str,
    pub display_name: &'static str,
    pub base_url: &'static str,
    pub api_kind: OpenAiApiKind,
    pub env_api_key: &'static str,
    pub requires_api_key: bool,
    pub compat: ChatCompletionsCompat,
    pub default_models: Vec<CatalogModel>,
}

/// Return all 10 built-in curated OpenAI-compatible provider presets in canonical order.
pub fn builtin_openai_compat_presets() -> Vec<OpenAiCompatProviderPreset> {
    vec![
        deepseek_preset(),
        groq_preset(),
        fireworks_preset(),
        mistral_preset(),
        together_preset(),
        moonshot_preset(),
        minimax_preset(),
        lmstudio_preset(),
        vllm_preset(),
        sglang_preset(),
    ]
}

/// Look up a built-in OpenAI-compatible provider preset by canonical ID or alias.
pub fn find_openai_compat_preset(provider_id: &str) -> Option<OpenAiCompatProviderPreset> {
    let canonical = normalize_provider_id(provider_id);
    builtin_openai_compat_presets()
        .into_iter()
        .find(|preset| preset.provider_id == canonical)
}

#[derive(Clone, Copy)]
struct PresetModelSpec<'a> {
    provider: &'a str,
    id: &'a str,
    display_name: &'a str,
    context_window_tokens: u64,
    max_output_tokens: u64,
    reasoning: bool,
    efforts: &'a [&'a str],
    default_effort: Option<&'a str>,
}

fn make_preset_model(spec: PresetModelSpec<'_>) -> CatalogModel {
    CatalogModel {
        provider: spec.provider.to_owned(),
        id: spec.id.to_owned(),
        aliases: Vec::new(),
        display_name: spec.display_name.to_owned(),
        context_window_tokens: spec.context_window_tokens,
        max_output_tokens: spec.max_output_tokens,
        capabilities: ModelCapabilities {
            text: true,
            vision: false,
            audio: false,
            reasoning: spec.reasoning,
            tool_use: true,
            cache_persistence: false,
        },
        thinking_efforts: spec
            .efforts
            .iter()
            .map(|effort| (*effort).to_owned())
            .collect(),
        default_thinking_effort: spec.default_effort.map(str::to_owned),
        pricing: ModelPricing::default(),
        route_suffix: None,
        upstream_pin: None,
    }
}

fn deepseek_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    compat = compat.with_supports_reasoning_effort(true);
    OpenAiCompatProviderPreset {
        provider_id: "deepseek",
        display_name: "DeepSeek",
        base_url: "https://api.deepseek.com/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "DEEPSEEK_API_KEY",
        requires_api_key: true,
        compat,
        default_models: vec![
            make_preset_model(PresetModelSpec {
                provider: "deepseek",
                id: "deepseek-flash",
                display_name: "DeepSeek V4.1 Flash",
                context_window_tokens: 1_000_000,
                max_output_tokens: 384_000,
                reasoning: true,
                efforts: &["off", "low", "high", "max"],
                default_effort: Some("high"),
            }),
            make_preset_model(PresetModelSpec {
                provider: "deepseek",
                id: "deepseek-v4-pro",
                display_name: "DeepSeek V4 Pro",
                context_window_tokens: 1_000_000,
                max_output_tokens: 384_000,
                reasoning: true,
                efforts: &["low", "high", "max"],
                default_effort: Some("high"),
            }),
        ],
    }
}

fn groq_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    compat = compat.with_supports_reasoning_effort(true);
    OpenAiCompatProviderPreset {
        provider_id: "groq",
        display_name: "Groq",
        base_url: "https://api.groq.com/openai/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "GROQ_API_KEY",
        requires_api_key: true,
        compat,
        default_models: vec![
            make_preset_model(PresetModelSpec {
                provider: "groq",
                id: "openai/gpt-oss-120b",
                display_name: "GPT-OSS 120B (Groq)",
                context_window_tokens: 131_072,
                max_output_tokens: 65_536,
                reasoning: true,
                efforts: &["low", "medium", "high"],
                default_effort: Some("medium"),
            }),
            make_preset_model(PresetModelSpec {
                provider: "groq",
                id: "llama-3.1-8b-instant",
                display_name: "Llama 3.1 8B Instant (Groq)",
                context_window_tokens: 131_072,
                max_output_tokens: 131_072,
                reasoning: false,
                efforts: &[],
                default_effort: None,
            }),
        ],
    }
}

fn fireworks_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    compat = compat.with_supports_reasoning_effort(true);
    OpenAiCompatProviderPreset {
        provider_id: "fireworks",
        display_name: "Fireworks AI",
        base_url: "https://api.fireworks.ai/inference/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "FIREWORKS_API_KEY",
        requires_api_key: true,
        compat,
        default_models: vec![
            make_preset_model(PresetModelSpec {
                provider: "fireworks",
                id: "accounts/fireworks/models/deepseek-v3p1",
                display_name: "DeepSeek V3.1 (Fireworks)",
                context_window_tokens: 163_840,
                max_output_tokens: 16_384,
                reasoning: true,
                efforts: &["off", "low", "medium", "high"],
                default_effort: Some("medium"),
            }),
            make_preset_model(PresetModelSpec {
                provider: "fireworks",
                id: "accounts/fireworks/models/qwen3-235b-a22b",
                display_name: "Qwen 3 235B A22B (Fireworks)",
                context_window_tokens: 131_072,
                max_output_tokens: 16_384,
                reasoning: true,
                efforts: &["off", "low", "medium", "high"],
                default_effort: Some("high"),
            }),
        ],
    }
}

fn mistral_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    OpenAiCompatProviderPreset {
        provider_id: "mistral",
        display_name: "Mistral AI",
        base_url: "https://api.mistral.ai/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "MISTRAL_API_KEY",
        requires_api_key: true,
        compat,
        default_models: vec![
            make_preset_model(PresetModelSpec {
                provider: "mistral",
                id: "mistral-large-latest",
                display_name: "Mistral Large",
                context_window_tokens: 128_000,
                max_output_tokens: 16_384,
                reasoning: false,
                efforts: &[],
                default_effort: None,
            }),
            make_preset_model(PresetModelSpec {
                provider: "mistral",
                id: "codestral-latest",
                display_name: "Codestral",
                context_window_tokens: 256_000,
                max_output_tokens: 16_384,
                reasoning: false,
                efforts: &[],
                default_effort: None,
            }),
        ],
    }
}

fn together_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    OpenAiCompatProviderPreset {
        provider_id: "together",
        display_name: "Together AI",
        base_url: "https://api.together.xyz/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "TOGETHER_API_KEY",
        requires_api_key: true,
        compat,
        default_models: vec![
            make_preset_model(PresetModelSpec {
                provider: "together",
                id: "deepseek-ai/DeepSeek-V4.1-Flash",
                display_name: "DeepSeek V4.1 Flash (Together)",
                context_window_tokens: 1_000_000,
                max_output_tokens: 65_536,
                reasoning: true,
                efforts: &["off", "low", "high", "max"],
                default_effort: Some("high"),
            }),
            make_preset_model(PresetModelSpec {
                provider: "together",
                id: "Qwen/Qwen3.5-9B",
                display_name: "Qwen 3.5 9B (Together)",
                context_window_tokens: 262_144,
                max_output_tokens: 32_768,
                reasoning: true,
                efforts: &["off", "low", "medium", "high"],
                default_effort: Some("medium"),
            }),
        ],
    }
}

fn moonshot_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    compat = compat.with_supports_reasoning_effort(true);
    OpenAiCompatProviderPreset {
        provider_id: "moonshot",
        display_name: "Moonshot AI (Kimi)",
        base_url: "https://api.moonshot.ai/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "MOONSHOT_API_KEY",
        requires_api_key: true,
        compat,
        default_models: vec![
            make_preset_model(PresetModelSpec {
                provider: "moonshot",
                id: "kimi-k3.1-pro",
                display_name: "Kimi K3.1 Pro",
                context_window_tokens: 1_048_576,
                max_output_tokens: 65_536,
                reasoning: true,
                efforts: &["low", "medium", "high", "max"],
                default_effort: Some("high"),
            }),
            make_preset_model(PresetModelSpec {
                provider: "moonshot",
                id: "kimi-k3.1-pro-highspeed",
                display_name: "Kimi K3.1 Pro Highspeed",
                context_window_tokens: 1_048_576,
                max_output_tokens: 65_536,
                reasoning: true,
                efforts: &["low", "medium", "high", "max"],
                default_effort: Some("high"),
            }),
        ],
    }
}

fn minimax_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    OpenAiCompatProviderPreset {
        provider_id: "minimax",
        display_name: "MiniMax",
        base_url: "https://api.minimax.io/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "MINIMAX_API_KEY",
        requires_api_key: true,
        compat,
        default_models: vec![
            make_preset_model(PresetModelSpec {
                provider: "minimax",
                id: "MiniMax-M1",
                display_name: "MiniMax M1",
                context_window_tokens: 1_000_000,
                max_output_tokens: 40_000,
                reasoning: true,
                efforts: &["low", "medium", "high"],
                default_effort: Some("high"),
            }),
            make_preset_model(PresetModelSpec {
                provider: "minimax",
                id: "MiniMax-Text-01",
                display_name: "MiniMax Text 01",
                context_window_tokens: 1_000_000,
                max_output_tokens: 16_384,
                reasoning: false,
                efforts: &[],
                default_effort: None,
            }),
        ],
    }
}

fn lmstudio_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    compat.supports_store = false;
    OpenAiCompatProviderPreset {
        provider_id: "lmstudio",
        display_name: "LM Studio (Local)",
        base_url: "http://127.0.0.1:1234/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "LMSTUDIO_API_KEY",
        requires_api_key: false,
        compat,
        default_models: vec![make_preset_model(PresetModelSpec {
            provider: "lmstudio",
            id: "local-model",
            display_name: "LM Studio Local Model",
            context_window_tokens: 131_072,
            max_output_tokens: 16_384,
            reasoning: false,
            efforts: &[],
            default_effort: None,
        })],
    }
}

fn vllm_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    compat.supports_store = false;
    OpenAiCompatProviderPreset {
        provider_id: "vllm",
        display_name: "vLLM (Local/Self-Hosted)",
        base_url: "http://127.0.0.1:8000/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "VLLM_API_KEY",
        requires_api_key: false,
        compat,
        default_models: vec![make_preset_model(PresetModelSpec {
            provider: "vllm",
            id: "local-model",
            display_name: "vLLM Served Model",
            context_window_tokens: 131_072,
            max_output_tokens: 16_384,
            reasoning: true,
            efforts: &["off", "low", "medium", "high"],
            default_effort: Some("medium"),
        })],
    }
}

fn sglang_preset() -> OpenAiCompatProviderPreset {
    let mut compat = ChatCompletionsCompat::default();
    compat.supports_developer_role = false;
    compat.supports_store = false;
    OpenAiCompatProviderPreset {
        provider_id: "sglang",
        display_name: "SGLang (Local/Self-Hosted)",
        base_url: "http://127.0.0.1:30000/v1",
        api_kind: OpenAiApiKind::ChatCompletions,
        env_api_key: "SGLANG_API_KEY",
        requires_api_key: false,
        compat,
        default_models: vec![make_preset_model(PresetModelSpec {
            provider: "sglang",
            id: "local-model",
            display_name: "SGLang Served Model",
            context_window_tokens: 131_072,
            max_output_tokens: 16_384,
            reasoning: true,
            efforts: &["off", "low", "medium", "high"],
            default_effort: Some("medium"),
        })],
    }
}
