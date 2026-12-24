//! Model-aware reasoning effort clamping, [`EffortPolicy`] resolution, Gemini 2.5 thinking
//! budget mapping, and subagent effort ceilings.

use std::str::FromStr;

use oms_contracts::{EffortPolicy, ThinkingEffort};
use serde::{Deserialize, Serialize};

use crate::bundled::CatalogModel;

/// Result returned by [`clamp_effort_for_model`] and [`clamp_effort_for_model_with_parent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClampedEffortResult {
    /// Final effective effort admitted for this model and ceiling.
    pub effective_effort: ThinkingEffort,
    /// Original requested [`EffortPolicy`].
    pub requested_policy: EffortPolicy,
    /// `true` if the target effort had to be clamped by model capabilities or `subagent_ceiling`.
    pub was_clamped: bool,
    /// Optional explicit thinking token budget for Gemini 2.5 models (`gemini-2.5-*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_thinking_budget_tokens: Option<u32>,
    /// Ordered supported effort ladder for this model.
    pub supported_efforts: Vec<ThinkingEffort>,
}

/// Resolve and clamp a requested [`EffortPolicy`] onto `model`'s supported reasoning effort ladder,
/// enforcing an optional `subagent_ceiling` and computing Gemini 2.5 thinking token budgets.
///
/// For [`EffortPolicy::Inherit`] without an explicit parent effort, falls back to the model's
/// default effort and never elevates above it (still capped by `subagent_ceiling`; use
/// [`clamp_effort_for_model_with_parent`] when a parent session effort is available).
pub fn clamp_effort_for_model(
    model: &CatalogModel,
    requested_effort: EffortPolicy,
    subagent_ceiling: Option<ThinkingEffort>,
) -> ClampedEffortResult {
    clamp_effort_for_model_with_parent(model, requested_effort, None, subagent_ceiling)
}

/// Variant of [`clamp_effort_for_model`] accepting an explicit `parent_effort` for
/// [`EffortPolicy::Inherit`].
pub fn clamp_effort_for_model_with_parent(
    model: &CatalogModel,
    requested_effort: EffortPolicy,
    parent_effort: Option<ThinkingEffort>,
    subagent_ceiling: Option<ThinkingEffort>,
) -> ClampedEffortResult {
    let supported = supported_efforts_for_model(model);
    let model_default = default_effort_for_model(model, &supported);

    let desired = match requested_effort {
        EffortPolicy::Auto => model_default,
        EffortPolicy::Persistent(effort) => effort,
        EffortPolicy::Inherit => parent_effort.unwrap_or(model_default),
    };

    let capped = match subagent_ceiling {
        Some(ceiling) if desired > ceiling => ceiling,
        _ => desired,
    };

    let effective = if supported.is_empty() {
        ThinkingEffort::Off
    } else if supported.contains(&capped) {
        capped
    } else if let Some(lower_or_eq) = supported
        .iter()
        .copied()
        .rev()
        .find(|&candidate| candidate <= capped)
    {
        lower_or_eq
    } else {
        // Only fall back upward to the model's minimum supported level when it does not violate
        // `subagent_ceiling`. A ceiling below the model's minimum supported effort clamps to `Off`.
        let min_supported = supported.first().copied().unwrap_or(ThinkingEffort::Off);
        match subagent_ceiling {
            Some(ceiling) if min_supported > ceiling => ThinkingEffort::Off,
            _ => min_supported,
        }
    };

    let was_clamped = effective != desired;
    let gemini_thinking_budget_tokens = gemini_25_thinking_budget(model, effective);

    ClampedEffortResult {
        effective_effort: effective,
        requested_policy: requested_effort,
        was_clamped,
        gemini_thinking_budget_tokens,
        supported_efforts: supported,
    }
}

/// Map a clamped [`ThinkingEffort`] onto Google Gemini 2.5's integer `thinkingBudget` token count,
/// returning `None` for non-Gemini-2.5 or non-reasoning models.
pub fn gemini_25_thinking_budget(model: &CatalogModel, effort: ThinkingEffort) -> Option<u32> {
    if !model.capabilities.reasoning {
        return None;
    }
    let id_lower = model.id.to_ascii_lowercase();
    if !id_lower.contains("gemini-2.5") {
        return None;
    }
    let budget = match effort {
        ThinkingEffort::Off => 0,
        ThinkingEffort::Minimal => 1_024,
        ThinkingEffort::Low => 2_048,
        ThinkingEffort::Medium => 8_192,
        ThinkingEffort::High => 16_384,
        ThinkingEffort::Xhigh | ThinkingEffort::Max => 24_576,
    };
    Some(budget)
}

/// Extract the canonical sorted effort ladder supported by `model`.
pub fn supported_efforts_for_model(model: &CatalogModel) -> Vec<ThinkingEffort> {
    if !model.capabilities.reasoning {
        return vec![ThinkingEffort::Off];
    }

    let mut parsed: Vec<ThinkingEffort> = model
        .thinking_efforts
        .iter()
        .filter_map(|raw| parse_effort_label(raw))
        .collect();
    parsed.sort();
    parsed.dedup();

    if !parsed.is_empty() {
        return parsed;
    }

    let id_lower = model.id.to_ascii_lowercase();
    if id_lower.contains("gemini-2.5-pro") {
        return vec![
            ThinkingEffort::Low,
            ThinkingEffort::Medium,
            ThinkingEffort::High,
        ];
    }
    if id_lower.contains("gemini-2.5-flash") {
        return vec![
            ThinkingEffort::Off,
            ThinkingEffort::Minimal,
            ThinkingEffort::Low,
            ThinkingEffort::Medium,
            ThinkingEffort::High,
        ];
    }
    vec![
        ThinkingEffort::Off,
        ThinkingEffort::Low,
        ThinkingEffort::Medium,
        ThinkingEffort::High,
    ]
}

fn default_effort_for_model(model: &CatalogModel, supported: &[ThinkingEffort]) -> ThinkingEffort {
    if !model.capabilities.reasoning {
        return ThinkingEffort::Off;
    }
    if let Some(explicit) = model
        .default_thinking_effort
        .as_deref()
        .and_then(parse_effort_label)
    {
        return explicit;
    }
    if supported.contains(&ThinkingEffort::High) {
        return ThinkingEffort::High;
    }
    if supported.contains(&ThinkingEffort::Medium) {
        return ThinkingEffort::Medium;
    }
    supported.last().copied().unwrap_or(ThinkingEffort::Off)
}

pub(crate) fn parse_effort_label(raw: &str) -> Option<ThinkingEffort> {
    let lowered = raw.trim().to_ascii_lowercase();
    if lowered == "none" {
        return Some(ThinkingEffort::Off);
    }
    ThinkingEffort::from_str(&lowered).ok()
}
