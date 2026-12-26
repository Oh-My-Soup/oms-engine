//! Selector parsing helpers, role capability ranking, substring/fuzzy matching, and linear-time
//! wildcard allowlist matching for [`super::ModelRoleResolver`].

use oms_contracts::ModelRole;

use crate::{
    bundled::{CatalogModel, normalize_provider_id},
    error::CatalogError,
};

/// Maximum length of an `OpenRouter` `@upstream` pin identifier (`CS-37`).
const MAX_UPSTREAM_PIN_LEN: usize = 64;

const KNOWN_THINKING_EFFORTS: &[&str] = &[
    "none", "off", "minimal", "low", "medium", "high", "xhigh", "max",
];

const KNOWN_OPENROUTER_ROUTE_SUFFIXES: &[&str] =
    &["nitro", "free", "floor", "online", "exacto", "extended"];

pub(super) fn find_exact_in_provider<'pool>(
    pool: &[&'pool CatalogModel],
    provider: &str,
    query: &str,
) -> Option<&'pool CatalogModel> {
    let canonical = normalize_provider_id(provider);
    pool.iter()
        .copied()
        .find(|model| {
            normalize_provider_id(&model.provider) == canonical
                && model.id.eq_ignore_ascii_case(query)
        })
        .or_else(|| {
            pool.iter().copied().find(|model| {
                normalize_provider_id(&model.provider) == canonical
                    && model
                        .aliases
                        .iter()
                        .any(|alias| alias.eq_ignore_ascii_case(query))
            })
        })
        .or_else(|| {
            let folded = revision_spelling_key(query);
            pool.iter().copied().find(|model| {
                normalize_provider_id(&model.provider) == canonical
                    && revision_spelling_key(&model.id) == folded
            })
        })
}

pub(crate) fn parse_openrouter_upstream_pin(
    raw: &str,
) -> Result<(&str, Option<&str>), CatalogError> {
    let Some((before, after)) = raw.rsplit_once('@') else {
        return Ok((raw, None));
    };
    let trimmed_before = before.trim();
    let upstream = after.trim();
    if trimmed_before.is_empty() {
        return Ok((raw, None));
    }

    // Preserve Vertex revision suffixes (`@default` or `@YYYYMMDD`, optionally followed by a
    // thinking effort such as `:high`) for canonical/aliased Vertex providers (`vertex/`,
    // `google-vertex/`, `vertex-ai/`, `vertexai/`) and bare Vertex model IDs (unless the selector
    // explicitly carries an OpenRouter route suffix such as `:nitro`).
    let (revision, _effort) = split_thinking_suffix(upstream);
    let is_vertex_revision_tag = revision.eq_ignore_ascii_case("default")
        || (revision.len() == 8 && revision.bytes().all(|byte| byte.is_ascii_digit()));
    if is_vertex_revision_tag {
        let is_vertex_context = match trimmed_before.split_once('/') {
            Some((prov_raw, _)) => normalize_provider_id(prov_raw) == "vertex",
            None => parse_openrouter_route_suffix(trimmed_before).1.is_none(),
        };
        if is_vertex_context {
            return Ok((raw, None));
        }
    }

    if upstream.is_empty()
        || upstream.len() > MAX_UPSTREAM_PIN_LEN
        || !upstream
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(CatalogError::InvalidArgument(format!(
            "invalid upstream pin `@{upstream}` in model selector"
        )));
    }
    Ok((trimmed_before, Some(upstream)))
}

pub(super) fn split_openrouter_upstream_pin(
    raw: &str,
) -> Result<(&str, Option<String>), CatalogError> {
    let (model, upstream) = parse_openrouter_upstream_pin(raw)?;
    Ok((model, upstream.map(str::to_ascii_lowercase)))
}

pub(super) fn split_thinking_suffix(raw: &str) -> (&str, Option<String>) {
    let trimmed = raw.trim();
    if let Some((before, suffix)) = trimmed.rsplit_once(':') {
        let lower = suffix.trim().to_ascii_lowercase();
        if !before.trim().is_empty() && KNOWN_THINKING_EFFORTS.contains(&lower.as_str()) {
            return (before.trim(), Some(lower));
        }
    }
    (trimmed, None)
}

pub(crate) fn parse_openrouter_route_suffix(raw: &str) -> (&str, Option<&str>) {
    let trimmed = raw.trim();
    if let Some((before, suffix)) = trimmed.rsplit_once(':') {
        let suffix = suffix.trim();
        if !before.trim().is_empty()
            && KNOWN_OPENROUTER_ROUTE_SUFFIXES
                .iter()
                .any(|known| suffix.eq_ignore_ascii_case(known))
        {
            return (before.trim(), Some(suffix));
        }
    }
    (trimmed, None)
}

pub(super) fn split_openrouter_route_suffix(raw: &str) -> (&str, Option<String>) {
    let (model, suffix) = parse_openrouter_route_suffix(raw);
    (model, suffix.map(str::to_ascii_lowercase))
}

pub(super) fn pick_role_default_candidate<'pool>(
    role: &ModelRole,
    allowed: &[&'pool CatalogModel],
) -> Option<&'pool CatalogModel> {
    if allowed.is_empty() {
        return None;
    }
    match role {
        ModelRole::Vision => allowed
            .iter()
            .copied()
            .find(|model| model.capabilities.vision),
        ModelRole::Slow | ModelRole::Plan | ModelRole::Advisor => allowed
            .iter()
            .copied()
            .filter(|model| model.capabilities.reasoning)
            .max_by_key(|model| (model.context_window_tokens, model.max_output_tokens))
            .or_else(|| allowed.first().copied()),
        ModelRole::Smol
        | ModelRole::Tiny
        | ModelRole::Commit
        | ModelRole::Title
        | ModelRole::Autocomplete
        | ModelRole::Widget
        | ModelRole::Memory
        | ModelRole::Summary => allowed.iter().copied().min_by(|left, right| {
            let left_text = left.capabilities.text;
            let right_text = right.capabilities.text;
            let left_fast = is_fast_or_small_model(left);
            let right_fast = is_fast_or_small_model(right);
            right_text
                .cmp(&left_text)
                .then_with(|| right_fast.cmp(&left_fast))
                .then_with(|| {
                    compare_known_input_pricing(left.pricing.as_ref(), right.pricing.as_ref())
                })
        }),
        ModelRole::Judge => allowed
            .iter()
            .copied()
            .find(|model| model.capabilities.reasoning)
            .or_else(|| allowed.first().copied()),
        ModelRole::Default | ModelRole::Task | ModelRole::Custom(_) => allowed.first().copied(),
    }
}

pub(super) fn default_effort_for_role(role: &ModelRole, model: &CatalogModel) -> Option<String> {
    if !model.capabilities.reasoning {
        return None;
    }
    match role {
        ModelRole::Slow | ModelRole::Plan | ModelRole::Advisor => Some("high".to_owned()),
        ModelRole::Smol
        | ModelRole::Tiny
        | ModelRole::Commit
        | ModelRole::Title
        | ModelRole::Autocomplete
        | ModelRole::Widget => Some("low".to_owned()),
        _ => model.default_thinking_effort.clone(),
    }
}

pub(super) fn best_substring_match<'pool>(
    pool: &[&'pool CatalogModel],
    needle: &str,
) -> Option<&'pool CatalogModel> {
    let lower_needle = needle.to_ascii_lowercase();
    let mut matches: Vec<(bool, usize, &'pool CatalogModel)> = Vec::new();
    for (idx, &model) in pool.iter().enumerate() {
        let lower_id = model.id.to_ascii_lowercase();
        let lower_display = model.display_name.to_ascii_lowercase();
        let alias_hit = model
            .aliases
            .iter()
            .any(|alias| alias.to_ascii_lowercase().contains(&lower_needle));
        if lower_id.contains(&lower_needle) || alias_hit || lower_display.contains(&lower_needle) {
            let is_dated = looks_dated(&model.id);
            matches.push((is_dated, idx, model));
        }
    }
    // Prefer non-dated aliases over dated snapshot IDs, preserving provider_order tie-break.
    matches.sort_by_key(|(is_dated, idx, _)| (*is_dated, *idx));
    matches.first().map(|(_, _, model)| *model)
}

pub(super) fn best_fuzzy_match<'pool>(
    pool: &[&'pool CatalogModel],
    needle: &str,
) -> Option<&'pool CatalogModel> {
    let lower_needle = needle.to_ascii_lowercase();
    let mut best: Option<(i64, usize, &'pool CatalogModel)> = None;
    for (idx, &model) in pool.iter().enumerate() {
        let mut candidate_score =
            fuzzy_subsequence_score(&lower_needle, &model.id.to_ascii_lowercase());
        for alias in &model.aliases {
            if let Some(score) = fuzzy_subsequence_score(&lower_needle, &alias.to_ascii_lowercase())
            {
                candidate_score = Some(candidate_score.map_or(score, |prev| prev.max(score)));
            }
        }
        if let Some(score) =
            fuzzy_subsequence_score(&lower_needle, &model.qualified_id().to_ascii_lowercase())
        {
            candidate_score = Some(candidate_score.map_or(score, |prev| prev.max(score)));
        }

        if let Some(score) = candidate_score {
            let replace = match best {
                None => true,
                Some((best_score, best_idx, _)) => {
                    score > best_score || (score == best_score && idx < best_idx)
                }
            };
            if replace {
                best = Some((score, idx, model));
            }
        }
    }
    best.map(|(_, _, model)| model)
}

pub(super) fn matches_any_pattern(patterns: &[String], model: &CatalogModel) -> bool {
    let qualified = format!(
        "{}/{}",
        normalize_provider_id(&model.provider),
        model.id.to_ascii_lowercase()
    );
    let bare = model.id.to_ascii_lowercase();
    patterns.iter().any(|pattern| {
        let lower_pat = pattern.trim().to_ascii_lowercase();
        if lower_pat.is_empty() {
            return false;
        }
        // Provider-qualified patterns (containing `/`) MUST match only against `provider/id`,
        // never against `bare`, so direct-provider allowlists like `anthropic/*` or
        // `openai/gpt-5.4` cannot be bypassed via OpenRouter model IDs (`openrouter/anthropic/...`).
        if let Some((prov, rest)) = lower_pat.split_once('/') {
            let normalized_pat = format!("{}/{rest}", normalize_provider_id(prov));
            wildcard_match(&normalized_pat, &qualified)
        } else {
            wildcard_match(&lower_pat, &qualified) || wildcard_match(&lower_pat, &bare)
        }
    })
}

/// Normalize dotted numeric revisions (`4.6` -> `4-6`) so `claude-sonnet-4.6` matches
/// `claude-sonnet-4-6`.
pub(crate) fn revision_spelling_key(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    for (idx, &byte) in bytes.iter().enumerate() {
        let prev_digit = idx
            .checked_sub(1)
            .and_then(|pos| bytes.get(pos))
            .is_some_and(u8::is_ascii_digit);
        let next_digit = bytes
            .get(idx.saturating_add(1))
            .is_some_and(u8::is_ascii_digit);
        if byte == b'.' && prev_digit && next_digit {
            out.push('-');
        } else {
            out.push(char::from(byte).to_ascii_lowercase());
        }
    }
    out
}

fn compare_known_input_pricing(
    left: Option<&crate::pricing::ModelPricing>,
    right: Option<&crate::pricing::ModelPricing>,
) -> std::cmp::Ordering {
    match (left, right) {
        (Some(lhs), Some(rhs)) => lhs.input_usd_per_mtok.total_cmp(&rhs.input_usd_per_mtok),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn is_fast_or_small_model(model: &CatalogModel) -> bool {
    if model.small_fast {
        return true;
    }
    // For dynamically discovered models not present in the bundled catalog, match whole
    // delimiter-separated tokens only so words like `gemini` never match `mini`.
    model
        .id
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|token| {
            token.eq_ignore_ascii_case("mini")
                || token.eq_ignore_ascii_case("nano")
                || token.eq_ignore_ascii_case("haiku")
                || token.eq_ignore_ascii_case("flash")
                || token.eq_ignore_ascii_case("fast")
                || token.eq_ignore_ascii_case("lite")
        })
}

/// Deterministic ordered-subsequence fuzzy scorer rewarding contiguous runs, word-boundary
/// matches, and tighter candidate lengths.
fn fuzzy_subsequence_score(needle: &str, haystack: &str) -> Option<i64> {
    if needle.is_empty() {
        return None;
    }
    let needle_chars: Vec<char> = needle.chars().collect();
    let hay_chars: Vec<char> = haystack.chars().collect();
    if needle_chars.len() > hay_chars.len() {
        return None;
    }

    let mut score: i64 = 0;
    let mut needle_pos: usize = 0;
    let mut prev_match_pos: Option<usize> = None;

    for (hay_pos, &hay_ch) in hay_chars.iter().enumerate() {
        let Some(&target_ch) = needle_chars.get(needle_pos) else {
            break;
        };
        if hay_ch == target_ch {
            score = score.saturating_add(10);
            if prev_match_pos == Some(hay_pos.saturating_sub(1)) {
                score = score.saturating_add(15);
            }
            let at_boundary = hay_pos == 0
                || hay_chars
                    .get(hay_pos.saturating_sub(1))
                    .is_some_and(|prev| matches!(prev, '-' | '_' | '/' | '.' | ':' | ' '));
            if at_boundary {
                score = score.saturating_add(12);
            }
            prev_match_pos = Some(hay_pos);
            needle_pos = needle_pos.saturating_add(1);
        }
    }

    if needle_pos != needle_chars.len() {
        return None;
    }
    let excess = i64::try_from(hay_chars.len().saturating_sub(needle_chars.len())).unwrap_or(1_000);
    Some(score.saturating_sub(excess))
}

fn looks_dated(model_id: &str) -> bool {
    let Some((_, tail)) = model_id.rsplit_once('-') else {
        return false;
    };
    tail.len() == 8 && tail.bytes().all(|byte| byte.is_ascii_digit())
}

/// Non-backtracking linear-time `*` and `?` wildcard matcher (`CS-37`).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pat_chars: Vec<char> = pattern.chars().collect();
    let input_chars: Vec<char> = text.chars().collect();
    let mut pat_idx: usize = 0;
    let mut input_idx: usize = 0;
    let mut star_pat: Option<usize> = None;
    let mut star_input: usize = 0;

    while input_idx < input_chars.len() {
        let Some(&input_ch) = input_chars.get(input_idx) else {
            break;
        };
        if pat_chars
            .get(pat_idx)
            .is_some_and(|&ch| ch == '?' || ch == input_ch)
        {
            pat_idx = pat_idx.saturating_add(1);
            input_idx = input_idx.saturating_add(1);
        } else if pat_chars.get(pat_idx) == Some(&'*') {
            star_pat = Some(pat_idx);
            pat_idx = pat_idx.saturating_add(1);
            star_input = input_idx;
        } else if let Some(saved_pat) = star_pat {
            pat_idx = saved_pat.saturating_add(1);
            star_input = star_input.saturating_add(1);
            input_idx = star_input;
        } else {
            return false;
        }
    }

    while pat_chars.get(pat_idx) == Some(&'*') {
        pat_idx = pat_idx.saturating_add(1);
    }
    pat_idx == pat_chars.len()
}
