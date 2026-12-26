//! `@role`, fuzzy model-ID/alias routing, `OpenRouter` `:nitro`/`:free`/`@upstream` suffixes,
//! and security-preserving global-vs-project policy merging.
//!
//! # Security Invariant
//! Merging a project-level [`ModelRoutingPolicy`] onto a global policy via
//! [`ModelRoutingPolicy::merge_project`] can ONLY attenuate access:
//! - `disabled_providers` is the **union** of global and project sets (a project can never
//!   re-enable a globally disabled provider).
//! - `enabled_models` is the **intersection** when the global allowlist is non-empty (a project
//!   can never widen a global model allowlist).
//! - Role bindings, `provider_order`, and `cycle_order` are evaluated strictly against the
//!   merged allow/deny boundary.

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::ModelRole;
use serde::{Deserialize, Serialize};

use crate::{
    bundled::{CatalogModel, OFFICIAL_PROVIDERS, bundled_catalog, normalize_provider_id},
    error::CatalogError,
};

mod matching;

use matching::{
    best_fuzzy_match, best_substring_match, default_effort_for_role, find_exact_in_provider,
    matches_any_pattern, pick_role_default_candidate, split_openrouter_route_suffix,
    split_openrouter_upstream_pin, split_thinking_suffix,
};
pub(crate) use matching::{
    parse_openrouter_route_suffix, parse_openrouter_upstream_pin, revision_spelling_key,
};

/// Canonical role selector prefix (`@smol`, `@plan`, etc.).
pub const ROLE_SELECTOR_PREFIX: &str = "@";

/// Legacy role selector prefix preserved for `oh-my-soup` compatibility (`pi/smol`).
pub const LEGACY_ROLE_SELECTOR_PREFIX: &str = "pi/";

/// Shorthand selector resolving to [`ModelRole::Default`].
pub const DEFAULT_ROLE_SHORTHAND: &str = "*";

/// Maximum indirection hops while following `@role -> @other_role` bindings (`CS-37`).
const MAX_ROLE_INDIRECTION_DEPTH: usize = 8;

/// Allowlist, denylist, preference, cycle order, and `@role` bindings governing model selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRoutingPolicy {
    /// Glob patterns or exact `provider/model` / `model` selectors permitted. Empty means
    /// unrestricted at this policy layer.
    #[serde(default)]
    pub enabled_models: Vec<String>,
    /// Additional allowlist layers accumulated via [`Self::merge_project`] so every parent
    /// layer's restriction remains strictly enforced (intersection semantics).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    inherited_allowlists: Vec<Vec<String>>,
    /// Canonical provider IDs that are unconditionally blocked.
    #[serde(default)]
    pub disabled_providers: BTreeSet<String>,
    /// Preferred provider priority order when resolving unqualified or fuzzy selectors.
    #[serde(default)]
    pub provider_order: Vec<String>,
    /// Ordered sequence of roles traversed by model cycling commands.
    #[serde(default)]
    pub cycle_order: Vec<ModelRole>,
    /// Explicit `@role -> selector` bindings.
    #[serde(default)]
    pub role_bindings: BTreeMap<ModelRole, String>,
}

impl ModelRoutingPolicy {
    /// Merge a project-scoped policy onto `self` (the global policy) without ever weakening
    /// global security restrictions:
    /// - `disabled_providers` = `global ∪ project`
    /// - `enabled_models` = intersection of all non-empty global and project allowlist layers
    /// - `provider_order`, `cycle_order`, and `role_bindings` may be customized by the project
    ///   while still remaining subject to the merged allowlist/denylist.
    pub fn merge_project(&self, project: &Self) -> Self {
        let mut disabled_providers: BTreeSet<String> = self
            .disabled_providers
            .iter()
            .map(|prov| normalize_provider_id(prov))
            .collect();
        disabled_providers.extend(
            project
                .disabled_providers
                .iter()
                .map(|prov| normalize_provider_id(prov)),
        );

        let mut inherited_allowlists = self.inherited_allowlists.clone();
        if !self.enabled_models.is_empty() && !project.enabled_models.is_empty() {
            inherited_allowlists.push(self.enabled_models.clone());
        }
        inherited_allowlists.extend(project.inherited_allowlists.iter().cloned());

        let enabled_models = if project.enabled_models.is_empty() {
            self.enabled_models.clone()
        } else {
            project.enabled_models.clone()
        };

        let provider_order = if project.provider_order.is_empty() {
            self.provider_order.clone()
        } else {
            project.provider_order.clone()
        };

        let cycle_order = if project.cycle_order.is_empty() {
            self.cycle_order.clone()
        } else {
            project.cycle_order.clone()
        };

        let mut role_bindings = self.role_bindings.clone();
        for (role, selector) in &project.role_bindings {
            role_bindings.insert(role.clone(), selector.clone());
        }

        Self {
            enabled_models,
            inherited_allowlists,
            disabled_providers,
            provider_order,
            cycle_order,
            role_bindings,
        }
    }

    /// Returns `true` if `provider` is not in [`Self::disabled_providers`].
    pub fn is_provider_allowed(&self, provider: &str) -> bool {
        let canonical = normalize_provider_id(provider);
        !self
            .disabled_providers
            .iter()
            .any(|disabled| normalize_provider_id(disabled) == canonical)
    }

    /// Returns `true` if `model` is permitted by both [`Self::disabled_providers`] and every
    /// active allowlist layer (`enabled_models` and any inherited global allowlists).
    pub fn is_model_allowed(&self, model: &CatalogModel) -> bool {
        self.is_provider_allowed(&model.provider)
            && self
                .allowlists()
                .all(|layer| matches_any_pattern(layer, model))
    }

    /// Whether an `OpenRouter` route such as `acme/chat:free` is permitted. An allowlist can name
    /// the route itself, or its base model for all of its routes.
    fn is_route_allowed(&self, route: &CatalogModel, base: Option<&CatalogModel>) -> bool {
        self.is_provider_allowed(&route.provider)
            && self.allowlists().all(|layer| {
                matches_any_pattern(layer, route)
                    || base.is_some_and(|model| matches_any_pattern(layer, model))
            })
    }

    fn allowlists(&self) -> impl Iterator<Item = &[String]> {
        std::iter::once(&self.enabled_models)
            .chain(&self.inherited_allowlists)
            .filter(|layer| !layer.is_empty())
            .map(Vec::as_slice)
    }

    fn provider_rank(&self, provider: &str) -> usize {
        let canonical = normalize_provider_id(provider);
        if let Some(pos) = self
            .provider_order
            .iter()
            .position(|entry| normalize_provider_id(entry) == canonical)
        {
            return pos;
        }
        let base_offset = self.provider_order.len().saturating_add(1);
        OFFICIAL_PROVIDERS
            .iter()
            .position(|entry| *entry == canonical)
            .map_or(base_offset.saturating_add(100), |pos| {
                base_offset.saturating_add(pos)
            })
    }
}

/// Parsed components of a raw user/config model selector string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedModelSelector {
    pub role: Option<ModelRole>,
    pub provider: Option<String>,
    pub model_query: String,
    pub thinking_effort: Option<String>,
    pub openrouter_route_suffix: Option<String>,
    pub upstream_pin: Option<String>,
}

/// How [`ModelRoleResolver`] matched a selector to a [`CatalogModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelMatchKind {
    ExactProviderId,
    ExactAlias,
    ExactBareId,
    OpenRouterRouteVariant,
    RoleBinding,
    RoleDefault,
    Substring,
    Fuzzy,
}

/// Resolved model choice returned by [`ModelRoleResolver`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedModelSelection {
    pub model: CatalogModel,
    pub thinking_effort: Option<String>,
    pub resolved_role: Option<ModelRole>,
    pub upstream_pin: Option<String>,
    pub route_suffix: Option<String>,
    pub match_kind: ModelMatchKind,
}

/// Parse a raw selector such as `@plan`, `@smol:low`, `pi/commit`, `*`,
/// `openrouter/anthropic/claude-sonnet-4-6:nitro:high@anthropic`, or `sonnet`.
pub fn parse_model_selector(raw: &str) -> Result<ParsedModelSelector, CatalogError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CatalogError::InvalidArgument(
            "model selector must not be empty".to_owned(),
        ));
    }

    // 1. Check role selector forms (`*`, `@role[:effort]`, `pi/role[:effort]`).
    if trimmed == DEFAULT_ROLE_SHORTHAND {
        return Ok(ParsedModelSelector {
            role: Some(ModelRole::Default),
            provider: None,
            model_query: String::new(),
            thinking_effort: None,
            openrouter_route_suffix: None,
            upstream_pin: None,
        });
    }
    if let Some(rest) = trimmed
        .strip_prefix(ROLE_SELECTOR_PREFIX)
        .or_else(|| trimmed.strip_prefix(LEGACY_ROLE_SELECTOR_PREFIX))
    {
        let (role_part, effort) = split_thinking_suffix(rest);
        let role = ModelRole::parse(&role_part.to_ascii_lowercase())?;
        return Ok(ParsedModelSelector {
            role: Some(role),
            provider: None,
            model_query: String::new(),
            thinking_effort: effort,
            openrouter_route_suffix: None,
            upstream_pin: None,
        });
    }

    // 2. Strip trailing thinking effort suffix first so Vertex revision selectors such as
    //    `vertex/claude-sonnet-4-6@default:high` keep `@default` intact before upstream-pin
    //    parsing, while still supporting OpenRouter `:nitro:high@upstream` in Step 4.
    let (after_trailing_effort, trailing_effort) = split_thinking_suffix(trimmed);

    // 3. Split optional `@upstream` routing pin ONLY for OpenRouter or non-Vertex selectors
    //    (keeping Vertex `@default` / `@YYYYMMDD` revisions intact for `vertex/`, `vertex-ai/`,
    //    `vertexai/`, `google-vertex/`, and bare Vertex IDs).
    let (mut working, upstream_pin) = split_openrouter_upstream_pin(after_trailing_effort)?;

    // 4. Split optional thinking effort suffix preceding `@upstream` (e.g. `:nitro:high@anthropic`).
    let thinking_effort = if trailing_effort.is_some() {
        trailing_effort
    } else {
        let (after_effort, effort) = split_thinking_suffix(working);
        working = after_effort;
        effort
    };

    // 5. Split optional OpenRouter route suffix (`:nitro`, `:free`, `:floor`, etc.).
    let (after_route, openrouter_route_suffix) = split_openrouter_route_suffix(working);
    working = after_route;

    // 6. Split optional leading `<provider>/` if it names a known or plausible provider prefix.
    let (provider, model_query) = match working.split_once('/') {
        Some((prov_raw, rest_raw))
            if !prov_raw.trim().is_empty() && !rest_raw.trim().is_empty() =>
        {
            (
                Some(normalize_provider_id(prov_raw)),
                rest_raw.trim().to_owned(),
            )
        }
        _ => (None, working.trim().to_owned()),
    };

    if model_query.is_empty() {
        return Err(CatalogError::InvalidArgument(format!(
            "model selector `{raw}` is missing a model identifier"
        )));
    }

    Ok(ParsedModelSelector {
        role: None,
        provider,
        model_query,
        thinking_effort,
        openrouter_route_suffix,
        upstream_pin,
    })
}

/// Multi-provider model, `@role`, alias, `OpenRouter` route, and fuzzy resolver.
#[derive(Debug, Clone)]
pub struct ModelRoleResolver {
    models: Vec<CatalogModel>,
    policy: ModelRoutingPolicy,
}

impl ModelRoleResolver {
    /// Construct a resolver over the compile-time bundled catalog with `policy`.
    pub fn from_bundled(policy: ModelRoutingPolicy) -> Self {
        Self::new(bundled_catalog().models().to_vec(), policy)
    }

    /// Construct a resolver over an explicit catalog pool (bundled and/or discovered models).
    pub fn new(models: Vec<CatalogModel>, policy: ModelRoutingPolicy) -> Self {
        Self { models, policy }
    }

    /// Merge discovered/cached models on top of the current pool, replacing matching
    /// `(provider, id)` entries while preserving deterministic order.
    pub fn with_discovered_models(mut self, discovered: Vec<CatalogModel>) -> Self {
        for model in discovered {
            let canonical_provider = normalize_provider_id(&model.provider);
            if let Some(existing) = self.models.iter_mut().find(|item| {
                normalize_provider_id(&item.provider) == canonical_provider
                    && item.id.eq_ignore_ascii_case(&model.id)
            }) {
                *existing = model;
            } else {
                self.models.push(model);
            }
        }
        self
    }

    /// Apply a project-scoped policy override strictly attenuating the existing global policy.
    pub fn with_project_policy(mut self, project_policy: &ModelRoutingPolicy) -> Self {
        self.policy = self.policy.merge_project(project_policy);
        self
    }

    /// Borrow the active merged [`ModelRoutingPolicy`].
    pub const fn policy(&self) -> &ModelRoutingPolicy {
        &self.policy
    }

    /// Return all models currently permitted by the merged policy, ordered by provider priority.
    pub fn allowed_models(&self) -> Vec<&CatalogModel> {
        let mut allowed: Vec<(usize, usize, &CatalogModel)> = self
            .models
            .iter()
            .enumerate()
            .filter(|(_, model)| self.policy.is_model_allowed(model))
            .map(|(idx, model)| (self.policy.provider_rank(&model.provider), idx, model))
            .collect();
        allowed.sort_by_key(|(rank, idx, _)| (*rank, *idx));
        allowed.into_iter().map(|(_, _, model)| model).collect()
    }

    /// Return the active role cycle order (defaults to `[Default, Smol, Slow, Plan]`).
    pub fn cycle_roles(&self) -> Vec<ModelRole> {
        if self.policy.cycle_order.is_empty() {
            vec![
                ModelRole::Default,
                ModelRole::Smol,
                ModelRole::Slow,
                ModelRole::Plan,
            ]
        } else {
            self.policy.cycle_order.clone()
        }
    }

    /// Resolve the next role in [`Self::cycle_roles`] after `current_role`.
    pub fn next_cycle_model(
        &self,
        current_role: &ModelRole,
    ) -> Result<ResolvedModelSelection, CatalogError> {
        let roles = self.cycle_roles();
        let next_idx = roles
            .iter()
            .position(|role| role == current_role)
            .map_or(0, |pos| (pos.saturating_add(1)) % roles.len().max(1));
        let next_role = roles.get(next_idx).cloned().unwrap_or(ModelRole::Default);
        self.resolve_role(&next_role)
    }

    /// Resolve a typed [`ModelRole`] (any of the 16 variants including [`ModelRole::Custom`]).
    pub fn resolve_role(&self, role: &ModelRole) -> Result<ResolvedModelSelection, CatalogError> {
        self.resolve_role_with_depth(role, None, 0, &mut Vec::new())
    }

    /// Resolve any selector string: `@role`, `pi/role`, `*`, `provider/model[:route][:effort][@upstream]`,
    /// bare alias, substring, or fuzzy subsequence.
    pub fn resolve(&self, selector: &str) -> Result<ResolvedModelSelection, CatalogError> {
        let parsed = parse_model_selector(selector)?;
        if let Some(role) = &parsed.role {
            return self.resolve_role_with_depth(
                role,
                parsed.thinking_effort.clone(),
                0,
                &mut Vec::new(),
            );
        }
        self.resolve_parsed_model(&parsed, selector, None)
    }

    fn resolve_role_with_depth(
        &self,
        role: &ModelRole,
        effort_override: Option<String>,
        depth: usize,
        visited: &mut Vec<ModelRole>,
    ) -> Result<ResolvedModelSelection, CatalogError> {
        if depth >= MAX_ROLE_INDIRECTION_DEPTH || visited.contains(role) {
            return Err(CatalogError::RoleCycle(format!(
                "role `{role}` forms a cycle or exceeds max depth {MAX_ROLE_INDIRECTION_DEPTH}"
            )));
        }
        visited.push(role.clone());

        if let Some(binding) = self.policy.role_bindings.get(role) {
            let parsed = parse_model_selector(binding)?;
            if let Some(target_role) = &parsed.role {
                let effective_effort = effort_override.or(parsed.thinking_effort);
                let mut resolved = self.resolve_role_with_depth(
                    target_role,
                    effective_effort,
                    depth.saturating_add(1),
                    visited,
                )?;
                resolved.resolved_role = Some(role.clone());
                return Ok(resolved);
            }
            let mut resolved = self.resolve_parsed_model(&parsed, binding, Some(role.clone()))?;
            if effort_override.is_some() {
                resolved.thinking_effort = effort_override;
            }
            resolved.match_kind = ModelMatchKind::RoleBinding;
            return Ok(resolved);
        }

        // No explicit binding: choose the best allowed candidate for this role's capability profile.
        let allowed = self.allowed_models();
        let chosen = pick_role_default_candidate(role, &allowed).ok_or_else(|| {
            CatalogError::ModelNotFound {
                selector: format!("@{role}"),
            }
        })?;
        let thinking_effort = effort_override
            .or_else(|| default_effort_for_role(role, chosen))
            .or_else(|| chosen.default_thinking_effort.clone());

        Ok(ResolvedModelSelection {
            model: chosen.clone(),
            thinking_effort,
            resolved_role: Some(role.clone()),
            upstream_pin: chosen.upstream_pin.clone(),
            route_suffix: chosen.route_suffix.clone(),
            match_kind: ModelMatchKind::RoleDefault,
        })
    }

    fn resolve_parsed_model(
        &self,
        parsed: &ParsedModelSelector,
        raw_selector: &str,
        resolved_role: Option<ModelRole>,
    ) -> Result<ResolvedModelSelection, CatalogError> {
        let has_openrouter_variant =
            parsed.openrouter_route_suffix.is_some() || parsed.upstream_pin.is_some();

        if has_openrouter_variant {
            if !self.policy.is_provider_allowed("openrouter") {
                return Err(CatalogError::PolicyDenied(
                    "provider `openrouter` is disabled by routing policy".to_owned(),
                ));
            }
        } else if let Some(provider) = &parsed.provider {
            if !self.policy.is_provider_allowed(provider) {
                return Err(CatalogError::PolicyDenied(format!(
                    "provider `{provider}` is disabled by routing policy"
                )));
            }
        }

        let combined_query = match &parsed.provider {
            Some(prov) => format!("{prov}/{}", parsed.model_query),
            None => parsed.model_query.clone(),
        };
        let or_query = if parsed.provider.as_deref() == Some("openrouter") {
            parsed.model_query.as_str()
        } else {
            combined_query.as_str()
        };

        // A policy can allow a route without its base model, so this comes before the allowed models.
        if let Some(suffix) = &parsed.openrouter_route_suffix {
            let found = [or_query, combined_query.as_str()]
                .into_iter()
                .find_map(|query| self.find_route(query, suffix));
            if let Some((route, base)) = found {
                if !self.policy.is_route_allowed(&route, base) {
                    return Err(CatalogError::PolicyDenied(format!(
                        "model `{raw_selector}` is excluded by enabled_models/disabled_providers policy"
                    )));
                }
                return build_selection(
                    &route,
                    parsed,
                    resolved_role,
                    ModelMatchKind::OpenRouterRouteVariant,
                );
            }
        }

        let allowed = self.allowed_models();
        if allowed.is_empty() {
            return Err(CatalogError::PolicyDenied(
                "no models are permitted by the active routing policy".to_owned(),
            ));
        }

        // Phase 0: OpenRouter route/upstream variant selectors (`:nitro`, `:free`, `@upstream`).
        // Evaluate against `openrouter` BEFORE direct provider exact matching so unprefixed
        // selectors like `anthropic/claude-sonnet-4-6:nitro` route to OpenRouter even when
        // direct `anthropic` is also permitted by policy.
        if has_openrouter_variant {
            if let Some(found) =
                find_exact_in_provider(&allowed, "openrouter", or_query).or_else(|| {
                    (parsed.provider.as_deref() == Some("openrouter"))
                        .then(|| find_exact_in_provider(&allowed, "openrouter", &combined_query))
                        .flatten()
                })
            {
                return build_selection(
                    found,
                    parsed,
                    resolved_role,
                    ModelMatchKind::OpenRouterRouteVariant,
                );
            }
            if self.matches_disallowed_model(Some("openrouter"), or_query) {
                return Err(CatalogError::PolicyDenied(format!(
                    "model `{raw_selector}` is excluded by enabled_models/disabled_providers policy"
                )));
            }
        }

        // Phase 1: Exact `provider/id` or `provider/alias` (including OpenRouter nested `org/model` ids).
        if let Some(provider) = &parsed.provider {
            if let Some(found) = find_exact_in_provider(&allowed, provider, &parsed.model_query) {
                return build_selection(
                    found,
                    parsed,
                    resolved_role,
                    if has_openrouter_variant {
                        ModelMatchKind::OpenRouterRouteVariant
                    } else {
                        ModelMatchKind::ExactProviderId
                    },
                );
            }
            // Check whether selector matches a known model that was filtered out by allowlist!
            if self.matches_disallowed_model(Some(provider), &parsed.model_query) {
                return Err(CatalogError::PolicyDenied(format!(
                    "model `{raw_selector}` is excluded by enabled_models/disabled_providers policy"
                )));
            }
        }

        // Phase 1b: Handle unprefixed OpenRouter `org/model` selectors when `provider == "openrouter"`.
        if parsed.provider.as_deref() == Some("openrouter") {
            if let Some(found) = find_exact_in_provider(&allowed, "openrouter", &combined_query)
                .or_else(|| find_exact_in_provider(&allowed, "openrouter", &parsed.model_query))
            {
                return build_selection(
                    found,
                    parsed,
                    resolved_role,
                    ModelMatchKind::OpenRouterRouteVariant,
                );
            }
        }

        // Phase 2: Exact bare model ID across allowed providers (ranked by provider_order).
        let bare_query = if parsed.provider.is_none() {
            parsed.model_query.as_str()
        } else {
            combined_query.as_str()
        };
        if let Some(found) = allowed
            .iter()
            .copied()
            .find(|model| model.id.eq_ignore_ascii_case(bare_query))
        {
            return build_selection(found, parsed, resolved_role, ModelMatchKind::ExactBareId);
        }

        // Phase 3: Exact bare alias across allowed providers.
        if let Some(found) = allowed.iter().copied().find(|model| {
            model
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(bare_query))
        }) {
            return build_selection(found, parsed, resolved_role, ModelMatchKind::ExactAlias);
        }

        // The check below ignores how a revision is spelled, so an allowed model must be found that
        // way first.
        let folded_query = revision_spelling_key(bare_query);
        if let Some(found) = allowed
            .iter()
            .copied()
            .find(|model| revision_spelling_key(&model.id) == folded_query)
        {
            return build_selection(found, parsed, resolved_role, ModelMatchKind::ExactBareId);
        }

        // Check if an exact bare match exists in the full catalog but was blocked by policy.
        if self.matches_disallowed_model(None, bare_query) {
            return Err(CatalogError::PolicyDenied(format!(
                "model `{raw_selector}` is excluded by enabled_models/disabled_providers policy"
            )));
        }

        // Restrict substring/fuzzy candidates to requested provider if explicitly named AND known
        // (or strictly to `openrouter` when an OpenRouter-only suffix/pin was specified).
        let (search_pool, match_needle): (Vec<&CatalogModel>, &str) = if has_openrouter_variant {
            let or_pool = allowed
                .iter()
                .copied()
                .filter(|model| normalize_provider_id(&model.provider) == "openrouter")
                .collect();
            let needle = if parsed.provider.as_deref() == Some("openrouter") {
                parsed.model_query.as_str()
            } else {
                bare_query
            };
            (or_pool, needle)
        } else {
            match &parsed.provider {
                Some(provider)
                    if allowed
                        .iter()
                        .any(|model| normalize_provider_id(&model.provider) == *provider) =>
                {
                    let filtered = allowed
                        .iter()
                        .copied()
                        .filter(|model| normalize_provider_id(&model.provider) == *provider)
                        .collect();
                    (filtered, parsed.model_query.as_str())
                }
                _ => (allowed, bare_query),
            }
        };

        // Phase 4: Case-insensitive substring match (preferring alias/non-dated IDs).
        if let Some(found) = best_substring_match(&search_pool, match_needle) {
            return build_selection(found, parsed, resolved_role, ModelMatchKind::Substring);
        }

        // Phase 5: Deterministic fuzzy subsequence scoring.
        if let Some(found) = best_fuzzy_match(&search_pool, match_needle) {
            return build_selection(found, parsed, resolved_role, ModelMatchKind::Fuzzy);
        }

        Err(CatalogError::ModelNotFound {
            selector: raw_selector.to_owned(),
        })
    }

    /// Find the `OpenRouter` route `query:suffix`, and its base model if the catalog has one. A
    /// route without a record of its own gets the one of the base model.
    fn find_route(
        &self,
        query: &str,
        suffix: &str,
    ) -> Option<(CatalogModel, Option<&CatalogModel>)> {
        let pool: Vec<&CatalogModel> = self.models.iter().collect();
        let base = find_exact_in_provider(&pool, "openrouter", query);
        let route_id = format!("{}:{suffix}", base.map_or(query, |model| model.id.as_str()));
        if let Some(listed) = find_exact_in_provider(&pool, "openrouter", &route_id) {
            return Some((listed.clone(), base));
        }

        let mut route = base?.clone();
        route.id = route_id;
        Some((route, base))
    }

    fn matches_disallowed_model(&self, provider: Option<&str>, query: &str) -> bool {
        let folded = revision_spelling_key(query);
        self.models.iter().any(|model| {
            let prov_ok =
                provider.is_none_or(|prov| normalize_provider_id(&model.provider) == prov);
            let id_or_alias = revision_spelling_key(&model.id) == folded
                || model
                    .aliases
                    .iter()
                    .any(|alias| alias.eq_ignore_ascii_case(query));
            prov_ok && id_or_alias && !self.policy.is_model_allowed(model)
        })
    }
}

fn build_selection(
    base: &CatalogModel,
    parsed: &ParsedModelSelector,
    resolved_role: Option<ModelRole>,
    match_kind: ModelMatchKind,
) -> Result<ResolvedModelSelection, CatalogError> {
    let mut model = base.clone();
    let is_openrouter = normalize_provider_id(&model.provider) == "openrouter";

    if let Some(suffix) = &parsed.openrouter_route_suffix {
        if !is_openrouter {
            return Err(CatalogError::InvalidArgument(format!(
                "OpenRouter route suffix `:{suffix}` is only supported for `openrouter` models, not `{}`",
                model.provider
            )));
        }
        let ending = format!(":{suffix}");
        if !model.id.to_ascii_lowercase().ends_with(&ending) {
            model.id.push_str(&ending);
        }
        model.route_suffix = Some(suffix.clone());
    }

    if let Some(upstream) = &parsed.upstream_pin {
        if !is_openrouter {
            return Err(CatalogError::InvalidArgument(format!(
                "upstream pin `@{upstream}` is only supported for `openrouter` models, not `{}`",
                model.provider
            )));
        }
        model.upstream_pin = Some(upstream.clone());
    }

    let thinking_effort = parsed
        .thinking_effort
        .clone()
        .or_else(|| model.default_thinking_effort.clone());

    Ok(ResolvedModelSelection {
        model,
        thinking_effort,
        resolved_role,
        upstream_pin: parsed.upstream_pin.clone(),
        route_suffix: parsed.openrouter_route_suffix.clone(),
        match_kind,
    })
}
