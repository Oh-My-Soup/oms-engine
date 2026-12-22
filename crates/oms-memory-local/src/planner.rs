//! Runtime-owned deterministic `PromptPlanner` & frozen `InjectionReceipt` replay
//! (RFC-0001 §4.4 Slot 2, R12, B1, Scenario 11).
//!
//! # Key Guarantees
//! - Memory modules NEVER gain [`PromptRegion::SystemInstructions`] (or [`PromptRegion::ToolDefs`])
//!   authority unless explicitly allowlisted in trusted [`PromptPlannerConfig`] AND running as
//!   [`TrustClass::TrustedStatic`].
//! - Contributions are ordered strictly by `(placement_region_rank, priority_desc, module_id, contribution_id)`
//!   — NEVER by async completion order.
//! - Deduplication by `(module_id, contribution_id)` and budget enforcement (`budget_bytes`) are
//!   100% deterministic and invariant to input permutations.
//! - Produces a [`FrozenPromptPlan`] containing `Vec<(InjectionReceipt, Vec<u8>)>` in
//!   [`DeliveryState::Frozen`] ready to persist prior to `MayHaveDispatched`.
//! - [`PromptPlanner::replay_from_frozen_receipts`] reproduces byte-for-byte identical historical
//!   prompt segments on resume WITHOUT calling `MemorySystem::retrieve_contributions`, while
//!   enforcing user deletion overrides (detecting revoked/erased receipts, invalidating the cache
//!   epoch, and rebuilding strictly from remaining authorized contributions).

use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashSet},
};

use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentDigest, ContractError, DeliveryState,
    ExecutionContextScope, InjectionReceipt, ModuleId, PromptContribution, PromptRegion, SessionId,
    ToolDescriptor, TrustClass,
};
use oms_sdk::SdkError;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::memory::scope_key;

/// Policy governing memory contributions that attempt privileged `SystemInstructions` or
/// `ToolDefs` placement without explicit trusted allowlisting (RFC-0001 §4.4 Slot 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnauthorizedSystemPlacementPolicy {
    /// Default: downgrade unauthorized `SystemInstructions`/`ToolDefs` contributions to
    /// untrusted data placed in [`PromptRegion::SessionStartMemory`].
    DowngradeToSessionStartMemory,
    /// Reject and omit unauthorized `SystemInstructions`/`ToolDefs` contributions completely.
    Reject,
}

impl UnauthorizedSystemPlacementPolicy {
    const fn as_str(self) -> &'static str {
        match self {
            Self::DowngradeToSessionStartMemory => "downgrade_to_session_start_memory",
            Self::Reject => "reject",
        }
    }
}

/// Trusted runtime configuration for [`PromptPlanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptPlannerConfig {
    /// Semantic version of the canonical prompt renderer recorded in [`InjectionReceipt`].
    pub renderer_version: Version,
    /// Modules explicitly allowlisted by trusted local config to target privileged
    /// `SystemInstructions` / `ToolDefs` regions. Empty by default (default-deny).
    /// Even allowlisted modules must also run as [`TrustClass::TrustedStatic`].
    pub trusted_system_modules: BTreeSet<ModuleId>,
    /// Handling policy for unauthorized privileged-region placement attempts.
    pub unauthorized_system_policy: UnauthorizedSystemPlacementPolicy,
    /// Current prompt cache epoch (incremented when deletion override invalidates a cached plan).
    pub cache_epoch: u64,
}

impl Default for PromptPlannerConfig {
    fn default() -> Self {
        Self {
            renderer_version: Version::new(0, 2, 0),
            trusted_system_modules: BTreeSet::new(),
            unauthorized_system_policy:
                UnauthorizedSystemPlacementPolicy::DowngradeToSessionStartMemory,
            cache_epoch: 1,
        }
    }
}

impl PromptPlannerConfig {
    /// Compute the deterministic SHA-256 [`ContentDigest`] of this planner configuration.
    #[expect(
        clippy::expect_used,
        reason = "hex of a SHA-256 output is always a valid digest"
    )]
    pub fn config_digest(&self) -> ContentDigest {
        let mut hasher = Sha256::new();
        hasher.update(b"oms-prompt-planner-config:v1\n");
        hasher.update(self.renderer_version.to_string().as_bytes());
        hasher.update(b"\n");
        hasher.update(self.unauthorized_system_policy.as_str().as_bytes());
        hasher.update(b"\n");
        for module_id in &self.trusted_system_modules {
            hasher.update(module_id.as_str().as_bytes());
            hasher.update(b"\0");
        }
        let hex_str = hex::encode(hasher.finalize());
        ContentDigest::from_hex(hex_str).expect("valid sha256 hex")
    }
}

/// Canonical deterministic rank for every [`PromptRegion`].
pub const fn placement_region_rank(region: PromptRegion) -> u8 {
    match region {
        PromptRegion::SystemInstructions => 0,
        PromptRegion::ToolDefs => 1,
        PromptRegion::SessionStartMemory => 2,
        PromptRegion::HistoricalExchanges => 3,
        PromptRegion::TurnLocalRecall => 4,
        PromptRegion::VolatileTail => 5,
        PromptRegion::CompactionEpoch => 6,
    }
}

const fn region_label(region: PromptRegion) -> &'static str {
    match region {
        PromptRegion::SystemInstructions => "system_instructions",
        PromptRegion::ToolDefs => "tool_defs",
        PromptRegion::SessionStartMemory => "session_start_memory",
        PromptRegion::HistoricalExchanges => "historical_exchanges",
        PromptRegion::TurnLocalRecall => "turn_local_recall",
        PromptRegion::VolatileTail => "volatile_tail",
        PromptRegion::CompactionEpoch => "compaction_epoch",
    }
}

/// Build a lexicographically sortable canonical ordering key encoding
/// `(placement_region_rank, priority_desc, module_id, contribution_id)`.
///
/// Sorting by this string ascending yields the EXACT same order in both Rust and SQLite.
pub fn canonical_ordering_key(
    placement: PromptRegion,
    priority: i32,
    module_id: &ModuleId,
    contribution_id: &str,
) -> String {
    let rank = placement_region_rank(placement);
    let inverted_priority = i32::MAX.abs_diff(priority);
    format!(
        "{rank:02}:{inverted_priority:010}:{}:{}",
        module_id.as_str(),
        contribution_id
    )
}

/// Deterministically render a prompt contribution into canonical bytes.
///
/// Untrusted memory contributions are framed explicitly as `<memory_contribution ...>` data
/// blocks rather than raw system instructions. The content cannot end its block or open another
/// one: the `<` of every `memory_contribution` tag in it becomes `&lt;`. Header attributes are
/// escaped completely.
pub fn render_contribution_canonical(
    placement: PromptRegion,
    module_id: &ModuleId,
    contribution_id: &str,
    provenance: &str,
    raw_content: &[u8],
) -> Vec<u8> {
    let header = format!(
        "<memory_contribution region=\"{}\" module=\"{}\" id=\"{}\" provenance=\"{}\">\n",
        region_label(placement),
        escape_attribute(module_id.as_str()),
        escape_attribute(contribution_id),
        escape_attribute(provenance)
    );
    let footer = b"\n</memory_contribution>\n";
    let mut out = Vec::with_capacity(header.len() + raw_content.len() + footer.len());
    out.extend_from_slice(header.as_bytes());
    let mut rest = raw_content;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'<' && starts_block_tag(tail) {
            out.extend_from_slice(b"&lt;");
        } else {
            out.push(byte);
        }
        rest = tail;
    }
    out.extend_from_slice(footer);
    out
}

/// Whether `text`, which follows a `<`, makes it an opening or closing `memory_contribution` tag.
/// A model also reads variants in other case or with spaces as such a tag.
fn starts_block_tag(text: &[u8]) -> bool {
    const TAG_NAME: &[u8] = b"memory_contribution";
    let text = text.trim_ascii_start();
    let text = text.strip_prefix(b"/").unwrap_or(text).trim_ascii_start();
    text.get(..TAG_NAME.len())
        .is_some_and(|name| name.eq_ignore_ascii_case(TAG_NAME))
}

fn escape_attribute(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            // A line break would end the header line.
            _ if ch.is_control() => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

/// A single canonically rendered segment inside a [`FrozenPromptPlan`] or [`ReplayResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedPromptSegment {
    pub region: PromptRegion,
    pub ordering_key: String,
    pub source_id: String,
    pub content: Vec<u8>,
    pub content_digest: ContentDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injection_id: Option<String>,
}

/// Frozen, deterministic prompt assembly output ready to persist prior to `MayHaveDispatched`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenPromptPlan {
    pub cache_epoch: u64,
    pub segments: Vec<RenderedPromptSegment>,
    pub plan_digest: ContentDigest,
    pub total_bytes: usize,
    /// `DeliveryState::Frozen` receipts paired with their exact canonical rendered bytes.
    pub frozen_receipts: Vec<(InjectionReceipt, Vec<u8>)>,
    /// Contribution IDs downgraded from privileged `SystemInstructions`/`ToolDefs` placement.
    pub downgraded_contributions: Vec<String>,
    /// Contribution IDs rejected due to unauthorized privileged placement.
    pub rejected_contributions: Vec<String>,
    /// Duplicate `(module_id, contribution_id)` contributions dropped deterministically.
    pub deduplicated_contributions: Vec<String>,
    /// Contributions omitted because adding them would exceed `budget_bytes`.
    pub budget_omitted_contributions: Vec<String>,
}

impl FrozenPromptPlan {
    /// Concatenate all rendered prompt segments in canonical order into one byte buffer.
    pub fn render_combined_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_bytes);
        for seg in &self.segments {
            out.extend_from_slice(&seg.content);
        }
        out
    }

    /// Borrow only the contribution segments (those backed by an [`InjectionReceipt`]).
    pub fn contribution_segments(&self) -> Vec<&RenderedPromptSegment> {
        self.segments
            .iter()
            .filter(|segment| segment.injection_id.is_some())
            .collect()
    }
}

/// Result of replaying historical prompt contributions from adopted [`InjectionReceipt`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayResult {
    /// Active cache epoch after replay (incremented by 1 when `cache_invalidated` is true).
    pub cache_epoch: u64,
    /// `true` iff one or more receipts were revoked/erased by a deletion override.
    pub cache_invalidated: bool,
    /// Replayed authorized segments in deterministic canonical order.
    pub segments: Vec<RenderedPromptSegment>,
    /// SHA-256 digest over all replayed authorized segments.
    pub combined_digest: ContentDigest,
    /// IDs of receipts successfully replayed verbatim from frozen bytes.
    pub replayed_injection_ids: Vec<String>,
    /// IDs of receipts omitted due to scope revocation or erased content (deletion override).
    pub revoked_injection_ids: Vec<String>,
}

impl ReplayResult {
    /// Concatenate all replayed authorized segments in canonical order.
    pub fn render_combined_bytes(&self) -> Vec<u8> {
        let total: usize = self
            .segments
            .iter()
            .map(|segment| segment.content.len())
            .sum();
        let mut out = Vec::with_capacity(total);
        for seg in &self.segments {
            out.extend_from_slice(&seg.content);
        }
        out
    }
}

/// A contribution together with the placement it was authorized for.
struct Candidate {
    effective_placement: PromptRegion,
    contribution: PromptContribution,
}

/// Runtime-owned deterministic prompt assembler and frozen-receipt replayer (RFC-0001 §4.4 Slot 2).
#[derive(Debug, Clone, Default)]
pub struct PromptPlanner {
    config: PromptPlannerConfig,
}

impl PromptPlanner {
    /// Construct a [`PromptPlanner`] with the given trusted [`PromptPlannerConfig`].
    pub fn new(config: PromptPlannerConfig) -> Self {
        Self { config }
    }

    /// Borrow the active planner configuration.
    pub fn config(&self) -> &PromptPlannerConfig {
        &self.config
    }

    /// Deterministic SHA-256 digest of the active planner configuration.
    pub fn config_digest(&self) -> ContentDigest {
        self.config.config_digest()
    }

    /// Deterministically assemble a [`FrozenPromptPlan`] from system instructions, tool
    /// definitions, memory/middleware [`PromptContribution`]s, historical canonical messages,
    /// and a strict `budget_bytes` ceiling.
    ///
    /// - Enforces RFC-0001 §4.4 Slot 2 authority isolation (unauthorized `SystemInstructions` /
    ///   `ToolDefs` contributions are downgraded or rejected).
    /// - Orders contributions deterministically by `(placement_region_rank, priority_desc, module_id, contribution_id)`.
    /// - Deduplicates by `(module_id, contribution_id)`.
    /// - Enforces `budget_bytes` deterministically.
    /// - Produces `DeliveryState::Frozen` [`InjectionReceipt`]s paired with exact rendered bytes.
    pub fn plan<F>(
        &self,
        system_instructions: &str,
        tool_defs: &[ToolDescriptor],
        contributions: Vec<PromptContribution>,
        historical_messages: &[CanonicalMessage],
        budget_bytes: usize,
        content_loader: F,
    ) -> Result<FrozenPromptPlan, SdkError>
    where
        F: FnMut(&BlobRef) -> Result<Vec<u8>, SdkError>,
    {
        self.plan_internal(
            None,
            system_instructions,
            tool_defs,
            contributions,
            historical_messages,
            budget_bytes,
            content_loader,
        )
    }

    /// Session- and branch-scoped variant of [`Self::plan`] that namespaces every generated
    /// [`InjectionReceipt::injection_id`] to `(session_id, branch_id)` while keeping
    /// `rendered_content_digest` purely content-addressed (Astra `H10`).
    ///
    /// Guarantees two independent sessions or branches consuming identical memory or middleware
    /// contributions never collide on `injection_receipts.injection_id PRIMARY KEY`, while
    /// preserving 100% deterministic `injection_id`s within the same `(session_id, branch_id)`.
    #[expect(
        clippy::too_many_arguments,
        reason = "public API mirrors `plan` plus the session and branch identifiers"
    )]
    pub fn plan_for_session<F>(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        system_instructions: &str,
        tool_defs: &[ToolDescriptor],
        contributions: Vec<PromptContribution>,
        historical_messages: &[CanonicalMessage],
        budget_bytes: usize,
        content_loader: F,
    ) -> Result<FrozenPromptPlan, SdkError>
    where
        F: FnMut(&BlobRef) -> Result<Vec<u8>, SdkError>,
    {
        self.plan_internal(
            Some((session_id, branch_id)),
            system_instructions,
            tool_defs,
            contributions,
            historical_messages,
            budget_bytes,
            content_loader,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared body of `plan` and `plan_for_session`"
    )]
    fn plan_internal<F>(
        &self,
        target_session: Option<(SessionId, BranchId)>,
        system_instructions: &str,
        tool_defs: &[ToolDescriptor],
        contributions: Vec<PromptContribution>,
        historical_messages: &[CanonicalMessage],
        budget_bytes: usize,
        mut content_loader: F,
    ) -> Result<FrozenPromptPlan, SdkError>
    where
        F: FnMut(&BlobRef) -> Result<Vec<u8>, SdkError>,
    {
        let mut base_segments: Vec<RenderedPromptSegment> = Vec::new();
        let mut base_bytes: usize = 0;

        // 1. System Instructions (trusted host authority).
        if !system_instructions.is_empty() {
            let bytes = system_instructions.as_bytes().to_vec();
            base_bytes = base_bytes.saturating_add(bytes.len());
            let digest = ContentDigest::sha256_of(&bytes);
            base_segments.push(RenderedPromptSegment {
                region: PromptRegion::SystemInstructions,
                ordering_key: "00:0000000000:__host__:system_instructions".to_owned(),
                source_id: "host:system_instructions".to_owned(),
                content: bytes,
                content_digest: digest,
                injection_id: None,
            });
        }

        // 2. Tool Definitions (deterministically sorted by tool_id).
        if !tool_defs.is_empty() {
            let mut sorted_tools: Vec<&ToolDescriptor> = tool_defs.iter().collect();
            sorted_tools.sort_by(|left, right| left.tool_id.cmp(&right.tool_id));
            let rendered_tools = serde_json::to_vec(&sorted_tools).map_err(|error| {
                SdkError::Internal(format!("failed to serialize tool_defs: {error}"))
            })?;
            base_bytes = base_bytes.saturating_add(rendered_tools.len());
            let digest = ContentDigest::sha256_of(&rendered_tools);
            base_segments.push(RenderedPromptSegment {
                region: PromptRegion::ToolDefs,
                ordering_key: "01:0000000000:__host__:tool_defs".to_owned(),
                source_id: "host:tool_defs".to_owned(),
                content: rendered_tools,
                content_digest: digest,
                injection_id: None,
            });
        }

        // 3. Historical Canonical Messages (in canonical entry order).
        for (idx, msg) in historical_messages.iter().enumerate() {
            let rendered_msg = serde_json::to_vec(msg).map_err(|error| {
                SdkError::Internal(format!("failed to serialize historical message: {error}"))
            })?;
            base_bytes = base_bytes.saturating_add(rendered_msg.len());
            let digest = ContentDigest::sha256_of(&rendered_msg);
            base_segments.push(RenderedPromptSegment {
                region: PromptRegion::HistoricalExchanges,
                ordering_key: format!("03:{idx:010}:__history__:entry_{:020}", msg.entry_id),
                source_id: format!("history:entry:{}", msg.entry_id),
                content: rendered_msg,
                content_digest: digest,
                injection_id: None,
            });
        }

        // 4. Authorize & classify contribution placements (RFC-0001 §4.4 Slot 2).
        let mut downgraded_contributions: Vec<String> = Vec::new();
        let mut rejected_contributions: Vec<String> = Vec::new();
        let mut candidates: Vec<Candidate> = Vec::with_capacity(contributions.len());

        for contribution in contributions {
            let requested = contribution.placement;
            let privileged_region = matches!(
                requested,
                PromptRegion::SystemInstructions | PromptRegion::ToolDefs
            );

            let effective_placement = if privileged_region {
                let authorized = contribution.trust_class == TrustClass::TrustedStatic
                    && self
                        .config
                        .trusted_system_modules
                        .contains(&contribution.module_identity.module_id);
                if authorized {
                    requested
                } else {
                    match self.config.unauthorized_system_policy {
                        UnauthorizedSystemPlacementPolicy::DowngradeToSessionStartMemory => {
                            downgraded_contributions.push(contribution.contribution_id.clone());
                            PromptRegion::SessionStartMemory
                        }
                        UnauthorizedSystemPlacementPolicy::Reject => {
                            rejected_contributions.push(contribution.contribution_id.clone());
                            continue;
                        }
                    }
                }
            } else {
                requested
            };

            candidates.push(Candidate {
                effective_placement,
                contribution,
            });
        }

        // 5. Deterministic stable sort BEFORE deduplication so result is 100% invariant
        //    to input shuffling, reversal, or async completion timing!
        candidates.sort_by(|left, right| {
            (
                placement_region_rank(left.effective_placement),
                Reverse(left.contribution.priority),
                left.contribution.module_identity.module_id.as_str(),
                left.contribution.contribution_id.as_str(),
                left.contribution.content_ref.as_str(),
                left.contribution.provenance.as_str(),
            )
                .cmp(&(
                    placement_region_rank(right.effective_placement),
                    Reverse(right.contribution.priority),
                    right.contribution.module_identity.module_id.as_str(),
                    right.contribution.contribution_id.as_str(),
                    right.contribution.content_ref.as_str(),
                    right.contribution.provenance.as_str(),
                ))
        });

        // 6. Deduplicate deterministically by `(module_id, contribution_id)`.
        let mut seen_keys: HashSet<(String, String)> = HashSet::new();
        let mut deduplicated_contributions: Vec<String> = Vec::new();
        let mut unique_candidates: Vec<Candidate> = Vec::with_capacity(candidates.len());

        for cand in candidates {
            let dedup_key = (
                cand.contribution
                    .module_identity
                    .module_id
                    .as_str()
                    .to_owned(),
                cand.contribution.contribution_id.clone(),
            );
            if seen_keys.insert(dedup_key) {
                unique_candidates.push(cand);
            } else {
                deduplicated_contributions.push(cand.contribution.contribution_id);
            }
        }

        // 7. Render contributions canonically, enforce `budget_bytes`, and mint `Frozen` receipts.
        let remaining_budget = budget_bytes.saturating_sub(base_bytes);
        let mut used_contrib_bytes: usize = 0;
        let mut budget_omitted_contributions: Vec<String> = Vec::new();
        let mut frozen_receipts: Vec<(InjectionReceipt, Vec<u8>)> = Vec::new();
        let mut all_segments = base_segments;
        let config_digest = self.config.config_digest();

        for cand in unique_candidates {
            let contribution = cand.contribution;
            let raw_bytes = content_loader(&contribution.content_ref)?;
            let rendered_bytes = render_contribution_canonical(
                cand.effective_placement,
                &contribution.module_identity.module_id,
                &contribution.contribution_id,
                &contribution.provenance,
                &raw_bytes,
            );

            let fits = used_contrib_bytes
                .checked_add(rendered_bytes.len())
                .is_some_and(|next| next <= remaining_budget);

            if !fits {
                budget_omitted_contributions.push(contribution.contribution_id);
                continue;
            }

            used_contrib_bytes += rendered_bytes.len();
            let rendered_digest = ContentDigest::sha256_of(&rendered_bytes);
            let rendered_ref = BlobRef::new(format!("blob:sha256:{}", rendered_digest.as_hex()))?;
            let ordering_key = canonical_ordering_key(
                cand.effective_placement,
                contribution.priority,
                &contribution.module_identity.module_id,
                &contribution.contribution_id,
            );

            let injection_id = match target_session {
                Some((session_id, branch_id)) => compute_scoped_injection_id(
                    session_id,
                    branch_id,
                    contribution.module_identity.artifact_digest.as_hex(),
                    config_digest.as_hex(),
                    &self.config.renderer_version,
                    &ordering_key,
                    rendered_digest.as_hex(),
                ),
                None => match &contribution.scope {
                    ExecutionContextScope::Session {
                        session_id,
                        branch_id,
                    } => compute_scoped_injection_id(
                        *session_id,
                        *branch_id,
                        contribution.module_identity.artifact_digest.as_hex(),
                        config_digest.as_hex(),
                        &self.config.renderer_version,
                        &ordering_key,
                        rendered_digest.as_hex(),
                    ),
                    other_scope => compute_injection_id(
                        &scope_key(other_scope),
                        contribution.module_identity.artifact_digest.as_hex(),
                        config_digest.as_hex(),
                        &self.config.renderer_version,
                        &ordering_key,
                        rendered_digest.as_hex(),
                    ),
                },
            };

            let receipt = InjectionReceipt {
                injection_id: injection_id.clone(),
                module_digest: contribution.module_identity.artifact_digest,
                config_digest: config_digest.clone(),
                renderer_version: self.config.renderer_version.clone(),
                placement: cand.effective_placement,
                ordering_key: ordering_key.clone(),
                rendered_content_ref: rendered_ref,
                rendered_content_digest: rendered_digest.clone(),
                visibility_scope: contribution.scope,
                delivery_state: DeliveryState::Frozen,
                delivered_at_unix_ms: None,
            };
            receipt.validate_delivery_invariants()?;

            all_segments.push(RenderedPromptSegment {
                region: cand.effective_placement,
                ordering_key,
                source_id: format!(
                    "contribution:{}:{}",
                    contribution.module_identity.module_id.as_str(),
                    contribution.contribution_id
                ),
                content: rendered_bytes.clone(),
                content_digest: rendered_digest,
                injection_id: Some(injection_id),
            });
            frozen_receipts.push((receipt, rendered_bytes));
        }

        // 8. Final canonical ordering across all prompt regions.
        all_segments.sort_by(|left, right| {
            (
                placement_region_rank(left.region),
                left.ordering_key.as_str(),
                left.source_id.as_str(),
            )
                .cmp(&(
                    placement_region_rank(right.region),
                    right.ordering_key.as_str(),
                    right.source_id.as_str(),
                ))
        });

        downgraded_contributions.sort();
        rejected_contributions.sort();
        deduplicated_contributions.sort();
        budget_omitted_contributions.sort();

        let total_bytes: usize = all_segments
            .iter()
            .map(|segment| segment.content.len())
            .sum();
        let plan_digest = compute_segments_digest(&all_segments);

        Ok(FrozenPromptPlan {
            cache_epoch: self.config.cache_epoch,
            segments: all_segments,
            plan_digest,
            total_bytes,
            frozen_receipts,
            downgraded_contributions,
            rejected_contributions,
            deduplicated_contributions,
            budget_omitted_contributions,
        })
    }

    /// Reproduce byte-for-byte identical historical prompt segments on session resume from
    /// canonically adopted [`InjectionReceipt`]s WITHOUT calling `MemorySystem::retrieve_contributions`
    /// (RFC-0001 §4.4 Slot 2, Scenario 11).
    ///
    /// # Deletion Override
    /// Any receipt whose `visibility_scope` is present in `revoked_scopes`, OR whose frozen blob
    /// has been erased/revoked (`blob_loader` returning `SdkError::NotFound` or
    /// `SdkError::CapabilityDenied`), is omitted from the rebuilt segments and triggers
    /// `cache_invalidated = true` with an incremented `cache_epoch`.
    pub fn replay_from_frozen_receipts<F>(
        &self,
        adopted_receipts: &[InjectionReceipt],
        revoked_scopes: &[ExecutionContextScope],
        mut blob_loader: F,
    ) -> Result<ReplayResult, SdkError>
    where
        F: FnMut(&InjectionReceipt) -> Result<Vec<u8>, SdkError>,
    {
        let mut sorted_receipts: Vec<&InjectionReceipt> = adopted_receipts.iter().collect();
        sorted_receipts.sort_by(|left, right| {
            (
                placement_region_rank(left.placement),
                left.ordering_key.as_str(),
                left.injection_id.as_str(),
            )
                .cmp(&(
                    placement_region_rank(right.placement),
                    right.ordering_key.as_str(),
                    right.injection_id.as_str(),
                ))
        });

        let mut cache_invalidated = false;
        let mut segments: Vec<RenderedPromptSegment> = Vec::new();
        let mut replayed_injection_ids: Vec<String> = Vec::new();
        let mut revoked_injection_ids: Vec<String> = Vec::new();

        for receipt in sorted_receipts {
            receipt.validate_delivery_invariants()?;
            if receipt.delivery_state != DeliveryState::CanonicallyAdopted {
                return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                    format!(
                        "replay_from_frozen_receipts requires CanonicallyAdopted receipt, got {:?} for `{}`",
                        receipt.delivery_state, receipt.injection_id
                    ),
                )));
            }

            // Deletion Override Check #1: Explicit scope revocation.
            if revoked_scopes.contains(&receipt.visibility_scope) {
                cache_invalidated = true;
                revoked_injection_ids.push(receipt.injection_id.clone());
                continue;
            }

            // Deletion Override Check #2: Erased or scope-revoked content blob in storage.
            match blob_loader(receipt) {
                Ok(bytes) => {
                    let actual_digest = ContentDigest::sha256_of(&bytes);
                    if actual_digest != receipt.rendered_content_digest {
                        return Err(SdkError::InvalidArgument(format!(
                            "frozen receipt `{}` content digest mismatch: expected {}, got {}",
                            receipt.injection_id,
                            receipt.rendered_content_digest.as_hex(),
                            actual_digest.as_hex()
                        )));
                    }

                    segments.push(RenderedPromptSegment {
                        region: receipt.placement,
                        ordering_key: receipt.ordering_key.clone(),
                        source_id: receipt.injection_id.clone(),
                        content: bytes,
                        content_digest: actual_digest,
                        injection_id: Some(receipt.injection_id.clone()),
                    });
                    replayed_injection_ids.push(receipt.injection_id.clone());
                }
                Err(SdkError::NotFound(_) | SdkError::CapabilityDenied(_)) => {
                    cache_invalidated = true;
                    revoked_injection_ids.push(receipt.injection_id.clone());
                }
                Err(other) => return Err(other),
            }
        }

        let effective_cache_epoch = if cache_invalidated {
            self.config
                .cache_epoch
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow("cache_epoch")))?
        } else {
            self.config.cache_epoch
        };

        let combined_digest = compute_segments_digest(&segments);

        Ok(ReplayResult {
            cache_epoch: effective_cache_epoch,
            cache_invalidated,
            segments,
            combined_digest,
            replayed_injection_ids,
            revoked_injection_ids,
        })
    }
}

/// Compute a deterministic, session- and branch-scoped [`InjectionReceipt::injection_id`]
/// while keeping `rendered_digest_hex` purely content-addressed (Astra `H10`).
///
/// Two independent sessions or branches rendering identical content produce disjoint
/// `injection_id`s, while the same `(session_id, branch_id)` produces bit-for-bit identical IDs.
pub fn compute_scoped_injection_id(
    session_id: SessionId,
    branch_id: BranchId,
    module_digest_hex: &str,
    config_digest_hex: &str,
    renderer_version: &Version,
    ordering_key: &str,
    rendered_digest_hex: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-injection-receipt:v2\n");
    hasher.update(session_id.as_u64().to_be_bytes());
    hasher.update(branch_id.as_u64().to_be_bytes());
    hasher.update(module_digest_hex.as_bytes());
    hasher.update(b"\n");
    hasher.update(config_digest_hex.as_bytes());
    hasher.update(b"\n");
    hasher.update(renderer_version.to_string().as_bytes());
    hasher.update(b"\n");
    hasher.update(ordering_key.as_bytes());
    hasher.update(b"\n");
    hasher.update(rendered_digest_hex.as_bytes());
    let digest_hex = hex::encode(hasher.finalize());
    format!(
        "inj:s{}:b{}:{digest_hex:.32}",
        session_id.as_u64(),
        branch_id.as_u64()
    )
}

fn compute_injection_id(
    scope_tag: &str,
    module_digest_hex: &str,
    config_digest_hex: &str,
    renderer_version: &Version,
    ordering_key: &str,
    rendered_digest_hex: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-injection-receipt:v1\n");
    hasher.update(scope_tag.as_bytes());
    hasher.update(b"\n");
    hasher.update(module_digest_hex.as_bytes());
    hasher.update(b"\n");
    hasher.update(config_digest_hex.as_bytes());
    hasher.update(b"\n");
    hasher.update(renderer_version.to_string().as_bytes());
    hasher.update(b"\n");
    hasher.update(ordering_key.as_bytes());
    hasher.update(b"\n");
    hasher.update(rendered_digest_hex.as_bytes());
    let digest_hex = hex::encode(hasher.finalize());
    format!("inj:{digest_hex:.32}")
}

#[expect(
    clippy::expect_used,
    reason = "hex of a SHA-256 output is always a valid digest"
)]
fn compute_segments_digest(segments: &[RenderedPromptSegment]) -> ContentDigest {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-prompt-segments:v1\n");
    for seg in segments {
        hasher.update([placement_region_rank(seg.region)]);
        hasher.update((seg.ordering_key.len() as u64).to_be_bytes());
        hasher.update(seg.ordering_key.as_bytes());
        hasher.update((seg.content.len() as u64).to_be_bytes());
        hasher.update(&seg.content);
    }
    let hex_str = hex::encode(hasher.finalize());
    ContentDigest::from_hex(hex_str).expect("valid sha256 hex")
}
