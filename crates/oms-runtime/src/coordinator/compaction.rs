//! Compaction of the active transcript (`/compact`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use oms_compaction_kernel::{
    CompactionKernelError, ShakeSpanItem, ShakeStage, find_valid_middle_cut,
    fits_hysteresis_budget, select_minimal_shake_stage, stage_cost, validate_span_items,
};
use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, ContentDigest, EffectLifecycleState, EngineEvent,
    JournalEntry, MessageRole, ProjectionConstraints, ProviderRequestPlan, SpanRange, ToolOutcome,
    TurnId,
};
use oms_kernel::{
    EntryKind, FencedWriteGuard, KernelError, LeaseState, MoveState as KernelMoveState,
    Revision as KernelRevision, SessionArena, WriterId as KernelWriterId,
};
use oms_memory_local::PromptPlanner;
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::{Value, json};

use super::{
    events::publish_event,
    session::{SessionCoordinator, now_unix_ms},
};
use crate::{
    error::RuntimeError,
    kernel_bridge::{digest256_from_bytes, to_kernel_branch_id},
};

mod epoch;

use epoch::{
    EPOCH_ENTRY_ID_FIELD, EPOCH_KIND, PROJECTION_FIELD, describe_projection, rebuild_projection,
};

/// Verified compaction summary returned by [`SessionCoordinator::compact_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionResult {
    pub before_tokens: u64,
    pub after_tokens: u64,
    pub messages_before: usize,
    pub messages_after: usize,
    pub stage_applied: u8,
    pub continuation_invalidated: bool,
}

/// The messages at the stages that shorten single messages, and what each message costs at every
/// stage.
struct StagedMessages {
    stage1: Vec<CanonicalMessage>,
    stage2: Vec<CanonicalMessage>,
    items: Vec<ShakeSpanItem>,
}

/// A projection that fits the budget.
struct Compacted {
    messages: Vec<CanonicalMessage>,
    stage: ShakeStage,
    tokens: u64,
}

impl SessionCoordinator {
    /// Perform coordinator-owned, Verus-verified compaction over the active transcript
    /// projection using `oms-compaction-kernel` (80% hysteresis + minimal 4-stage selection +
    /// exchange-atomic cuts) and `oms-kernel::plan_compaction`.
    ///
    /// The provider constrains the projection first: `protected_spans` stay as they are,
    /// `atomic_exchange_groups` are never split, and a message outside of
    /// `permitted_rewrite_regions` is kept word for word or dropped as a whole.
    ///
    /// Verifies `5 * after_tokens <= 4 * context_limit_tokens`, and commits the epoch atomically:
    /// an entry in the append-only canonical transcript, the projection in the journal, and the
    /// continuation invalidation (`continuation_json = NULL`). The projection is used for the
    /// following provider turns, also after a resume.
    pub async fn compact_session(
        &mut self,
        context_limit_tokens: u64,
    ) -> Result<CompactionResult, RuntimeError> {
        if context_limit_tokens == 0 {
            return Err(RuntimeError::InvalidArgument(
                "context_limit_tokens must be > 0".to_owned(),
            ));
        }
        self.reconcile_interrupted_run().await?;

        let source_messages: Vec<CanonicalMessage> = self
            .active_compacted_transcript
            .as_deref()
            .unwrap_or(&self.transcript)
            .to_vec();
        let messages_before = source_messages.len();

        if source_messages.is_empty() {
            return Ok(CompactionResult {
                before_tokens: 0,
                after_tokens: 0,
                messages_before: 0,
                messages_after: 0,
                stage_applied: ShakeStage::Stage0None.rank(),
                continuation_invalidated: false,
            });
        }

        // Identify atomic `ToolCall <-> ToolResult` exchange groups, the protected tail and what
        // the provider asks to keep.
        let mut constraints_plan = self.compaction_constraints_plan(source_messages);
        let constraints = self
            .provider
            .projection_constraints(&constraints_plan)
            .await?;
        // The stand-in for the next prompt.
        constraints_plan.messages.pop();
        let source_messages = constraints_plan.messages;
        let group_ids = exchange_group_ids(&source_messages, &constraints);
        let mut protected_flags =
            compute_protected_flags(&source_messages, &group_ids, context_limit_tokens);
        protect_provider_spans(
            &source_messages,
            &group_ids,
            &constraints.protected_spans,
            &mut protected_flags,
        );

        let staged = stage_messages(&source_messages, &group_ids, &protected_flags, &constraints)?;
        let before_tokens = stage_cost(&staged.items, ShakeStage::Stage0None).map_err(|error| {
            RuntimeError::Internal(format!("compaction stage0 cost error: {error:?}"))
        })?;
        // Already within the 80% ceiling, so nothing has to change.
        if fits_hysteresis_budget(before_tokens, context_limit_tokens) {
            return Ok(CompactionResult {
                before_tokens,
                after_tokens: before_tokens,
                messages_before,
                messages_after: messages_before,
                stage_applied: ShakeStage::Stage0None.rank(),
                continuation_invalidated: false,
            });
        }

        let compacted = compact_to_budget(
            &source_messages,
            &staged,
            self.branch_id,
            context_limit_tokens,
        )?;
        self.commit_compaction_epoch(
            &source_messages,
            before_tokens,
            compacted,
            context_limit_tokens,
        )
        .await
    }

    /// Estimated size of the history that the next request sends, as compaction measures it. The
    /// system instructions and the tool descriptions are not part of it.
    pub fn estimated_history_tokens(&self) -> u64 {
        self.active_compacted_transcript
            .as_deref()
            .unwrap_or(&self.transcript)
            .iter()
            .map(estimate_message_tokens)
            .fold(0, u64::saturating_add)
    }

    /// Persist the epoch, invalidate the persisted continuation, and use the projection from now
    /// on.
    async fn commit_compaction_epoch(
        &mut self,
        source_messages: &[CanonicalMessage],
        before_tokens: u64,
        compacted: Compacted,
        context_limit_tokens: u64,
    ) -> Result<CompactionResult, RuntimeError> {
        let source_rev = self.observed_rev;
        let messages_before = source_messages.len();
        let messages_after = compacted.messages.len();
        let persisted_cont = self.store.load_continuation(self.session_id)?;
        let continuation_invalidated = self.continuation.is_some() || persisted_cont.is_some();

        let marker_turn_id = source_messages
            .last()
            .map_or(self.next_turn_id, |msg| msg.turn_id);
        let source_span = (
            source_messages.first().map(|msg| msg.entry_id),
            source_messages.last().map(|msg| msg.entry_id),
        );
        let epoch_entry_id = self.allocate_entry_id()?;
        let epoch_message = CanonicalMessage {
            entry_id: epoch_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: marker_turn_id,
            role: MessageRole::Developer,
            content: vec![ContentBlock::Text {
                text: format!(
                    "[compaction epoch] entries {}..={} of revision {source_rev} compacted at stage {}, {messages_after} of {messages_before} messages kept",
                    source_span.0.unwrap_or_default(),
                    source_span.1.unwrap_or_default(),
                    compacted.stage.rank(),
                ),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        };
        let compaction_journal = self.make_journal_entry(
            marker_turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": EPOCH_KIND,
                "source_revision": source_rev,
                "source_span": { "start_entry": source_span.0, "end_entry": source_span.1 },
                (EPOCH_ENTRY_ID_FIELD): epoch_entry_id,
                (PROJECTION_FIELD): describe_projection(&compacted.messages, &self.transcript),
                "context_limit_tokens": context_limit_tokens,
                "before_tokens": before_tokens,
                "after_tokens": compacted.tokens,
                "messages_before": messages_before,
                "messages_after": messages_after,
                "stage_applied": compacted.stage.rank(),
                "continuation_invalidated": continuation_invalidated,
            }),
        )?;

        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![compaction_journal],
            canonical_messages: vec![epoch_message.clone()],
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            continuation_update: Some(None),
            id_counters: Some(self.current_id_counters()),
            replay_attachments: Vec::new(),
        };
        // If the caller drops this future now, the next run catches up with the commit.
        self.needs_reconciliation = true;
        let new_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.needs_reconciliation = false;
        self.observed_rev = new_rev;
        self.last_entry_id = Some(epoch_entry_id);
        self.transcript.push(epoch_message);
        self.continuation = None;
        self.active_compacted_transcript = Some(compacted.messages);

        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);

        Ok(CompactionResult {
            before_tokens,
            after_tokens: compacted.tokens,
            messages_before,
            messages_after,
            stage_applied: compacted.stage.rank(),
            continuation_invalidated,
        })
    }

    /// Use the projection of the latest compaction epoch again, if its entry in the transcript
    /// comes after `known_entry_id`. `journal` is the journal as it was stored, and the transcript
    /// must already have every recovered message.
    pub(super) fn restore_compaction_epoch(
        &mut self,
        journal: &[JournalEntry],
        known_entry_id: u64,
    ) {
        let latest = journal
            .iter()
            .filter(|entry| {
                let payload = &entry.payload_json;
                let epoch_entry_id = payload.get(EPOCH_ENTRY_ID_FIELD).and_then(Value::as_u64);
                // Older builds stored neither the entry nor the projection.
                entry.branch_id == self.branch_id
                    && payload.get("kind").and_then(Value::as_str) == Some(EPOCH_KIND)
                    && payload.get(PROJECTION_FIELD).is_some()
                    && epoch_entry_id.is_some_and(|entry_id| entry_id > known_entry_id)
            })
            .max_by_key(|entry| entry.journal_seq);
        let Some(entry) = latest else {
            return;
        };
        match rebuild_projection(&entry.payload_json, &self.transcript) {
            Some(projection) => self.active_compacted_transcript = Some(projection),
            None => publish_event(
                &self.event_tx,
                EngineEvent::Warning {
                    code: "COMPACTION_EPOCH_UNREADABLE".to_owned(),
                    message: "the last compaction of this session does not fit its transcript, so the full history is used".to_owned(),
                },
            ),
        }
    }

    /// Request that is only used to ask the provider for its constraints. It is never sent, so it
    /// takes no IDs.
    ///
    /// The next request starts with a new prompt, so a stand-in for that prompt is added at the
    /// end. Without it, a run that ended after a tool result would look unfinished, and the
    /// provider would protect all of it.
    fn compaction_constraints_plan(
        &self,
        mut messages: Vec<CanonicalMessage>,
    ) -> ProviderRequestPlan {
        messages.push(CanonicalMessage {
            entry_id: self.next_entry_id,
            parent_entry_id: self.last_entry_id,
            turn_id: self.next_turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: "next prompt".to_owned(),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        });
        ProviderRequestPlan {
            session_id: self.session_id,
            branch_id: self.branch_id,
            run_id: self.next_run_id,
            turn_id: self.next_turn_id,
            attempt_id: self.next_attempt_id,
            model: self.model.clone(),
            messages,
            tools: self.tools.descriptors(),
            rendered_contributions: Vec::new(),
            replay_attachments: self.replay_attachments.clone(),
            continuation: None,
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: self.authorization_domain.clone(),
            plan_digest: ContentDigest::sha256_of(b"pending"),
        }
    }
}

/// Build the messages of stages 1 and 2 and the verified [`ShakeSpanItem`]s.
fn stage_messages(
    source_messages: &[CanonicalMessage],
    group_ids: &[u64],
    protected_flags: &[bool],
    constraints: &ProjectionConstraints,
) -> Result<StagedMessages, RuntimeError> {
    let mut result = StagedMessages {
        stage1: Vec::with_capacity(source_messages.len()),
        stage2: Vec::with_capacity(source_messages.len()),
        items: Vec::with_capacity(source_messages.len()),
    };
    for (idx, ((msg, &protected), &exchange_group_id)) in source_messages
        .iter()
        .zip(protected_flags)
        .zip(group_ids)
        .enumerate()
    {
        let base_tokens = estimate_message_tokens(msg);
        let (stage1, stage1_tokens, stage2, stage2_tokens) =
            if protected || !may_rewrite(msg, constraints) {
                (msg.clone(), base_tokens, msg.clone(), base_tokens)
            } else {
                let candidate_stage1 = compact_stage1_prune_tool_outputs(msg);
                let candidate_stage1_tokens = estimate_message_tokens(&candidate_stage1);
                let (stage1, stage1_tokens) = if candidate_stage1_tokens < base_tokens {
                    (candidate_stage1, candidate_stage1_tokens)
                } else {
                    (msg.clone(), base_tokens)
                };
                let candidate_stage2 = compact_stage2_fold_reasoning(&stage1);
                let candidate_stage2_tokens = estimate_message_tokens(&candidate_stage2);
                let (stage2, stage2_tokens) = if candidate_stage2_tokens < stage1_tokens {
                    (candidate_stage2, candidate_stage2_tokens)
                } else {
                    (stage1.clone(), stage1_tokens)
                };
                (stage1, stage1_tokens, stage2, stage2_tokens)
            };
        result.stage1.push(stage1);
        result.stage2.push(stage2);
        result.items.push(ShakeSpanItem {
            turn_idx: idx,
            exchange_group_id,
            protected,
            base_tokens,
            stage1_tokens,
            stage2_tokens,
            stage3_tokens: if protected {
                base_tokens
            } else {
                stage2_tokens / 4
            },
        });
    }

    if !validate_span_items(&result.items) {
        return Err(RuntimeError::Internal(
            "compaction span items failed ShakeSpanItem invariant validation".to_owned(),
        ));
    }
    Ok(result)
}

/// Build the projection of the mildest stage that the verified `select_minimal_shake_stage` finds.
/// Summaries take tokens too, so if the real projection is still too large, the next stronger
/// kind of stage follows.
fn compact_to_budget(
    source_messages: &[CanonicalMessage],
    staged: &StagedMessages,
    branch_id: BranchId,
    context_limit_tokens: u64,
) -> Result<Compacted, RuntimeError> {
    let (mut stage, _) = select_minimal_shake_stage(&staged.items, context_limit_tokens).map_err(
        |error| match error {
            CompactionKernelError::BudgetInfeasible => {
                RuntimeError::Kernel(KernelError::CompactionBudgetInfeasible)
            }
            other => {
                RuntimeError::Internal(format!("compaction stage selection failed: {other:?}"))
            }
        },
    )?;
    loop {
        let messages = match stage {
            ShakeStage::Stage0None => source_messages.to_vec(),
            ShakeStage::Stage1PruneOldToolOutputs => staged.stage1.clone(),
            ShakeStage::Stage2FoldThinkingTraces => staged.stage2.clone(),
            ShakeStage::Stage3SummarizeMiddleSpan => build_stage3_middle_span_projection(
                &staged.stage2,
                &staged.items,
                branch_id,
                context_limit_tokens,
            )?,
            ShakeStage::Stage4AggressiveTailOnly => build_stage4_tail_only_projection(
                &staged.stage2,
                &staged.items,
                context_limit_tokens,
            ),
        };
        let tokens = messages.iter().map(estimate_message_tokens).sum();
        if fits_hysteresis_budget(tokens, context_limit_tokens) {
            return Ok(Compacted {
                messages,
                stage,
                tokens,
            });
        }
        stage = match stage {
            ShakeStage::Stage0None => ShakeStage::Stage1PruneOldToolOutputs,
            ShakeStage::Stage1PruneOldToolOutputs => ShakeStage::Stage2FoldThinkingTraces,
            ShakeStage::Stage2FoldThinkingTraces => ShakeStage::Stage3SummarizeMiddleSpan,
            ShakeStage::Stage3SummarizeMiddleSpan => ShakeStage::Stage4AggressiveTailOnly,
            ShakeStage::Stage4AggressiveTailOnly => {
                return Err(RuntimeError::Kernel(
                    KernelError::CompactionBudgetInfeasible,
                ));
            }
        };
    }
}

fn contains_entry(spans: &[SpanRange], entry_id: u64) -> bool {
    spans
        .iter()
        .any(|span| (span.start_entry..=span.end_entry).contains(&entry_id))
}

/// Whether the provider lets a compaction change the content of `msg`. A provider that names
/// neither protected spans nor rewrite regions has no rule about it.
fn may_rewrite(msg: &CanonicalMessage, constraints: &ProjectionConstraints) -> bool {
    (constraints.protected_spans.is_empty() && constraints.permitted_rewrite_regions.is_empty())
        || contains_entry(&constraints.permitted_rewrite_regions, msg.entry_id)
}

/// Number the groups of messages that must stay together: each tool call with its results, and the
/// groups that the provider names. A group covers everything between its first and its last
/// message, and groups that overlap are one. `0` is a message on its own.
fn exchange_group_ids(
    messages: &[CanonicalMessage],
    constraints: &ProjectionConstraints,
) -> Vec<u64> {
    let mut own_spans: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for (index, group) in assign_atomic_exchange_groups(messages)
        .into_iter()
        .enumerate()
    {
        if group != 0 {
            own_spans.entry(group).or_insert((index, index)).1 = index;
        }
    }
    let mut spans: Vec<(usize, usize)> = own_spans.into_values().collect();

    let index_by_entry: HashMap<u64, usize> = messages
        .iter()
        .enumerate()
        .map(|(index, msg)| (msg.entry_id, index))
        .collect();
    for group in &constraints.atomic_exchange_groups {
        let members: BTreeSet<usize> = group
            .iter()
            .filter_map(|entry_id| index_by_entry.get(entry_id).copied())
            .collect();
        if let (Some(&first), Some(&last)) = (members.first(), members.last()) {
            spans.push((first, last));
        }
    }
    spans.sort_unstable();

    let mut group_ids = vec![0u64; messages.len()];
    let mut group_id = 0u64;
    let mut covered_to: Option<usize> = None;
    for (first, last) in spans {
        if covered_to.is_none_or(|end| first > end) {
            group_id = group_id.saturating_add(1);
        }
        covered_to = covered_to.max(Some(last));
        for slot in group_ids
            .iter_mut()
            .take(last.saturating_add(1))
            .skip(first)
        {
            *slot = group_id;
        }
    }
    group_ids
}

/// Protect the messages in `spans`, and the whole exchange of each of them.
fn protect_provider_spans(
    messages: &[CanonicalMessage],
    group_ids: &[u64],
    spans: &[SpanRange],
    protected: &mut [bool],
) {
    for (msg, flag) in messages.iter().zip(protected.iter_mut()) {
        *flag |= contains_entry(spans, msg.entry_id);
    }
    let protected_groups: BTreeSet<u64> = group_ids
        .iter()
        .zip(protected.iter())
        .filter(|(group_id, flag)| **group_id != 0 && **flag)
        .map(|(group_id, _)| *group_id)
        .collect();
    for (group_id, flag) in group_ids.iter().zip(protected.iter_mut()) {
        *flag |= protected_groups.contains(group_id);
    }
}

fn estimate_message_tokens(msg: &CanonicalMessage) -> u64 {
    let bytes = serde_json::to_vec(msg).map_or(0, |encoded| encoded.len() as u64);
    bytes.div_ceil(4).saturating_add(4)
}

fn assign_atomic_exchange_groups(messages: &[CanonicalMessage]) -> Vec<u64> {
    let mut groups = vec![0u64; messages.len()];
    let mut next_group_id = 1u64;
    let mut open_tool_group: Option<u64> = None;

    for (msg, group) in messages.iter().zip(&mut groups) {
        let has_tool_call = msg.role == MessageRole::Assistant
            && msg
                .content
                .iter()
                .any(|block| matches!(block, ContentBlock::ToolCall(_)));
        if has_tool_call {
            let gid = next_group_id;
            next_group_id = next_group_id.saturating_add(1);
            *group = gid;
            open_tool_group = Some(gid);
        } else if msg.role == MessageRole::Tool {
            if let Some(gid) = open_tool_group.take() {
                *group = gid;
            }
        } else {
            open_tool_group = None;
        }
    }

    groups
}

fn compute_protected_flags(
    messages: &[CanonicalMessage],
    group_ids: &[u64],
    context_limit_tokens: u64,
) -> Vec<bool> {
    let mut protected = vec![false; messages.len()];
    let Some(&tail_gid) = group_ids.last() else {
        return protected;
    };

    // Protect the most recent complete atomic exchange at the tail!
    if tail_gid != 0 {
        for (flag, &gid) in protected.iter_mut().zip(group_ids) {
            if gid == tail_gid {
                *flag = true;
            }
        }
    } else if let Some(last_flag) = protected.last_mut() {
        *last_flag = true;
    }

    // Also protect System instructions when adding them keeps protected tokens within 80% ceiling.
    let mut protected_tokens: u64 = messages
        .iter()
        .zip(&protected)
        .filter(|(_, flag)| **flag)
        .map(|(msg, _)| estimate_message_tokens(msg))
        .sum();

    for (msg, flag) in messages.iter().zip(&mut protected) {
        if !*flag && msg.role == MessageRole::System {
            let cost = estimate_message_tokens(msg);
            if let Some(next_total) = protected_tokens.checked_add(cost) {
                if fits_hysteresis_budget(next_total, context_limit_tokens) {
                    *flag = true;
                    protected_tokens = next_total;
                }
            }
        }
    }

    protected
}

fn compact_stage1_prune_tool_outputs(msg: &CanonicalMessage) -> CanonicalMessage {
    if msg.role != MessageRole::Tool {
        return msg.clone();
    }
    let mut cloned = msg.clone();
    for block in &mut cloned.content {
        if let ContentBlock::ToolResult(ref mut res) = block {
            if let ToolOutcome::Completed { ref mut output } = res.outcome {
                let raw_text_len: usize = output
                    .content_blocks
                    .iter()
                    .map(|content| match content {
                        ContentBlock::Text { text } => text.len(),
                        _ => 0,
                    })
                    .sum();
                if raw_text_len > 64 || !output.details_json.is_null() {
                    output.content_blocks = vec![ContentBlock::Text {
                        text: format!("[compacted tool output: {}]", res.tool_name),
                    }];
                    output.details_json = Value::Null;
                }
            }
        }
    }
    cloned
}

fn compact_stage2_fold_reasoning(msg: &CanonicalMessage) -> CanonicalMessage {
    let has_reasoning = msg
        .content
        .iter()
        .any(|block| matches!(block, ContentBlock::Reasoning { .. }));
    if !has_reasoning {
        return msg.clone();
    }
    let mut cloned = msg.clone();
    cloned
        .content
        .retain(|block| !matches!(block, ContentBlock::Reasoning { .. }));
    if cloned.content.is_empty() {
        cloned.content.push(ContentBlock::Text {
            text: "[compacted reasoning]".to_owned(),
        });
    }
    cloned
}

fn build_compaction_summary_message(
    dropped: &[&CanonicalMessage],
    fallback_entry_id: u64,
    fallback_turn_id: TurnId,
) -> CanonicalMessage {
    let entry_id = dropped
        .first()
        .map_or(fallback_entry_id.max(1), |msg| msg.entry_id);
    let turn_id = dropped.first().map_or(fallback_turn_id, |msg| msg.turn_id);
    let summary_text = format!(
        "[compacted {} earlier transcript message(s) (entries {}..={})]",
        dropped.len(),
        dropped.first().map_or(entry_id, |msg| msg.entry_id),
        dropped.last().map_or(entry_id, |msg| msg.entry_id),
    );
    CanonicalMessage {
        entry_id,
        parent_entry_id: None,
        turn_id,
        role: MessageRole::Developer,
        content: vec![ContentBlock::Text { text: summary_text }],
        created_at_unix_ms: now_unix_ms(),
        injection_receipts: Vec::new(),
    }
}

fn build_stage3_middle_span_projection(
    messages: &[CanonicalMessage],
    shake_items: &[ShakeSpanItem],
    branch_id: BranchId,
    context_limit_tokens: u64,
) -> Result<Vec<CanonicalMessage>, RuntimeError> {
    let Some(first_msg) = messages.first() else {
        return Ok(Vec::new());
    };

    // Build a verified `oms_kernel::SessionArena` to validate atomic exchange-group cuts
    // through `oms_kernel::plan_compaction`!
    let k_branch = to_kernel_branch_id(branch_id);
    let writer = KernelWriterId::new(1);
    let lease = LeaseState {
        holder: writer,
        epoch: oms_kernel::LeaseEpoch::new(1),
        is_valid: true,
    };
    let mut arena = SessionArena::new(KernelRevision::new(0));
    let mut prev_idx: Option<usize> = None;

    for (msg, item) in messages.iter().zip(shake_items) {
        let kind = match msg.role {
            MessageRole::User => EntryKind::UserTurn,
            MessageRole::Assistant => EntryKind::AssistantTurn,
            MessageRole::Tool => EntryKind::ToolExchange,
            MessageRole::System | MessageRole::Developer => EntryKind::Root,
        };
        let digest = digest256_from_bytes(&serde_json::to_vec(msg).unwrap_or_default());
        let guard = FencedWriteGuard {
            expected_rev: arena.revision(),
            writer_id: writer,
            expected_epoch: lease.epoch,
        };
        let pushed_idx = arena.append_fenced(
            prev_idx,
            k_branch,
            kind,
            digest,
            item.stage2_tokens,
            item.exchange_group_id,
            item.protected,
            &lease,
            KernelMoveState::Active,
            &guard,
        )?;
        prev_idx = Some(pushed_idx);
    }

    let tip = messages.len() - 1;
    let stub_msg =
        build_compaction_summary_message(&[first_msg], first_msg.entry_id, first_msg.turn_id);
    let summary_cost = estimate_message_tokens(&stub_msg).saturating_add(4);

    if let Ok(plan) = oms_kernel::plan_compaction(
        &arena,
        tip,
        arena.revision(),
        context_limit_tokens,
        summary_cost,
    ) {
        let retained_set: BTreeSet<usize> = plan.retained_indices.iter().copied().collect();
        let dropped: Vec<&CanonicalMessage> = messages
            .iter()
            .enumerate()
            .filter(|(i, _)| !retained_set.contains(i))
            .map(|(_, msg)| msg)
            .collect();
        let retained: Vec<&CanonicalMessage> = plan
            .retained_indices
            .iter()
            .map(|&idx| {
                messages.get(idx).ok_or_else(|| {
                    RuntimeError::Internal("compaction plan index out of range".to_owned())
                })
            })
            .collect::<Result<_, _>>()?;

        let mut out = Vec::with_capacity(retained.len() + 1);
        if !dropped.is_empty() {
            let summary_msg =
                build_compaction_summary_message(&dropped, first_msg.entry_id, first_msg.turn_id);
            let retained_tokens: u64 = retained
                .iter()
                .map(|msg| estimate_message_tokens(msg))
                .sum();
            let sum_tokens = estimate_message_tokens(&summary_msg);
            if fits_hysteresis_budget(
                retained_tokens.saturating_add(sum_tokens),
                context_limit_tokens,
            ) {
                out.push(summary_msg);
            }
        }
        out.extend(retained.into_iter().cloned());
        return Ok(out);
    }

    // Fallback to verified `oms_compaction_kernel::find_valid_middle_cut` if summary cost
    // prevented `plan_compaction` from admitting a summary stub.
    let desired = messages.len() / 2;
    let cut =
        find_valid_middle_cut(shake_items, 0, desired, messages.len()).unwrap_or(messages.len());
    let mut out = Vec::new();
    for (idx, (msg, item)) in messages.iter().zip(shake_items).enumerate() {
        if idx >= cut || item.protected {
            out.push(msg.clone());
        }
    }
    Ok(out)
}

fn build_stage4_tail_only_projection(
    messages: &[CanonicalMessage],
    shake_items: &[ShakeSpanItem],
    context_limit_tokens: u64,
) -> Vec<CanonicalMessage> {
    let mut retained = Vec::new();
    let mut dropped = Vec::new();
    for (msg, item) in messages.iter().zip(shake_items) {
        if item.protected {
            retained.push(msg.clone());
        } else {
            dropped.push(msg);
        }
    }

    if let Some(first_dropped) = dropped.first() {
        let summary_msg = build_compaction_summary_message(
            &dropped,
            first_dropped.entry_id,
            first_dropped.turn_id,
        );
        let retained_tokens: u64 = retained.iter().map(estimate_message_tokens).sum();
        let sum_tokens = estimate_message_tokens(&summary_msg);
        if fits_hysteresis_budget(
            retained_tokens.saturating_add(sum_tokens),
            context_limit_tokens,
        ) {
            let mut out = Vec::with_capacity(retained.len() + 1);
            out.push(summary_msg);
            out.extend(retained);
            return out;
        }
    }

    retained
}

#[cfg(test)]
mod tests {
    use oms_contracts::{LogicalCallId, ToolOutput, ToolResultBlock};

    use super::*;

    fn text_msg(entry_id: u64, role: MessageRole, text: &str) -> CanonicalMessage {
        CanonicalMessage {
            entry_id,
            parent_entry_id: entry_id.checked_sub(1).filter(|&parent| parent > 0),
            turn_id: TurnId::new(entry_id),
            role,
            content: vec![ContentBlock::Text {
                text: text.to_owned(),
            }],
            created_at_unix_ms: 1_750_000_000_000 + entry_id,
            injection_receipts: Vec::new(),
        }
    }

    fn short_tool_result_with_long_name(entry_id: u64) -> CanonicalMessage {
        CanonicalMessage {
            entry_id,
            parent_entry_id: entry_id.checked_sub(1).filter(|&parent| parent > 0),
            turn_id: TurnId::new(entry_id),
            role: MessageRole::Tool,
            content: vec![ContentBlock::ToolResult(ToolResultBlock {
                logical_call_id: LogicalCallId::new(entry_id),
                provider_call_id: None,
                provider_item_id: None,
                tool_name:
                    "org_namespace_subsystem_extremely_verbose_tool_identifier_that_bloats_pruned_placeholder"
                        .to_owned(),
                outcome: ToolOutcome::Completed {
                    output: ToolOutput {
                        content_blocks: vec![ContentBlock::Text {
                            text: "ok".to_owned(),
                        }],
                        artifacts: Vec::new(),
                        details_json: json!(true),
                        is_error: false,
                    },
                },
            })],
            created_at_unix_ms: 1_750_000_000_000 + entry_id,
            injection_receipts: Vec::new(),
        }
    }

    #[test]
    fn stage_messages_preserves_exact_token_correspondence_and_skips_bloated_rewrites() {
        let tiny_reasoning = CanonicalMessage {
            entry_id: 2,
            parent_entry_id: Some(1),
            turn_id: TurnId::new(2),
            role: MessageRole::Assistant,
            content: vec![ContentBlock::Reasoning {
                text: String::new(),
                signature: None,
            }],
            created_at_unix_ms: 1_750_000_000_002,
            injection_receipts: Vec::new(),
        };
        let messages = vec![
            short_tool_result_with_long_name(1),
            tiny_reasoning,
            text_msg(3, MessageRole::User, "protected tail"),
        ];
        let groups = vec![0, 0, 0];
        let protected = vec![false, false, true];
        let staged = stage_messages(
            &messages,
            &groups,
            &protected,
            &ProjectionConstraints::default(),
        )
        .unwrap();

        for (idx, item) in staged.items.iter().enumerate() {
            assert_eq!(
                item.stage1_tokens,
                estimate_message_tokens(&staged.stage1[idx]),
                "stage1_tokens must match actual staged.stage1[{idx}] tokens"
            );
            assert_eq!(
                item.stage2_tokens,
                estimate_message_tokens(&staged.stage2[idx]),
                "stage2_tokens must match actual staged.stage2[{idx}] tokens"
            );
            assert!(item.stage1_tokens <= item.base_tokens);
            assert!(item.stage2_tokens <= item.stage1_tokens);
        }
    }

    #[test]
    fn bloated_stage1_tool_output_does_not_skip_stage2_or_force_stage4_history_loss() {
        let reasoning_turn = CanonicalMessage {
            entry_id: 1,
            parent_entry_id: None,
            turn_id: TurnId::new(1),
            role: MessageRole::Assistant,
            content: vec![
                ContentBlock::Reasoning {
                    text: "r".repeat(600),
                    signature: None,
                },
                ContentBlock::Text {
                    text: "answer".to_owned(),
                },
            ],
            created_at_unix_ms: 1_750_000_000_001,
            injection_receipts: Vec::new(),
        };
        let prunable_large_tool = CanonicalMessage {
            entry_id: 2,
            parent_entry_id: Some(1),
            turn_id: TurnId::new(2),
            role: MessageRole::Tool,
            content: vec![ContentBlock::ToolResult(ToolResultBlock {
                logical_call_id: LogicalCallId::new(2),
                provider_call_id: None,
                provider_item_id: None,
                tool_name: "read".to_owned(),
                outcome: ToolOutcome::Completed {
                    output: ToolOutput {
                        content_blocks: vec![ContentBlock::Text {
                            text: "x".repeat(200),
                        }],
                        artifacts: Vec::new(),
                        details_json: Value::Null,
                        is_error: false,
                    },
                },
            })],
            created_at_unix_ms: 1_750_000_000_002,
            injection_receipts: Vec::new(),
        };
        let bloated_tool_1 = short_tool_result_with_long_name(3);
        let bloated_tool_2 = short_tool_result_with_long_name(4);
        let tail = text_msg(5, MessageRole::User, "latest turn");
        let messages = vec![
            reasoning_turn,
            prunable_large_tool,
            bloated_tool_1,
            bloated_tool_2,
            tail,
        ];
        let groups = vec![0; messages.len()];
        let protected = vec![false, false, false, false, true];

        let staged = stage_messages(
            &messages,
            &groups,
            &protected,
            &ProjectionConstraints::default(),
        )
        .unwrap();

        // Case 1: Pick a budget whose 80% ceiling fits `sum(item.stage1_tokens)` (which equals
        // real Stage 1 once bloated rewrites are avoided, and fooled the clamped kernel into
        // picking Stage 1 while real bloated Stage 1 overflowed and jumped straight to Stage 3).
        let planned_stage1: u64 = staged.items.iter().map(|item| item.stage1_tokens).sum();
        let stage1_limit = (planned_stage1.saturating_mul(100) / 80).saturating_add(2);
        let compacted_s1 = compact_to_budget(&messages, &staged, BranchId::new(1), stage1_limit)
            .expect("stage 1/2 compaction must succeed without dropping turns");
        assert!(
            matches!(
                compacted_s1.stage,
                ShakeStage::Stage1PruneOldToolOutputs | ShakeStage::Stage2FoldThinkingTraces
            ),
            "must stay in Stage 1 or Stage 2 instead of skipping to Stage 3/4, got {:?}",
            compacted_s1.stage
        );
        assert_eq!(compacted_s1.messages.len(), messages.len());

        // Case 2: Pick a tighter budget where Stage 3's kernel-planned suffix (entries 3, 4, 5 +
        // summary) fits based on `item.stage2_tokens`, proving Stage 3 does not spuriously
        // escalate to Stage 4 due to clamped bloated messages.
        let planned_suffix: u64 = staged.items[2..]
            .iter()
            .map(|item| item.stage2_tokens)
            .sum();
        let stub = build_compaction_summary_message(&[&messages[0]], 1, TurnId::new(1));
        let needed = planned_suffix
            .saturating_add(estimate_message_tokens(&stub))
            .saturating_add(8);
        let stage3_limit = (needed.saturating_mul(100) / 80).saturating_add(2);
        let compacted_s3 = compact_to_budget(&messages, &staged, BranchId::new(1), stage3_limit)
            .expect("stage 3 compaction must succeed");
        assert_eq!(
            compacted_s3.stage,
            ShakeStage::Stage3SummarizeMiddleSpan,
            "Stage 3 must keep valid unprotected suffix instead of escalating to Stage 4"
        );
        assert!(
            compacted_s3.messages.iter().any(|msg| msg.entry_id == 3),
            "unprotected suffix entry 3 must be retained in Stage 3"
        );
    }
}
