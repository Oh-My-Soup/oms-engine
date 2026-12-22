//! Compaction of the active transcript (`/compact`).

use std::collections::BTreeSet;

use oms_compaction_kernel::{
    ShakeSpanItem, ShakeStage, find_valid_middle_cut, fits_hysteresis_budget,
    select_minimal_shake_stage, stage_cost, validate_span_items,
};
use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, EffectLifecycleState, MessageRole, ToolOutcome,
    TurnId,
};
use oms_kernel::{
    EntryKind, FencedWriteGuard, KernelError, LeaseState, MoveState as KernelMoveState,
    Revision as KernelRevision, SessionArena, WriterId as KernelWriterId,
};
use oms_memory_local::PromptPlanner;
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::{Value, json};

use super::session::{SessionCoordinator, now_unix_ms};
use crate::{
    error::RuntimeError,
    kernel_bridge::{digest256_from_bytes, to_kernel_branch_id},
};

/// Verified compaction summary returned by [`SessionCoordinator::compact_session`] (`H27`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionResult {
    pub before_tokens: u64,
    pub after_tokens: u64,
    pub messages_before: usize,
    pub messages_after: usize,
    pub stage_applied: u8,
    pub continuation_invalidated: bool,
}

impl SessionCoordinator {
    /// Perform coordinator-owned, Verus-verified compaction over the active transcript
    /// projection using `oms-compaction-kernel` (80% hysteresis + minimal 4-stage selection +
    /// exchange-atomic cuts) and `oms-kernel::plan_compaction` (`H27`).
    ///
    /// Verifies `5 * after_tokens <= 4 * context_limit_tokens`, persists an atomic compaction
    /// marker journal entry with continuation invalidation (`continuation_json = NULL`), and
    /// activates the compacted overlay for subsequent provider turns while leaving the append-only
    /// canonical transcript intact.
    pub async fn compact_session(
        &mut self,
        context_limit_tokens: u64,
    ) -> Result<CompactionResult, RuntimeError> {
        if context_limit_tokens == 0 {
            return Err(RuntimeError::InvalidArgument(
                "context_limit_tokens must be > 0".to_owned(),
            ));
        }

        let source_rev = self.observed_rev;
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

        // 1. Identify atomic `ToolCall <-> ToolResult` exchange groups and protected tail.
        let group_ids = assign_atomic_exchange_groups(&source_messages);
        let protected_flags =
            compute_protected_flags(&source_messages, &group_ids, context_limit_tokens);

        // 2. Build progressive stage-1/2/3 candidate projections & verified `ShakeSpanItem`s.
        let mut stage1_messages = Vec::with_capacity(messages_before);
        let mut stage2_messages = Vec::with_capacity(messages_before);
        let mut shake_items = Vec::with_capacity(messages_before);

        for (idx, ((msg, &protected), &exchange_group_id)) in source_messages
            .iter()
            .zip(&protected_flags)
            .zip(&group_ids)
            .enumerate()
        {
            let base_tokens = estimate_message_tokens(msg);

            let s1_msg = if protected {
                msg.clone()
            } else {
                compact_stage1_prune_tool_outputs(msg)
            };
            let s1_tokens = if protected {
                base_tokens
            } else {
                estimate_message_tokens(&s1_msg).min(base_tokens)
            };

            let s2_msg = if protected {
                msg.clone()
            } else {
                compact_stage2_fold_reasoning(&s1_msg)
            };
            let s2_tokens = if protected {
                base_tokens
            } else {
                estimate_message_tokens(&s2_msg).min(s1_tokens)
            };

            let s3_tokens = if protected {
                base_tokens
            } else {
                (s2_tokens / 4).min(s2_tokens)
            };

            stage1_messages.push(s1_msg);
            stage2_messages.push(s2_msg);
            shake_items.push(ShakeSpanItem {
                turn_idx: idx,
                exchange_group_id,
                protected,
                base_tokens,
                stage1_tokens: s1_tokens,
                stage2_tokens: s2_tokens,
                stage3_tokens: s3_tokens,
            });
        }

        if !validate_span_items(&shake_items) {
            return Err(RuntimeError::Internal(
                "compaction span items failed ShakeSpanItem invariant validation".to_owned(),
            ));
        }

        let before_tokens = stage_cost(&shake_items, ShakeStage::Stage0None).map_err(|error| {
            RuntimeError::Internal(format!("compaction stage0 cost error: {error:?}"))
        })?;

        // Already within 80% hysteresis ceiling: no compaction mutation needed.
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

        // 3. Select minimal stage via Verus-verified `oms_compaction_kernel::select_minimal_shake_stage`.
        let (selected_stage, _) = select_minimal_shake_stage(&shake_items, context_limit_tokens)
            .map_err(|_| RuntimeError::Kernel(KernelError::CompactionBudgetInfeasible))?;

        let (mut compacted_messages, mut applied_stage) = match selected_stage {
            ShakeStage::Stage0None => (source_messages.clone(), ShakeStage::Stage0None),
            ShakeStage::Stage1PruneOldToolOutputs => (
                stage1_messages.clone(),
                ShakeStage::Stage1PruneOldToolOutputs,
            ),
            ShakeStage::Stage2FoldThinkingTraces => (
                stage2_messages.clone(),
                ShakeStage::Stage2FoldThinkingTraces,
            ),
            ShakeStage::Stage3SummarizeMiddleSpan => {
                let summarized = build_stage3_middle_span_projection(
                    &stage2_messages,
                    &shake_items,
                    self.branch_id,
                    context_limit_tokens,
                )?;
                (summarized, ShakeStage::Stage3SummarizeMiddleSpan)
            }
            ShakeStage::Stage4AggressiveTailOnly => {
                let tail_only = build_stage4_tail_only_projection(
                    &stage2_messages,
                    &shake_items,
                    context_limit_tokens,
                );
                (tail_only, ShakeStage::Stage4AggressiveTailOnly)
            }
        };

        let mut after_tokens: u64 = compacted_messages.iter().map(estimate_message_tokens).sum();

        // Escalate cleanly if realized summary wrapper tokens slightly exceed 80% budget.
        if !fits_hysteresis_budget(after_tokens, context_limit_tokens)
            && applied_stage.rank() < ShakeStage::Stage3SummarizeMiddleSpan.rank()
        {
            compacted_messages = build_stage3_middle_span_projection(
                &stage2_messages,
                &shake_items,
                self.branch_id,
                context_limit_tokens,
            )?;
            applied_stage = ShakeStage::Stage3SummarizeMiddleSpan;
            after_tokens = compacted_messages.iter().map(estimate_message_tokens).sum();
        }
        if !fits_hysteresis_budget(after_tokens, context_limit_tokens)
            && applied_stage.rank() < ShakeStage::Stage4AggressiveTailOnly.rank()
        {
            compacted_messages = build_stage4_tail_only_projection(
                &stage2_messages,
                &shake_items,
                context_limit_tokens,
            );
            applied_stage = ShakeStage::Stage4AggressiveTailOnly;
            after_tokens = compacted_messages.iter().map(estimate_message_tokens).sum();
        }

        // Hard mathematical invariant verification: `5 * after_tokens <= 4 * context_limit_tokens`.
        if !fits_hysteresis_budget(after_tokens, context_limit_tokens) {
            return Err(RuntimeError::Kernel(
                KernelError::CompactionBudgetInfeasible,
            ));
        }

        let messages_after = compacted_messages.len();
        let persisted_cont = self.store.load_continuation(self.session_id)?;
        let continuation_invalidated = self.continuation.is_some() || persisted_cont.is_some();

        // 4. Persist atomic compaction marker journal entry & invalidate persisted continuation!
        let marker_turn_id = source_messages
            .last()
            .map_or(self.next_turn_id, |msg| msg.turn_id);
        let compaction_journal = self.make_journal_entry(
            marker_turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "compaction_epoch",
                "source_revision": source_rev,
                "context_limit_tokens": context_limit_tokens,
                "before_tokens": before_tokens,
                "after_tokens": after_tokens,
                "messages_before": messages_before,
                "messages_after": messages_after,
                "stage_applied": applied_stage.rank(),
                "continuation_invalidated": continuation_invalidated,
            }),
        )?;

        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![compaction_journal],
            canonical_messages: Vec::new(),
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            continuation_update: Some(None),
            id_counters: Some(self.current_id_counters()),
        };
        let new_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.observed_rev = new_rev;
        self.continuation = None;
        self.active_compacted_transcript = Some(compacted_messages);

        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);

        Ok(CompactionResult {
            before_tokens,
            after_tokens,
            messages_before,
            messages_after,
            stage_applied: applied_stage.rank(),
            continuation_invalidated,
        })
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
