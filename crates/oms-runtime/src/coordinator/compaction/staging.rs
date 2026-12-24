//! Exchange-group detection, protected-span calculation, and Stage 1/2 message staging for
//! verified transcript compaction.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use oms_compaction_kernel::{ShakeSpanItem, fits_hysteresis_budget, validate_span_items};
use oms_contracts::{
    CanonicalMessage, ContentBlock, MessageRole, ProjectionConstraints, SpanRange, ToolOutcome,
};
use serde_json::Value;

use crate::error::RuntimeError;

/// The messages at the stages that shorten single messages, and what each message costs at every
/// stage.
pub(in crate::coordinator) struct StagedMessages {
    pub(in crate::coordinator) stage1: Vec<CanonicalMessage>,
    pub(in crate::coordinator) stage2: Vec<CanonicalMessage>,
    pub(in crate::coordinator) items: Vec<ShakeSpanItem>,
}

/// Build the messages of stages 1 and 2 and the verified [`ShakeSpanItem`]s.
pub(in crate::coordinator) fn stage_messages(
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

pub(in crate::coordinator) fn exchange_group_ids(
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

pub(in crate::coordinator) fn protect_provider_spans(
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

pub(in crate::coordinator) fn estimate_message_tokens(msg: &CanonicalMessage) -> u64 {
    let bytes = serde_json::to_vec(msg).map_or(0, |encoded| encoded.len() as u64);
    bytes.div_ceil(4).saturating_add(4)
}

pub(in crate::coordinator) fn compute_protected_flags(
    messages: &[CanonicalMessage],
    group_ids: &[u64],
    context_limit_tokens: u64,
) -> Vec<bool> {
    let mut protected = vec![false; messages.len()];
    let Some(&tail_gid) = group_ids.last() else {
        return protected;
    };

    if tail_gid != 0 {
        for (flag, &gid) in protected.iter_mut().zip(group_ids) {
            if gid == tail_gid {
                *flag = true;
            }
        }
    } else if let Some(last_flag) = protected.last_mut() {
        *last_flag = true;
    }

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

fn contains_entry(spans: &[SpanRange], entry_id: u64) -> bool {
    spans
        .iter()
        .any(|span| (span.start_entry..=span.end_entry).contains(&entry_id))
}

fn may_rewrite(msg: &CanonicalMessage, constraints: &ProjectionConstraints) -> bool {
    (constraints.protected_spans.is_empty() && constraints.permitted_rewrite_regions.is_empty())
        || contains_entry(&constraints.permitted_rewrite_regions, msg.entry_id)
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

pub(super) fn compact_stage1_prune_tool_outputs(msg: &CanonicalMessage) -> CanonicalMessage {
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

pub(super) fn compact_stage2_fold_reasoning(msg: &CanonicalMessage) -> CanonicalMessage {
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

#[cfg(test)]
mod tests {
    use oms_contracts::{LogicalCallId, ToolOutput, ToolResultBlock, TurnId};
    use serde_json::json;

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
}
