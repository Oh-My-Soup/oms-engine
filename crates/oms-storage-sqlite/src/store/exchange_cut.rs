//! Atomic tool-exchange cut validation for historical entry-level branching and forking.

use std::collections::HashMap;

use oms_compaction_kernel::{ShakeSpanItem, is_valid_exchange_cut};
use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, ExecutionOwner, MessageRole, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{Transaction, params};

use crate::schema::{sqlite_err, u64_to_i64};

/// Refuse cutting `(session_id, branch_id)` at `entry_id` if doing so would split an atomic
/// `ToolCall <-> ToolResult` exchange or leave any host-owned tool call unanswered at the cut
/// boundary.
pub(super) fn ensure_valid_exchange_cut_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    entry_id: u64,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;

    let messages = load_branch_messages_tx(tx, session_id_i64, branch_id_i64)?;
    validate_exchange_cut_messages(&messages, entry_id, session_id, branch_id)
}

fn load_branch_messages_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    branch_id_i64: i64,
) -> Result<Vec<CanonicalMessage>, SdkError> {
    let mut stmt = tx
        .prepare(
            "SELECT message_json FROM canonical_transcript
             WHERE session_id = ?1 AND branch_id = ?2
             ORDER BY entry_id ASC, seq ASC",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![session_id_i64, branch_id_i64], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sqlite_err)?;

    let mut messages = Vec::new();
    for row in rows {
        let json = row.map_err(sqlite_err)?;
        let msg: CanonicalMessage = serde_json::from_str(&json)
            .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;
        messages.push(msg);
    }
    Ok(messages)
}

fn validate_exchange_cut_messages(
    messages: &[CanonicalMessage],
    entry_id: u64,
    session_id: SessionId,
    branch_id: BranchId,
) -> Result<(), SdkError> {
    let Some(target_idx) = messages.iter().position(|msg| msg.entry_id == entry_id) else {
        return Err(SdkError::NotFound(format!(
            "entry {entry_id} not found on branch {} of session {}",
            branch_id.as_u64(),
            session_id.as_u64()
        )));
    };

    let group_ids = assign_atomic_exchange_groups(messages);
    let items: Vec<ShakeSpanItem> = group_ids
        .iter()
        .enumerate()
        .map(|(idx, &exchange_group_id)| ShakeSpanItem {
            turn_idx: idx,
            exchange_group_id,
            protected: false,
            base_tokens: 0,
            stage1_tokens: 0,
            stage2_tokens: 0,
            stage3_tokens: 0,
        })
        .collect();

    let cut_idx = target_idx.saturating_add(1);
    if !is_valid_exchange_cut(&items, cut_idx) {
        return Err(SdkError::InvalidArgument(format!(
            "cannot cut branch {} of session {} at entry {entry_id}: cut would split an atomic tool-call exchange",
            branch_id.as_u64(),
            session_id.as_u64()
        )));
    }

    // Also refuse an open/unanswered tool call at the cut point (or within the exchange group
    // ending at `entry_id`) whose tool results are absent at `<= entry_id`.
    let target_gid = group_ids.get(target_idx).copied().unwrap_or(0);
    if target_gid != 0 {
        let mut latest_result_idx: HashMap<u64, usize> = HashMap::new();
        for (res_idx, msg) in messages.iter().enumerate().take(cut_idx) {
            for block in &msg.content {
                if let ContentBlock::ToolResult(result) = block {
                    latest_result_idx
                        .entry(result.logical_call_id.as_u64())
                        .and_modify(|max_idx| *max_idx = (*max_idx).max(res_idx))
                        .or_insert(res_idx);
                }
            }
        }

        for (msg_idx, (msg, &gid)) in messages.iter().zip(&group_ids).enumerate().take(cut_idx) {
            if gid != target_gid || msg.role != MessageRole::Assistant {
                continue;
            }
            for block in &msg.content {
                let ContentBlock::ToolCall(spec) = block else {
                    continue;
                };
                if spec.execution_owner != ExecutionOwner::Host {
                    continue;
                }
                let call_id = spec.logical_call_id.as_u64();
                let answered = latest_result_idx
                    .get(&call_id)
                    .is_some_and(|&res_idx| res_idx > msg_idx);
                if !answered {
                    return Err(SdkError::InvalidArgument(format!(
                        "cannot cut branch {} of session {} at entry {entry_id}: unanswered tool call {} at cut point",
                        branch_id.as_u64(),
                        session_id.as_u64(),
                        spec.logical_call_id
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Assign each message a non-zero `exchange_group_id` linking an `Assistant` message containing
/// `ContentBlock::ToolCall` with every corresponding `ToolResult` message via `logical_call_id`
/// (falling back to the immediately open tool group for positional `MessageRole::Tool` entries).
pub fn assign_atomic_exchange_groups(messages: &[CanonicalMessage]) -> Vec<u64> {
    let mut group_ids = vec![0u64; messages.len()];
    let mut call_id_to_group: HashMap<u64, u64> = HashMap::new();
    let mut next_group_id = 1u64;
    let mut open_group: Option<u64> = None;

    for (idx, msg) in messages.iter().enumerate() {
        let tool_call_ids: Vec<u64> = if msg.role == MessageRole::Assistant {
            msg.content
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::ToolCall(spec) => Some(spec.logical_call_id.as_u64()),
                    _ => None,
                })
                .collect()
        } else {
            Vec::new()
        };

        if !tool_call_ids.is_empty() {
            let gid = next_group_id;
            next_group_id = next_group_id.saturating_add(1);
            if let Some(slot) = group_ids.get_mut(idx) {
                *slot = gid;
            }
            for call_id in tool_call_ids {
                call_id_to_group.insert(call_id, gid);
            }
            open_group = Some(gid);
            continue;
        }

        let matched_result_groups: Vec<u64> = msg
            .content
            .iter()
            .filter_map(|block| match block {
                ContentBlock::ToolResult(result) => call_id_to_group
                    .get(&result.logical_call_id.as_u64())
                    .copied(),
                _ => None,
            })
            .collect();

        if let Some(&first_gid) = matched_result_groups.first() {
            if let Some(slot) = group_ids.get_mut(idx) {
                *slot = first_gid;
            }
            for &other_gid in matched_result_groups.iter().skip(1) {
                if other_gid != first_gid {
                    for prev in &mut group_ids {
                        if *prev == other_gid {
                            *prev = first_gid;
                        }
                    }
                    for mapped in call_id_to_group.values_mut() {
                        if *mapped == other_gid {
                            *mapped = first_gid;
                        }
                    }
                    if open_group == Some(other_gid) {
                        open_group = Some(first_gid);
                    }
                }
            }
        } else if msg.role == MessageRole::Tool {
            if let (Some(gid), Some(slot)) = (open_group, group_ids.get_mut(idx)) {
                *slot = gid;
            }
        } else {
            open_group = None;
        }
    }

    group_ids
}
