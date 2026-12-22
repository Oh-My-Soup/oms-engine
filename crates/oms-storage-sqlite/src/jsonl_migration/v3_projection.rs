//! Projection of the active JSONL v3 branch onto canonical messages.

use std::collections::{BTreeMap, HashMap};

use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentBlock, ContentDigest, ContractError,
    EffectLifecycleState, EngineId, ExecutionContextScope, ExecutionOwner, LeaseEpoch,
    LogicalCallId, MessageRole, ProviderCallId, ProviderItemId, SESSION_SCHEMA_VERSION,
    SessionHeader, SessionId, ToolCallSpec, ToolOutcome, ToolOutput, ToolResultBlock, TurnId,
};
use oms_sdk::SdkError;
use semver::Version;

use super::v3_document::{
    ParsedV3Document, V3ContentPart, V3Entry, V3EntryPayload, V3MessagePayload,
};
use crate::schema::verify_digest_and_blob_ref;

#[derive(Debug, Clone)]
pub(super) struct PendingBlob {
    pub(super) blob_ref: BlobRef,
    pub(super) sha256_hex: String,
    pub(super) bytes: Vec<u8>,
}

#[derive(Debug)]
pub(super) struct ProjectedV3Session {
    pub(super) header: SessionHeader,
    pub(super) title: Option<String>,
    pub(super) active_leaf_id: Option<String>,
    pub(super) active_branch_v3_entries: usize,
    pub(super) applied_reset_boundary_id: Option<String>,
    pub(super) applied_compaction_id: Option<String>,
    pub(super) active_model: Option<String>,
    pub(super) thinking_level: Option<String>,
    pub(super) messages: Vec<CanonicalMessage>,
    pub(super) blobs: Vec<PendingBlob>,
    pub(super) paired_tool_call_count: usize,
}

/// Exact `oh-my-soup` `resolveSessionLeafId` active-leaf selection (`session-entries.ts:619-642`).
fn resolve_v3_active_leaf_index(
    entries: &[V3Entry],
    index_by_id: &HashMap<String, usize>,
) -> Option<usize> {
    let last = entries.last()?;
    match last.selected_leaf_id() {
        None => None,
        Some(leaf_id) => {
            if let Some(&idx) = index_by_id.get(leaf_id) {
                Some(idx)
            } else {
                // Fallback when captured `activeLeafId` no longer exists: newest self-selecting entry.
                entries
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(_, entry)| entry.selected_leaf_id() == Some(entry.id.as_str()))
                    .map(|(idx, _)| idx)
            }
        }
    }
}

fn is_compaction_readable(
    summary: &str,
    remote_openai_provider: Option<&str>,
    active_model: Option<&str>,
) -> bool {
    if summary.trim().is_empty() {
        return false;
    }
    if let (Some(req_provider), Some(model_str)) = (remote_openai_provider, active_model) {
        if let Some((active_provider, _)) = model_str.split_once('/') {
            if active_provider != req_provider {
                return false;
            }
        }
    }
    true
}

pub(super) fn project_v3_session(
    doc: &ParsedV3Document,
    target_session_id: SessionId,
    writer_id: EngineId,
    lease_epoch: LeaseEpoch,
) -> Result<ProjectedV3Session, SdkError> {
    #[derive(Debug, Clone)]
    struct OpenToolCall {
        raw_id: String,
        logical_call_id: LogicalCallId,
        provider_call_id: ProviderCallId,
        provider_item_id: Option<ProviderItemId>,
        tool_name: String,
        assistant_aborted: bool,
        assistant_ts_ms: u64,
    }

    #[derive(Debug)]
    struct MatchedToolResult {
        block: ToolResultBlock,
        ts_ms: u64,
    }

    // 1. Resolve title: header.title -> 256-byte line-1 title slot -> chronological `title_change` overrides.
    let mut title = doc.header.title.clone();
    if let Some(slot_t) = &doc.slot_title {
        title = Some(slot_t.clone());
    }
    for entry in &doc.entries {
        if let V3EntryPayload::TitleChange { title: new_t } = &entry.payload {
            if !new_t.is_empty() {
                title = Some(new_t.clone());
            }
        }
    }

    // 2. Resolve active branch leaf (honoring `activeLeafId` on off-branch bookkeeping entries)
    //    and walk `parentId` from root -> active leaf.
    let mut next_idx = resolve_v3_active_leaf_index(&doc.entries, &doc.index_by_id);
    let mut active_branch: Vec<&V3Entry> = Vec::new();
    while let Some(curr_idx) = next_idx {
        let entry = doc.entries.get(curr_idx).ok_or_else(|| {
            SdkError::Internal(format!("JSONL v3 entry index {curr_idx} is out of range"))
        })?;
        active_branch.push(entry);
        next_idx = entry
            .parent_id
            .as_deref()
            .and_then(|pid| doc.index_by_id.get(pid).copied());
    }
    active_branch.reverse();

    let active_leaf_id = active_branch.last().map(|entry| entry.id.clone());

    // 3. Resolve branch settings (`active_model`, `thinking_level`) along `root -> active_leaf`.
    let mut active_model: Option<String> = None;
    let mut has_explicit_default_model = false;
    let mut thinking_level: Option<String> = None;

    for entry in &active_branch {
        match &entry.payload {
            V3EntryPayload::ModelChange { model, role } => {
                let role_norm = role.as_deref().unwrap_or("default");
                if !matches!(role_norm, "fallback" | "prewalk" | "temporary")
                    && role_norm == "default"
                {
                    active_model = Some(model.clone());
                    has_explicit_default_model = true;
                } else if active_model.is_none() {
                    active_model = Some(model.clone());
                }
            }
            V3EntryPayload::ThinkingLevelChange {
                thinking_level: lvl,
            } => {
                thinking_level.clone_from(lvl);
            }
            V3EntryPayload::Message(V3MessagePayload::Standard {
                role: MessageRole::Assistant,
                provider_model: Some(pm),
                ..
            }) if !has_explicit_default_model => {
                active_model = Some(pm.clone());
            }
            _ => {}
        }
    }

    // 4. Locate latest `reset_boundary` and latest readable `compaction` along `active_branch`.
    let latest_reset_pos = active_branch
        .iter()
        .rposition(|entry| matches!(entry.payload, V3EntryPayload::ResetBoundary));

    let latest_compaction_pos = active_branch
        .iter()
        .rposition(|entry| match &entry.payload {
            V3EntryPayload::Compaction {
                summary,
                remote_openai_provider,
                ..
            } => is_compaction_readable(
                summary,
                remote_openai_provider.as_deref(),
                active_model.as_deref(),
            ),
            _ => false,
        });

    // Apply exact `oh-my-soup` `buildBranchContext` interaction rule (`session-context.ts:759-882`):
    // - If `reset_boundary` appears AFTER the latest readable `compaction`, the reset wins and
    //   elides everything (including the earlier compaction) at or before `reset_boundary`.
    // - If `compaction` appears AFTER `reset_boundary` (or no reset exists), emit the compaction
    //   summary first, followed by kept entries `[firstKeptEntryId .. compaction)` (clamped after
    //   any earlier `reset_boundary`) and post-compaction entries `(compaction ..]`.
    let mut leading_summary: Option<(String, u64)> = None;
    let mut effective_entries: Vec<&V3Entry> = Vec::new();
    let mut applied_reset_boundary_id: Option<String> = None;
    let mut applied_compaction_id: Option<String> = None;

    #[expect(
        clippy::indexing_slicing,
        reason = "`r_pos` and `c_pos` are `rposition` results on `active_branch`, and `min_pos <= c_pos` because the first arm takes every `r_pos > c_pos`"
    )]
    match (latest_reset_pos, latest_compaction_pos) {
        (Some(r_pos), Some(c_pos)) if r_pos > c_pos => {
            applied_reset_boundary_id = Some(active_branch[r_pos].id.clone());
            effective_entries.extend_from_slice(&active_branch[(r_pos + 1)..]);
        }
        (reset_opt, Some(c_pos)) => {
            let min_pos = match reset_opt {
                Some(r_pos) => {
                    applied_reset_boundary_id = Some(active_branch[r_pos].id.clone());
                    r_pos + 1
                }
                None => 0,
            };
            let comp_entry = active_branch[c_pos];
            applied_compaction_id = Some(comp_entry.id.clone());
            if let V3EntryPayload::Compaction {
                summary,
                first_kept_entry_id,
                ..
            } = &comp_entry.payload
            {
                leading_summary = Some((summary.clone(), comp_entry.timestamp_unix_ms));
                if !first_kept_entry_id.is_empty() {
                    if let Some(rel_idx) = active_branch[min_pos..c_pos]
                        .iter()
                        .position(|entry| entry.id == *first_kept_entry_id)
                    {
                        let kept_start = min_pos + rel_idx;
                        effective_entries.extend_from_slice(&active_branch[kept_start..c_pos]);
                    }
                }
                effective_entries.extend_from_slice(&active_branch[(c_pos + 1)..]);
            }
        }
        (Some(r_pos), None) => {
            applied_reset_boundary_id = Some(active_branch[r_pos].id.clone());
            effective_entries.extend_from_slice(&active_branch[(r_pos + 1)..]);
        }
        (None, None) => {
            effective_entries.extend_from_slice(&active_branch);
        }
    }

    // 5. Pair `toolCall <-> toolResult` blocks into canonical OMS v2 `CanonicalMessage`s
    //    with monotonic `entry_id` (`parent_entry_id < entry_id`) and checked `LogicalCallId`s.
    let mut messages: Vec<CanonicalMessage> = Vec::new();
    let mut blobs_by_ref: BTreeMap<String, PendingBlob> = BTreeMap::new();
    let mut next_entry_id: u64 = 1;
    let mut prev_entry_id: Option<u64> = None;
    let mut current_turn_id = TurnId::initial();
    let mut turn_has_assistant = false;
    let mut next_logical_call: Option<LogicalCallId> = None;
    let mut paired_tool_call_count: usize = 0;

    let mut alloc_logical_call_id = || -> Result<LogicalCallId, SdkError> {
        let id = match next_logical_call {
            None => LogicalCallId::initial(),
            Some(prev) => prev.checked_next()?,
        };
        next_logical_call = Some(id);
        Ok(id)
    };

    let mut push_canonical = |role: MessageRole,
                              content: Vec<ContentBlock>,
                              turn_id: TurnId,
                              created_at_unix_ms: u64|
     -> Result<(), SdkError> {
        let entry_id = next_entry_id;
        next_entry_id = next_entry_id
            .checked_add(1)
            .ok_or(SdkError::Contract(ContractError::IdOverflow("entry_id")))?;
        let msg = CanonicalMessage {
            entry_id,
            parent_entry_id: prev_entry_id,
            turn_id,
            role,
            content,
            created_at_unix_ms,
            injection_receipts: Vec::new(),
        };
        prev_entry_id = Some(entry_id);
        messages.push(msg);
        Ok(())
    };

    if let Some((summary_text, ts_ms)) = leading_summary {
        push_canonical(
            MessageRole::Developer,
            vec![ContentBlock::Text { text: summary_text }],
            current_turn_id,
            ts_ms,
        )?;
    }

    let mut idx = 0usize;
    while let Some(&entry) = effective_entries.get(idx) {
        match &entry.payload {
            V3EntryPayload::Message(V3MessagePayload::Standard {
                role,
                parts,
                timestamp_unix_ms,
                stop_reason,
                superseded_retry,
                empty_error_turn,
                ..
            }) => {
                if *role == MessageRole::Assistant && (*superseded_retry || *empty_error_turn) {
                    idx += 1;
                    continue;
                }

                if *role == MessageRole::User && turn_has_assistant {
                    current_turn_id = current_turn_id.checked_next()?;
                    turn_has_assistant = false;
                }

                let ts_ms = timestamp_unix_ms.unwrap_or(entry.timestamp_unix_ms);
                let mut blocks: Vec<ContentBlock> = Vec::with_capacity(parts.len());
                let mut open_calls: Vec<OpenToolCall> = Vec::new();
                let assistant_aborted =
                    matches!(stop_reason.as_deref(), Some("aborted" | "cancelled"));

                for part in parts {
                    match part {
                        V3ContentPart::Text(text) => {
                            blocks.push(ContentBlock::Text { text: text.clone() });
                        }
                        V3ContentPart::Thinking { text, signature } => {
                            blocks.push(ContentBlock::Reasoning {
                                text: text.clone(),
                                signature: signature.clone(),
                            });
                        }
                        V3ContentPart::Redacted { reason, digest } => {
                            blocks.push(ContentBlock::Redacted {
                                reason: reason.clone(),
                                digest: digest.clone(),
                            });
                        }
                        V3ContentPart::Image { media_type, bytes } => {
                            let blob_ref = register_pending_blob(&mut blobs_by_ref, bytes)?;
                            blocks.push(ContentBlock::ImageRef {
                                blob_ref,
                                media_type: media_type.clone(),
                            });
                        }
                        V3ContentPart::ToolCall {
                            id,
                            provider_call_id,
                            provider_item_id,
                            name,
                            arguments,
                        } => {
                            let logical_call_id = alloc_logical_call_id()?;
                            blocks.push(ContentBlock::ToolCall(ToolCallSpec {
                                logical_call_id,
                                provider_call_id: Some(provider_call_id.clone()),
                                provider_item_id: provider_item_id.clone(),
                                execution_owner: ExecutionOwner::Host,
                                tool_name: name.clone(),
                                arguments_json: arguments.clone(),
                            }));
                            open_calls.push(OpenToolCall {
                                raw_id: id.clone(),
                                logical_call_id,
                                provider_call_id: provider_call_id.clone(),
                                provider_item_id: provider_item_id.clone(),
                                tool_name: name.clone(),
                                assistant_aborted,
                                assistant_ts_ms: ts_ms,
                            });
                        }
                    }
                }

                if *role == MessageRole::Assistant {
                    turn_has_assistant = true;
                }

                push_canonical(*role, blocks, current_turn_id, ts_ms)?;
                idx += 1;

                // If this assistant message proposed tool calls, collect all contiguous following
                // `toolResult` messages (skipping interleaved non-message bookkeeping entries) and
                // pair them 1:1 in canonical call order!
                if !open_calls.is_empty() {
                    let mut matched_by_raw_id: HashMap<String, MatchedToolResult> = HashMap::new();
                    let mut extra_unmatched: Vec<MatchedToolResult> = Vec::new();
                    let mut open_call_by_raw_id: HashMap<&str, &OpenToolCall> =
                        HashMap::with_capacity(open_calls.len());
                    for call in &open_calls {
                        open_call_by_raw_id
                            .entry(call.raw_id.as_str())
                            .or_insert(call);
                    }

                    let mut scan = idx;
                    while let Some(&scanned) = effective_entries.get(scan) {
                        match &scanned.payload {
                            V3EntryPayload::Message(V3MessagePayload::ToolResult {
                                tool_call_id,
                                provider_call_id,
                                provider_item_id,
                                tool_name,
                                parts: res_parts,
                                details_json,
                                is_error,
                                timestamp_unix_ms: res_ts_opt,
                            }) => {
                                let res_ts = res_ts_opt.unwrap_or(scanned.timestamp_unix_ms);
                                let out_blocks = convert_tool_result_parts(
                                    res_parts,
                                    *is_error,
                                    &mut blobs_by_ref,
                                )?;
                                let output = ToolOutput {
                                    content_blocks: out_blocks,
                                    details_json: details_json.clone(),
                                    is_error: *is_error,
                                    artifacts: Vec::new(),
                                };

                                let unanswered_call = open_call_by_raw_id
                                    .get(tool_call_id.as_str())
                                    .filter(|_| !matched_by_raw_id.contains_key(tool_call_id));
                                if let Some(spec) = unanswered_call {
                                    matched_by_raw_id.insert(
                                        tool_call_id.clone(),
                                        MatchedToolResult {
                                            block: ToolResultBlock {
                                                logical_call_id: spec.logical_call_id,
                                                provider_call_id: Some(
                                                    spec.provider_call_id.clone(),
                                                ),
                                                provider_item_id: provider_item_id
                                                    .clone()
                                                    .or_else(|| spec.provider_item_id.clone()),
                                                tool_name: tool_name
                                                    .clone()
                                                    .unwrap_or_else(|| spec.tool_name.clone()),
                                                outcome: ToolOutcome::Completed { output },
                                            },
                                            ts_ms: res_ts,
                                        },
                                    );
                                } else {
                                    let logical_call_id = alloc_logical_call_id()?;
                                    extra_unmatched.push(MatchedToolResult {
                                        block: ToolResultBlock {
                                            logical_call_id,
                                            provider_call_id: Some(provider_call_id.clone()),
                                            provider_item_id: provider_item_id.clone(),
                                            tool_name: tool_name
                                                .clone()
                                                .unwrap_or_else(|| "unknown_tool".to_owned()),
                                            outcome: ToolOutcome::Completed { output },
                                        },
                                        ts_ms: res_ts,
                                    });
                                }
                                scan += 1;
                            }
                            V3EntryPayload::Message(V3MessagePayload::Ignored)
                            | V3EntryPayload::Bookkeeping
                            | V3EntryPayload::ModelChange { .. }
                            | V3EntryPayload::ThinkingLevelChange { .. }
                            | V3EntryPayload::TitleChange { .. } => {
                                scan += 1;
                            }
                            _ => break,
                        }
                    }
                    idx = scan;

                    let mut ordered_tool_blocks: Vec<ContentBlock> =
                        Vec::with_capacity(open_calls.len() + extra_unmatched.len());
                    let mut tool_msg_ts = ts_ms;

                    for call in &open_calls {
                        paired_tool_call_count += 1;
                        if let Some(matched) = matched_by_raw_id.remove(&call.raw_id) {
                            tool_msg_ts = tool_msg_ts.max(matched.ts_ms);
                            ordered_tool_blocks.push(ContentBlock::ToolResult(matched.block));
                        } else {
                            let outcome = if call.assistant_aborted {
                                ToolOutcome::Cancelled {
                                    reason: "imported JSONL v3 turn aborted before toolResult"
                                        .to_owned(),
                                    non_execution_proven: false,
                                }
                            } else {
                                ToolOutcome::OutcomeUnknown {
                                    reason: "imported JSONL v3 turn missing paired toolResult"
                                        .to_owned(),
                                    last_observed_state: EffectLifecycleState::OutcomeUnknown,
                                }
                            };
                            ordered_tool_blocks.push(ContentBlock::ToolResult(ToolResultBlock {
                                logical_call_id: call.logical_call_id,
                                provider_call_id: Some(call.provider_call_id.clone()),
                                provider_item_id: call.provider_item_id.clone(),
                                tool_name: call.tool_name.clone(),
                                outcome,
                            }));
                            tool_msg_ts = tool_msg_ts.max(call.assistant_ts_ms);
                        }
                    }

                    for extra in extra_unmatched {
                        paired_tool_call_count += 1;
                        tool_msg_ts = tool_msg_ts.max(extra.ts_ms);
                        ordered_tool_blocks.push(ContentBlock::ToolResult(extra.block));
                    }

                    push_canonical(
                        MessageRole::Tool,
                        ordered_tool_blocks,
                        current_turn_id,
                        tool_msg_ts,
                    )?;
                }
            }

            V3EntryPayload::Message(V3MessagePayload::ToolResult {
                provider_call_id,
                provider_item_id,
                tool_name,
                parts,
                details_json,
                is_error,
                timestamp_unix_ms,
                ..
            }) => {
                // Standalone `toolResult` (e.g. if a legacy cut started immediately at a tool result).
                let logical_call_id = alloc_logical_call_id()?;
                paired_tool_call_count += 1;
                let ts_ms = timestamp_unix_ms.unwrap_or(entry.timestamp_unix_ms);
                let out_blocks = convert_tool_result_parts(parts, *is_error, &mut blobs_by_ref)?;
                let block = ToolResultBlock {
                    logical_call_id,
                    provider_call_id: Some(provider_call_id.clone()),
                    provider_item_id: provider_item_id.clone(),
                    tool_name: tool_name
                        .clone()
                        .unwrap_or_else(|| "unknown_tool".to_owned()),
                    outcome: ToolOutcome::Completed {
                        output: ToolOutput {
                            content_blocks: out_blocks,
                            details_json: details_json.clone(),
                            is_error: *is_error,
                            artifacts: Vec::new(),
                        },
                    },
                };
                push_canonical(
                    MessageRole::Tool,
                    vec![ContentBlock::ToolResult(block)],
                    current_turn_id,
                    ts_ms,
                )?;
                idx += 1;
            }

            V3EntryPayload::CustomMessage {
                parts,
                exclude_from_context,
            } => {
                if !exclude_from_context && !parts.is_empty() {
                    if turn_has_assistant {
                        current_turn_id = current_turn_id.checked_next()?;
                        turn_has_assistant = false;
                    }
                    let mut blocks = Vec::with_capacity(parts.len());
                    for part in parts {
                        match part {
                            V3ContentPart::Text(text) => {
                                blocks.push(ContentBlock::Text { text: text.clone() });
                            }
                            V3ContentPart::Image { media_type, bytes } => {
                                let blob_ref = register_pending_blob(&mut blobs_by_ref, bytes)?;
                                blocks.push(ContentBlock::ImageRef {
                                    blob_ref,
                                    media_type: media_type.clone(),
                                });
                            }
                            _ => {}
                        }
                    }
                    if !blocks.is_empty() {
                        push_canonical(
                            MessageRole::User,
                            blocks,
                            current_turn_id,
                            entry.timestamp_unix_ms,
                        )?;
                    }
                }
                idx += 1;
            }

            V3EntryPayload::BranchSummary { summary } => {
                if !summary.is_empty() {
                    push_canonical(
                        MessageRole::Developer,
                        vec![ContentBlock::Text {
                            text: summary.clone(),
                        }],
                        current_turn_id,
                        entry.timestamp_unix_ms,
                    )?;
                }
                idx += 1;
            }

            _ => {
                idx += 1;
            }
        }
    }

    let branch_id = BranchId::initial();
    let created_at_unix_ms = doc.header.timestamp_unix_ms;
    let updated_at_unix_ms = messages.last().map_or(created_at_unix_ms, |message| {
        message.created_at_unix_ms.max(created_at_unix_ms)
    });
    let revision = u64::try_from(messages.len())
        .map_err(|_| SdkError::Contract(ContractError::IdOverflow("revision")))?;
    let schema_version =
        Version::parse(SESSION_SCHEMA_VERSION).unwrap_or_else(|_| Version::new(0, 1, 0));

    let header = SessionHeader {
        session_id: target_session_id,
        active_branch_id: branch_id,
        revision,
        lease_holder: writer_id,
        lease_epoch,
        context_scope: ExecutionContextScope::Session {
            session_id: target_session_id,
            branch_id,
        },
        schema_version,
        created_at_unix_ms,
        updated_at_unix_ms,
    };

    Ok(ProjectedV3Session {
        header,
        title,
        active_leaf_id,
        active_branch_v3_entries: active_branch.len(),
        applied_reset_boundary_id,
        applied_compaction_id,
        active_model,
        thinking_level,
        messages,
        blobs: blobs_by_ref.into_values().collect(),
        paired_tool_call_count,
    })
}

fn register_pending_blob(
    blobs_by_ref: &mut BTreeMap<String, PendingBlob>,
    bytes: &[u8],
) -> Result<BlobRef, SdkError> {
    let digest = ContentDigest::sha256_of(bytes);
    let (blob_ref, sha256_hex) = verify_digest_and_blob_ref(&digest, bytes)?;
    blobs_by_ref
        .entry(blob_ref.as_str().to_owned())
        .or_insert_with(|| PendingBlob {
            blob_ref: blob_ref.clone(),
            sha256_hex,
            bytes: bytes.to_vec(),
        });
    Ok(blob_ref)
}

fn convert_tool_result_parts(
    parts: &[V3ContentPart],
    is_error: bool,
    blobs_by_ref: &mut BTreeMap<String, PendingBlob>,
) -> Result<Vec<ContentBlock>, SdkError> {
    let mut blocks = Vec::with_capacity(parts.len().max(1));
    for part in parts {
        match part {
            V3ContentPart::Text(text) => blocks.push(ContentBlock::Text { text: text.clone() }),
            V3ContentPart::Image { media_type, bytes } => {
                let blob_ref = register_pending_blob(blobs_by_ref, bytes)?;
                blocks.push(ContentBlock::ImageRef {
                    blob_ref,
                    media_type: media_type.clone(),
                });
            }
            _ => {}
        }
    }
    // Enforce RFC-0001 §3.2 non-empty content invariant for error outcomes.
    if blocks.is_empty() && is_error {
        blocks.push(ContentBlock::Text {
            text: "tool execution failed".to_owned(),
        });
    }
    Ok(blocks)
}
