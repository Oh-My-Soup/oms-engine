//! JSONL v3 parsing and validation of the entry graph.

use std::collections::HashMap;

use oms_contracts::{ContentDigest, MessageRole, ProviderCallId, ProviderItemId};
use serde_json::Value;

use super::{
    error::JsonlMigrationError,
    json_fields::{optional_str_field, parse_json_object, required_non_empty_str},
    timestamp::parse_optional_timestamp_field,
    title_slot::parse_v3_title_slot_object,
    v4_format::JSONL_V4_HEADER_TYPE,
};
use crate::schema::now_unix_ms;

/// Legacy `oh-my-soup` JSONL session version supported by [`SqliteSessionStore::import_jsonl_v3`].
///
/// [`SqliteSessionStore::import_jsonl_v3`]: crate::SqliteSessionStore::import_jsonl_v3
pub const JSONL_V3_SESSION_VERSION: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ActiveLeafField {
    Absent,
    Cleared,
    Id(String),
}

#[derive(Debug, Clone)]
pub(super) struct V3ParsedHeader {
    pub(super) id: String,
    pub(super) cwd: String,
    pub(super) title: Option<String>,
    pub(super) parent_session: Option<String>,
    pub(super) timestamp_unix_ms: u64,
}

#[derive(Debug, Clone)]
pub(super) enum V3ContentPart {
    Text(String),
    Thinking {
        text: String,
        signature: Option<String>,
    },
    Redacted {
        reason: String,
        digest: Option<ContentDigest>,
    },
    Image {
        media_type: String,
        bytes: Vec<u8>,
    },
    ToolCall {
        id: String,
        provider_call_id: ProviderCallId,
        provider_item_id: Option<ProviderItemId>,
        name: String,
        arguments: Value,
    },
}

#[derive(Debug, Clone)]
pub(super) enum V3MessagePayload {
    Standard {
        role: MessageRole,
        parts: Vec<V3ContentPart>,
        timestamp_unix_ms: Option<u64>,
        provider_model: Option<String>,
        stop_reason: Option<String>,
        superseded_retry: bool,
        empty_error_turn: bool,
    },
    ToolResult {
        tool_call_id: String,
        provider_call_id: ProviderCallId,
        provider_item_id: Option<ProviderItemId>,
        tool_name: Option<String>,
        parts: Vec<V3ContentPart>,
        details_json: Value,
        is_error: bool,
        timestamp_unix_ms: Option<u64>,
    },
    Ignored,
}

#[derive(Debug, Clone)]
pub(super) enum V3EntryPayload {
    Message(V3MessagePayload),
    Compaction {
        summary: String,
        first_kept_entry_id: String,
        remote_openai_provider: Option<String>,
    },
    BranchSummary {
        summary: String,
    },
    CustomMessage {
        parts: Vec<V3ContentPart>,
        exclude_from_context: bool,
    },
    ResetBoundary,
    ModelChange {
        model: String,
        role: Option<String>,
    },
    ThinkingLevelChange {
        thinking_level: Option<String>,
    },
    TitleChange {
        title: String,
    },
    Bookkeeping,
}

#[derive(Debug, Clone)]
pub(super) struct V3Entry {
    pub(super) id: String,
    pub(super) parent_id: Option<String>,
    pub(super) timestamp_unix_ms: u64,
    pub(super) active_leaf: ActiveLeafField,
    pub(super) payload: V3EntryPayload,
}

impl V3Entry {
    pub(super) fn selected_leaf_id(&self) -> Option<&str> {
        match &self.active_leaf {
            ActiveLeafField::Absent => Some(self.id.as_str()),
            ActiveLeafField::Cleared => None,
            ActiveLeafField::Id(id) => Some(id.as_str()),
        }
    }
}

#[derive(Debug)]
pub(super) struct ParsedV3Document {
    pub(super) had_title_slot: bool,
    pub(super) slot_title: Option<String>,
    pub(super) header: V3ParsedHeader,
    pub(super) entries: Vec<V3Entry>,
    pub(super) index_by_id: HashMap<String, usize>,
}

pub(super) fn parse_and_validate_v3(
    jsonl_text: &str,
) -> Result<ParsedV3Document, JsonlMigrationError> {
    let mut non_empty_lines: Vec<(usize, &str)> = Vec::new();
    for (idx, raw_line) in jsonl_text.split('\n').enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            continue;
        }
        non_empty_lines.push((line_no, trimmed));
    }

    let Some(&(first_line_no, first_line)) = non_empty_lines.first() else {
        return Err(JsonlMigrationError::InvalidFormat {
            line: 1,
            reason: "empty JSONL v3 input".to_owned(),
        });
    };

    let mut cursor = 0usize;
    let mut had_title_slot = false;
    let mut slot_title: Option<String> = None;

    // Inspect line 1 for optional 256-byte `title` slot vs direct `session` header.
    let first_obj = parse_json_object(first_line_no, first_line)?;
    let first_type = required_non_empty_str(&first_obj, "type", first_line_no)?;

    if first_type == "title" {
        had_title_slot = true;
        slot_title = parse_v3_title_slot_object(&first_obj, first_line_no)?;
        cursor = 1;
    }

    let Some(&(hdr_line_no, hdr_line)) = non_empty_lines.get(cursor) else {
        return Err(JsonlMigrationError::InvalidFormat {
            line: first_line_no,
            reason: "missing JSONL v3 `session` header after `title` slot".to_owned(),
        });
    };
    let hdr_obj = if cursor == 0 {
        first_obj
    } else {
        parse_json_object(hdr_line_no, hdr_line)?
    };
    let hdr_type = required_non_empty_str(&hdr_obj, "type", hdr_line_no)?;
    if hdr_type == JSONL_V4_HEADER_TYPE {
        let found = hdr_obj.get("schema_version").and_then(Value::as_u64);
        return Err(JsonlMigrationError::UnsupportedVersion {
            format: "JSONL v3 session",
            expected: JSONL_V3_SESSION_VERSION,
            found,
        });
    }
    if hdr_type != "session" {
        return Err(JsonlMigrationError::InvalidFormat {
            line: hdr_line_no,
            reason: format!("expected `session` header entry, found `{hdr_type}`"),
        });
    }

    let header = parse_v3_session_header(&hdr_obj, hdr_line_no)?;
    cursor += 1;

    let mut entries: Vec<V3Entry> =
        Vec::with_capacity(non_empty_lines.len().saturating_sub(cursor));
    let mut index_by_id: HashMap<String, usize> = HashMap::new();

    for &(line_no, line_str) in non_empty_lines.iter().skip(cursor) {
        let obj = parse_json_object(line_no, line_str)?;
        let entry = parse_v3_entry(&obj, line_no, header.timestamp_unix_ms)?;
        if index_by_id.contains_key(&entry.id) {
            return Err(JsonlMigrationError::InvalidFormat {
                line: line_no,
                reason: format!("duplicate session entry id `{}`", entry.id),
            });
        }
        let idx = entries.len();
        index_by_id.insert(entry.id.clone(), idx);
        entries.push(entry);
    }

    detect_parent_cycles(&entries, &index_by_id)?;

    Ok(ParsedV3Document {
        had_title_slot,
        slot_title,
        header,
        entries,
        index_by_id,
    })
}

fn parse_v3_session_header(
    obj: &serde_json::Map<String, Value>,
    line_no: usize,
) -> Result<V3ParsedHeader, JsonlMigrationError> {
    match obj.get("version") {
        None | Some(Value::Null) => {
            return Err(JsonlMigrationError::UnsupportedVersion {
                format: "JSONL v3 session",
                expected: JSONL_V3_SESSION_VERSION,
                found: None,
            });
        }
        Some(Value::Number(n)) => {
            let Some(ver) = n.as_u64() else {
                return Err(JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("session `version` must be a positive integer, got `{n}`"),
                });
            };
            if ver != JSONL_V3_SESSION_VERSION {
                return Err(JsonlMigrationError::UnsupportedVersion {
                    format: "JSONL v3 session",
                    expected: JSONL_V3_SESSION_VERSION,
                    found: Some(ver),
                });
            }
        }
        Some(other) => {
            return Err(JsonlMigrationError::InvalidFormat {
                line: line_no,
                reason: format!("session `version` must be an integer, got `{other}`"),
            });
        }
    }

    let id = required_non_empty_str(obj, "id", line_no)?.to_owned();
    let cwd = optional_str_field(obj, "cwd", line_no)?
        .unwrap_or("")
        .to_owned();
    let title = optional_str_field(obj, "title", line_no)?
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let parent_session = optional_str_field(obj, "parentSession", line_no)?
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let timestamp_unix_ms =
        parse_optional_timestamp_field(obj, "timestamp", line_no)?.unwrap_or_else(now_unix_ms);

    Ok(V3ParsedHeader {
        id,
        cwd,
        title,
        parent_session,
        timestamp_unix_ms,
    })
}

fn parse_v3_entry(
    obj: &serde_json::Map<String, Value>,
    line_no: usize,
    fallback_ts_ms: u64,
) -> Result<V3Entry, JsonlMigrationError> {
    let entry_type = required_non_empty_str(obj, "type", line_no)?;
    if entry_type == "session" || entry_type == "title" {
        return Err(JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: format!("unexpected header entry `{entry_type}` inside entry stream"),
        });
    }

    let id = required_non_empty_str(obj, "id", line_no)?.to_owned();
    let parent_id = match obj.get("parentId") {
        None | Some(Value::Null) => None,
        Some(Value::String(parent)) if !parent.is_empty() => Some(parent.clone()),
        Some(Value::String(_)) => {
            return Err(JsonlMigrationError::InvalidFormat {
                line: line_no,
                reason: "field `parentId` must be null or a non-empty string".to_owned(),
            });
        }
        Some(_) => {
            return Err(JsonlMigrationError::InvalidFormat {
                line: line_no,
                reason: "field `parentId` must be a string or null".to_owned(),
            });
        }
    };

    let active_leaf = match obj.get("activeLeafId") {
        None => ActiveLeafField::Absent,
        Some(Value::Null) => ActiveLeafField::Cleared,
        Some(Value::String(leaf_id)) if !leaf_id.is_empty() => ActiveLeafField::Id(leaf_id.clone()),
        Some(_) => {
            return Err(JsonlMigrationError::InvalidFormat {
                line: line_no,
                reason: "field `activeLeafId` must be a non-empty string or null".to_owned(),
            });
        }
    };

    let timestamp_unix_ms =
        parse_optional_timestamp_field(obj, "timestamp", line_no)?.unwrap_or(fallback_ts_ms);

    let payload = match entry_type {
        "message" => {
            let msg_obj = obj
                .get("message")
                .and_then(Value::as_object)
                .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: "`message` entry requires object field `message`".to_owned(),
                })?;
            V3EntryPayload::Message(parse_v3_message_payload(msg_obj, line_no)?)
        }
        "compaction" => {
            let summary = obj
                .get("summary")
                .and_then(Value::as_str)
                .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: "`compaction` entry requires string field `summary`".to_owned(),
                })?
                .to_owned();
            let first_kept_entry_id = obj
                .get("firstKeptEntryId")
                .and_then(Value::as_str)
                .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: "`compaction` entry requires string field `firstKeptEntryId`"
                        .to_owned(),
                })?
                .to_owned();
            let remote_openai_provider = extract_remote_openai_compaction_provider(obj);
            V3EntryPayload::Compaction {
                summary,
                first_kept_entry_id,
                remote_openai_provider,
            }
        }
        "branch_summary" => {
            let summary = optional_str_field(obj, "summary", line_no)?
                .unwrap_or("")
                .to_owned();
            V3EntryPayload::BranchSummary { summary }
        }
        "custom_message" => {
            let exclude_from_context = obj
                .get("excludeFromContext")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let content_val =
                obj.get("content")
                    .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "`custom_message` entry requires `content`".to_owned(),
                    })?;
            let parts = parse_v3_user_like_content(content_val, line_no)?;
            V3EntryPayload::CustomMessage {
                parts,
                exclude_from_context,
            }
        }
        "reset_boundary" => V3EntryPayload::ResetBoundary,
        "model_change" => {
            let model = required_non_empty_str(obj, "model", line_no)?.to_owned();
            let role = optional_str_field(obj, "role", line_no)?.map(str::to_owned);
            V3EntryPayload::ModelChange { model, role }
        }
        "thinking_level_change" => {
            let configured = optional_str_field(obj, "configured", line_no)?.map(str::to_owned);
            let level = optional_str_field(obj, "thinkingLevel", line_no)?.map(str::to_owned);
            V3EntryPayload::ThinkingLevelChange {
                thinking_level: configured.or(level),
            }
        }
        "title_change" => {
            let title = obj
                .get("title")
                .and_then(Value::as_str)
                .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: "`title_change` entry requires string field `title`".to_owned(),
                })?
                .to_owned();
            V3EntryPayload::TitleChange { title }
        }
        // Known off-branch / metadata entries (`model_usage`, `custom`, `label`, `ttsr_injection`,
        // `session_init`, `mode_change`, `credential_pin`, `service_tier_change`, `sampling_change`,
        // `model_preset`, etc.) preserve tree linkage and `activeLeafId`.
        _ => V3EntryPayload::Bookkeeping,
    };

    Ok(V3Entry {
        id,
        parent_id,
        timestamp_unix_ms,
        active_leaf,
        payload,
    })
}

fn parse_v3_message_payload(
    msg_obj: &serde_json::Map<String, Value>,
    line_no: usize,
) -> Result<V3MessagePayload, JsonlMigrationError> {
    let role_str = required_non_empty_str(msg_obj, "role", line_no)?;
    let timestamp_unix_ms = parse_optional_timestamp_field(msg_obj, "timestamp", line_no)?;

    match role_str {
        "user" | "developer" | "system" => {
            let role = match role_str {
                "user" => MessageRole::User,
                "developer" => MessageRole::Developer,
                "system" => MessageRole::System,
                _ => {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("unexpected message role `{role_str}`"),
                    });
                }
            };
            let content_val =
                msg_obj
                    .get("content")
                    .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("`{role_str}` message requires `content`"),
                    })?;
            let parts = parse_v3_user_like_content(content_val, line_no)?;
            Ok(V3MessagePayload::Standard {
                role,
                parts,
                timestamp_unix_ms,
                provider_model: None,
                stop_reason: None,
                superseded_retry: false,
                empty_error_turn: false,
            })
        }
        "assistant" => {
            let content_arr = msg_obj
                .get("content")
                .and_then(Value::as_array)
                .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: "`assistant` message requires array field `content`".to_owned(),
                })?;

            let mut parts = Vec::with_capacity(content_arr.len());
            for item in content_arr {
                if let Some(part) = parse_v3_assistant_block(item, line_no)? {
                    parts.push(part);
                }
            }

            let provider = optional_str_field(msg_obj, "provider", line_no)?;
            let model = optional_str_field(msg_obj, "model", line_no)?;
            let provider_model = match (provider, model) {
                (_, Some("<synthetic>")) => None,
                (Some(provider_name), Some(model_name))
                    if !provider_name.is_empty() && !model_name.is_empty() =>
                {
                    Some(format!("{provider_name}/{model_name}"))
                }
                (None, Some(model_name)) if !model_name.is_empty() => Some(model_name.to_owned()),
                _ => None,
            };
            let stop_reason =
                optional_str_field(msg_obj, "stopReason", line_no)?.map(str::to_owned);
            let superseded_retry = msg_obj
                .get("retryRecovery")
                .is_some_and(|value| !value.is_null());
            let empty_error_turn = parts.is_empty() && stop_reason.as_deref() == Some("error");

            Ok(V3MessagePayload::Standard {
                role: MessageRole::Assistant,
                parts,
                timestamp_unix_ms,
                provider_model,
                stop_reason,
                superseded_retry,
                empty_error_turn,
            })
        }
        "toolResult" => {
            let raw_call_id = required_non_empty_str(msg_obj, "toolCallId", line_no)?;
            let provider_call_id = ProviderCallId::new(raw_call_id).map_err(|error| {
                JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("invalid `toolCallId` `{raw_call_id}`: {error}"),
                }
            })?;
            let provider_item_id = extract_provider_item_id(msg_obj, line_no)?;
            let tool_name = optional_str_field(msg_obj, "toolName", line_no)?
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            let parts = match msg_obj.get("content") {
                None | Some(Value::Null) => Vec::new(),
                Some(val) => parse_v3_user_like_content(val, line_no)?,
            };
            let details_json = msg_obj.get("details").cloned().unwrap_or(Value::Null);
            let is_error = msg_obj
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            Ok(V3MessagePayload::ToolResult {
                tool_call_id: raw_call_id.to_owned(),
                provider_call_id,
                provider_item_id,
                tool_name,
                parts,
                details_json,
                is_error,
                timestamp_unix_ms,
            })
        }
        "compactionSummary" | "branchSummary" => {
            let summary = optional_str_field(msg_obj, "summary", line_no)?.unwrap_or("");
            if summary.is_empty() {
                Ok(V3MessagePayload::Ignored)
            } else {
                Ok(V3MessagePayload::Standard {
                    role: MessageRole::Developer,
                    parts: vec![V3ContentPart::Text(summary.to_owned())],
                    timestamp_unix_ms,
                    provider_model: None,
                    stop_reason: None,
                    superseded_retry: false,
                    empty_error_turn: false,
                })
            }
        }
        "custom" | "hookMessage" => {
            let excluded = msg_obj
                .get("excludeFromContext")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if excluded {
                return Ok(V3MessagePayload::Ignored);
            }
            let parts = match msg_obj.get("content") {
                Some(val) if !val.is_null() => parse_v3_user_like_content(val, line_no)?,
                _ => Vec::new(),
            };
            if parts.is_empty() {
                Ok(V3MessagePayload::Ignored)
            } else {
                Ok(V3MessagePayload::Standard {
                    role: MessageRole::User,
                    parts,
                    timestamp_unix_ms,
                    provider_model: None,
                    stop_reason: None,
                    superseded_retry: false,
                    empty_error_turn: false,
                })
            }
        }
        _ => Ok(V3MessagePayload::Ignored),
    }
}

fn parse_v3_user_like_content(
    val: &Value,
    line_no: usize,
) -> Result<Vec<V3ContentPart>, JsonlMigrationError> {
    match val {
        Value::String(text) => Ok(vec![V3ContentPart::Text(text.clone())]),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "content block must be a JSON object".to_owned(),
                    })?;
                let btype = required_non_empty_str(obj, "type", line_no)?;
                match btype {
                    "text" => {
                        let text = obj
                            .get("text")
                            .and_then(Value::as_str)
                            .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                                line: line_no,
                                reason: "`text` block requires string field `text`".to_owned(),
                            })?
                            .to_owned();
                        out.push(V3ContentPart::Text(text));
                    }
                    "image" => {
                        let raw_data = required_non_empty_str(obj, "data", line_no)?;
                        let media_type = optional_str_field(obj, "mimeType", line_no)?
                            .or(optional_str_field(obj, "mediaType", line_no)?)
                            .unwrap_or("application/octet-stream")
                            .to_owned();
                        let bytes = decode_base64_or_raw(raw_data);
                        out.push(V3ContentPart::Image { media_type, bytes });
                    }
                    _ => {
                        if let Some(text) = obj.get("text").and_then(Value::as_str) {
                            out.push(V3ContentPart::Text(text.to_owned()));
                        }
                    }
                }
            }
            Ok(out)
        }
        _ => Err(JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: "message `content` must be a string or an array of content blocks".to_owned(),
        }),
    }
}

fn parse_v3_assistant_block(
    val: &Value,
    line_no: usize,
) -> Result<Option<V3ContentPart>, JsonlMigrationError> {
    let obj = val
        .as_object()
        .ok_or_else(|| JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: "assistant content block must be a JSON object".to_owned(),
        })?;
    let btype = required_non_empty_str(obj, "type", line_no)?;
    match btype {
        "text" => {
            let text = obj
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: "assistant `text` block requires string field `text`".to_owned(),
                })?
                .to_owned();
            Ok(Some(V3ContentPart::Text(text)))
        }
        "thinking" => {
            let text = optional_str_field(obj, "thinking", line_no)?
                .or(optional_str_field(obj, "text", line_no)?)
                .ok_or_else(|| JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: "assistant `thinking` block requires `thinking` string".to_owned(),
                })?
                .to_owned();
            let signature = optional_str_field(obj, "thinkingSignature", line_no)?
                .or(optional_str_field(obj, "signature", line_no)?)
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            Ok(Some(V3ContentPart::Thinking { text, signature }))
        }
        "redacted_thinking" | "redacted" => {
            let data = optional_str_field(obj, "data", line_no)?.unwrap_or("");
            let digest = if data.is_empty() {
                None
            } else {
                Some(ContentDigest::sha256_of(data.as_bytes()))
            };
            Ok(Some(V3ContentPart::Redacted {
                reason: btype.to_owned(),
                digest,
            }))
        }
        "toolCall" => {
            let raw_id = required_non_empty_str(obj, "id", line_no)?;
            let provider_call_id = ProviderCallId::new(raw_id).map_err(|error| {
                JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("invalid `toolCall.id` `{raw_id}`: {error}"),
                }
            })?;
            let name = required_non_empty_str(obj, "name", line_no)?.to_owned();
            let arguments = obj
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
            let provider_item_id = extract_provider_item_id(obj, line_no)?;

            Ok(Some(V3ContentPart::ToolCall {
                id: raw_id.to_owned(),
                provider_call_id,
                provider_item_id,
                name,
                arguments,
            }))
        }
        "image" => {
            let raw_data = required_non_empty_str(obj, "data", line_no)?;
            let media_type = optional_str_field(obj, "mimeType", line_no)?
                .or(optional_str_field(obj, "mediaType", line_no)?)
                .unwrap_or("application/octet-stream")
                .to_owned();
            Ok(Some(V3ContentPart::Image {
                media_type,
                bytes: decode_base64_or_raw(raw_data),
            }))
        }
        _ => Ok(None),
    }
}

fn extract_provider_item_id(
    obj: &serde_json::Map<String, Value>,
    line_no: usize,
) -> Result<Option<ProviderItemId>, JsonlMigrationError> {
    let raw_opt = obj
        .get("providerMetadata")
        .and_then(Value::as_object)
        .and_then(|pm| pm.get("itemId"))
        .and_then(Value::as_str)
        .or_else(|| obj.get("itemId").and_then(Value::as_str));

    match raw_opt {
        Some(raw) if !raw.is_empty() => {
            let item_id =
                ProviderItemId::new(raw).map_err(|error| JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("invalid `itemId` `{raw}`: {error}"),
                })?;
            Ok(Some(item_id))
        }
        _ => Ok(None),
    }
}

fn extract_remote_openai_compaction_provider(
    obj: &serde_json::Map<String, Value>,
) -> Option<String> {
    let preserve = obj.get("preserveData")?.as_object()?;
    let remote = preserve
        .get("openaiRemoteCompaction")
        .or_else(|| preserve.get("compactionV2"))?
        .as_object()?;
    remote
        .get("provider")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Iterative 3-color DFS detecting any cycle (`A -> B -> A` or `A -> A`) anywhere in the
/// parsed JSONL v3 `(id, parentId)` entry graph.
#[expect(
    clippy::indexing_slicing,
    reason = "`color` is as long as `entries`, `start_idx` ranges over it, and `index_by_id` only holds positions of parsed `entries`"
)]
fn detect_parent_cycles(
    entries: &[V3Entry],
    index_by_id: &HashMap<String, usize>,
) -> Result<(), JsonlMigrationError> {
    // 0 = unvisited, 1 = visiting (on current chain), 2 = verified acyclic
    let mut color = vec![0u8; entries.len()];
    let mut chain: Vec<usize> = Vec::new();

    for start_idx in 0..entries.len() {
        if color[start_idx] != 0 {
            continue;
        }
        chain.clear();
        let mut curr_opt = Some(start_idx);

        while let Some(curr) = curr_opt {
            match color[curr] {
                0 => {
                    color[curr] = 1;
                    chain.push(curr);
                    curr_opt = entries[curr]
                        .parent_id
                        .as_deref()
                        .and_then(|pid| index_by_id.get(pid).copied());
                }
                1 => {
                    return Err(JsonlMigrationError::CycleDetected {
                        entry_id: entries[curr].id.clone(),
                    });
                }
                _ => break,
            }
        }

        for &visited in &chain {
            color[visited] = 2;
        }
    }

    Ok(())
}

/// Decode standard Base64 payload bytes (falling back to raw UTF-8 bytes if not valid Base64).
fn decode_base64_or_raw(input: &str) -> Vec<u8> {
    decode_standard_base64(input).unwrap_or_else(|| input.as_bytes().to_vec())
}

fn decode_standard_base64(input: &str) -> Option<Vec<u8>> {
    let filtered: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if filtered.is_empty() || !filtered.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    for chunk in filtered.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, (&byte, val)) in chunk.iter().zip(&mut vals).enumerate() {
            if byte == b'=' {
                if i < 2 || (i == 2 && chunk[3] != b'=') {
                    return None;
                }
                pad += 1;
                *val = 0;
            } else {
                if pad > 0 {
                    return None;
                }
                *val = match byte {
                    b'A'..=b'Z' => byte - b'A',
                    b'a'..=b'z' => byte - b'a' + 26,
                    b'0'..=b'9' => byte - b'0' + 52,
                    b'+' | b'-' => 62,
                    b'/' | b'_' => 63,
                    _ => return None,
                };
            }
        }
        let triple = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        out.push(((triple >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if pad == 0 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Some(out)
}
