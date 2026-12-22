//! The optional 256-byte title line at the start of a JSONL v3 file.

use serde_json::Value;

use super::{error::JsonlMigrationError, json_fields::optional_str_field};

/// Fixed byte width (including trailing `\n`) of the optional line-1 `title` slot in JSONL v3.
pub const JSONL_V3_TITLE_SLOT_BYTES: usize = 256;

/// Format an authentic fixed-width 256-byte (`JSONL_V3_TITLE_SLOT_BYTES`, including trailing `\n`)
/// line-1 `title` slot matching `oh-my-soup`'s `serializeTitleSlot`.
pub fn format_v3_title_slot(
    title: &str,
    source: Option<&str>,
    updated_at: &str,
) -> Result<String, JsonlMigrationError> {
    if let Some(src) = source {
        if src != "auto" && src != "user" {
            return Err(JsonlMigrationError::InvalidFormat {
                line: 1,
                reason: format!("invalid title slot source `{src}`; expected `auto` or `user`"),
            });
        }
    }

    let build_line = |candidate: &str, pad: &str| -> String {
        let mut obj = serde_json::Map::new();
        obj.insert("type".to_owned(), Value::String("title".to_owned()));
        obj.insert("v".to_owned(), Value::Number(1u64.into()));
        obj.insert("title".to_owned(), Value::String(candidate.to_owned()));
        if let Some(src) = source {
            obj.insert("source".to_owned(), Value::String(src.to_owned()));
        }
        obj.insert("updatedAt".to_owned(), Value::String(updated_at.to_owned()));
        obj.insert("pad".to_owned(), Value::String(pad.to_owned()));
        let mut line = serde_json::to_string(&Value::Object(obj)).unwrap_or_default();
        line.push('\n');
        line
    };

    if build_line("", "").len() > JSONL_V3_TITLE_SLOT_BYTES {
        return Err(JsonlMigrationError::InvalidFormat {
            line: 1,
            reason: "title slot metadata exceeds 256-byte fixed slot size".to_owned(),
        });
    }

    let chars: Vec<char> = title.chars().collect();
    let mut low = 0usize;
    let mut high = chars.len();
    let mut best = String::new();
    while low <= high {
        let mid = low + (high - low) / 2;
        let candidate: String = chars.iter().take(mid).collect();
        if build_line(&candidate, "").len() <= JSONL_V3_TITLE_SLOT_BYTES {
            best = candidate;
            low = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            high = mid - 1;
        }
    }

    let unpadded_len = build_line(&best, "").len();
    let pad_bytes = JSONL_V3_TITLE_SLOT_BYTES - unpadded_len;
    let padded = build_line(&best, &" ".repeat(pad_bytes));
    if padded.len() != JSONL_V3_TITLE_SLOT_BYTES {
        return Err(JsonlMigrationError::InvalidFormat {
            line: 1,
            reason: format!(
                "title slot serialization produced {} bytes instead of {}",
                padded.len(),
                JSONL_V3_TITLE_SLOT_BYTES
            ),
        });
    }
    Ok(padded)
}

pub(super) fn parse_v3_title_slot_object(
    obj: &serde_json::Map<String, Value>,
    line_no: usize,
) -> Result<Option<String>, JsonlMigrationError> {
    if let Some(v_val) = obj.get("v") {
        if v_val.as_u64() != Some(1) {
            return Err(JsonlMigrationError::InvalidFormat {
                line: line_no,
                reason: format!("unsupported title slot version `{v_val}`; expected 1"),
            });
        }
    }
    let title = obj.get("title").and_then(Value::as_str).ok_or_else(|| {
        JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: "title slot entry requires string field `title`".to_owned(),
        }
    })?;
    if let Some(src) = optional_str_field(obj, "source", line_no)? {
        if src != "auto" && src != "user" {
            return Err(JsonlMigrationError::InvalidFormat {
                line: line_no,
                reason: format!("invalid title slot `source` `{src}`"),
            });
        }
    }
    let _ = optional_str_field(obj, "updatedAt", line_no)?;
    let _ = optional_str_field(obj, "pad", line_no)?;

    if title.is_empty() {
        Ok(None)
    } else {
        Ok(Some(title.to_owned()))
    }
}
