//! Typed access to the fields of one JSONL line.

use serde_json::Value;

use super::error::JsonlMigrationError;

pub(super) fn parse_json_object(
    line_no: usize,
    raw: &str,
) -> Result<serde_json::Map<String, Value>, JsonlMigrationError> {
    let val: Value =
        serde_json::from_str(raw).map_err(|error| JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: format!("malformed JSON: {error}"),
        })?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: "JSONL line must be a JSON object".to_owned(),
        }),
    }
}

pub(super) fn required_non_empty_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    field: &str,
    line_no: usize,
) -> Result<&'a str, JsonlMigrationError> {
    let text = obj.get(field).and_then(Value::as_str).ok_or_else(|| {
        JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: format!("missing or non-string required field `{field}`"),
        }
    })?;
    if text.is_empty() {
        return Err(JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: format!("field `{field}` must not be empty"),
        });
    }
    Ok(text)
}

pub(super) fn optional_str_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    field: &str,
    line_no: usize,
) -> Result<Option<&'a str>, JsonlMigrationError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: format!("field `{field}` must be a string or null"),
        }),
    }
}
