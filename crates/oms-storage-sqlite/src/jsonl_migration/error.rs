//! Errors for malformed or unsupported JSONL transcripts.

use oms_sdk::SdkError;
use thiserror::Error;

/// Structured validation errors raised while parsing or validating JSONL v3 / v4 transcripts.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JsonlMigrationError {
    /// Corrupt JSON syntax, missing required fields, duplicate IDs, or structural violation.
    #[error("InvalidFormat at line {line}: {reason}")]
    InvalidFormat { line: usize, reason: String },

    /// Session header declared an unsupported or mismatched format version.
    #[error("UnsupportedVersion for {format}: expected version {expected}, found {found:?}")]
    UnsupportedVersion {
        format: &'static str,
        expected: u64,
        found: Option<u64>,
    },

    /// Entry graph contains a `parentId` / `parent_seq` cycle (`A -> B -> A` or self-loop).
    #[error("CycleDetected in entry parent graph involving `{entry_id}`")]
    CycleDetected { entry_id: String },
}

impl From<JsonlMigrationError> for SdkError {
    fn from(err: JsonlMigrationError) -> Self {
        SdkError::InvalidArgument(err.to_string())
    }
}
