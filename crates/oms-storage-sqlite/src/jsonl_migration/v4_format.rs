//! JSONL v4 records, and validation of a complete v4 document.

use std::collections::{BTreeMap, HashMap, HashSet};

use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentDigest, ContractError, DeliveryState,
    ExecutionContextScope, InjectionReceipt, JournalEntry, MAX_SESSION_NOTES, RetentionRecord,
    RetentionStatus, SESSION_SCHEMA_VERSION, SessionHeader, SessionNote,
};
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    error::JsonlMigrationError,
    json_fields::{parse_json_object, required_non_empty_str},
};
use crate::{
    schema::{
        MoveState, sha256_hex_from_blob_ref, validate_session_uuid, verify_digest_and_blob_ref,
    },
    store::{
        BranchMetadata, EntryLabel, ResetBoundary, SessionIdCounters, StoredCheckpoint,
        StoredReplayAttachment, validate_stored_text,
    },
    transcript_arena::TranscriptArenaRow,
};

/// Line-1 envelope `type` discriminator for OMS v2 JSONL v4 exports (RFC-0001 §8.2).
pub const JSONL_V4_HEADER_TYPE: &str = "oms_session_v4";

/// Numeric interchange schema version for OMS v2 JSONL v4 exports.
pub const JSONL_V4_SCHEMA_VERSION: u32 = 4;

pub(super) const V4_BLOB_TYPE: &str = "oms_blob_v4";
pub(super) const V4_TRANSCRIPT_ENTRY_TYPE: &str = "oms_transcript_entry_v4";
pub(super) const V4_INJECTION_RECEIPT_TYPE: &str = "oms_injection_receipt_v4";
pub(super) const V4_RETENTION_RECORD_TYPE: &str = "oms_retention_record_v4";
pub(super) const V4_JOURNAL_ENTRY_TYPE: &str = "oms_journal_entry_v4";
pub(super) const V4_REPLAY_ATTACHMENT_TYPE: &str = "oms_replay_attachment_v4";
pub(super) const V4_SESSION_NOTE_TYPE: &str = "oms_session_note_v4";
pub(super) const V4_BRANCH_METADATA_TYPE: &str = "oms_branch_metadata_v4";
pub(super) const V4_ENTRY_LABEL_TYPE: &str = "oms_entry_label_v4";
pub(super) const V4_CHECKPOINT_TYPE: &str = "oms_checkpoint_v4";
pub(super) const V4_RESET_BOUNDARY_TYPE: &str = "oms_reset_boundary_v4";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct V4HeaderEnvelope {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    #[serde(default = "default_oms_session_schema")]
    pub(super) oms_session_schema: String,
    pub(crate) header: SessionHeader,
    #[serde(default)]
    pub(super) title: Option<String>,
    #[serde(default = "default_active_move_state")]
    pub(super) move_state: MoveState,
    #[serde(default)]
    pub(super) pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) session_uuid: Option<String>,
    /// Files from older builds do not have the ID counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) id_counters: Option<SessionIdCounters>,
    /// Number of records after this line, by which an import notices a file that was cut off.
    /// Files from older builds do not have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) record_count: Option<u64>,
}

fn default_oms_session_schema() -> String {
    SESSION_SCHEMA_VERSION.to_owned()
}

const fn default_active_move_state() -> MoveState {
    MoveState::Active
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4BlobLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) blob_ref: BlobRef,
    pub(super) sha256_hex: String,
    pub(super) scopes: Vec<String>,
    /// Inline lowercase hex bytes for standalone JSONL v4 exports and legacy archives.
    /// Omitted inside portable archives where blob bytes live once under `blobs/<sha256>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) bytes_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ValidatedV4Blob {
    pub(super) blob_ref: BlobRef,
    pub(crate) sha256_hex: String,
    pub(super) scopes: Vec<String>,
    pub(crate) bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4TranscriptEntryLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) seq: u64,
    pub(super) parent_seq: Option<u64>,
    pub(super) branch_id: BranchId,
    pub(super) entry_id: u64,
    pub(super) parent_entry_id: Option<u64>,
    pub(super) created_at_unix_ms: u64,
    pub(super) message: CanonicalMessage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4InjectionReceiptLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) branch_id: BranchId,
    pub(super) receipt: InjectionReceipt,
    #[serde(default)]
    pub(super) erased: bool,
    #[serde(default)]
    pub(super) erased_at_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4RetentionRecordLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) record: RetentionRecord,
    /// Files from older builds do not have it. Their records belong to the scope of the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) scope: Option<ExecutionContextScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4JournalEntryLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) entry: JournalEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4ReplayAttachmentLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) record: StoredReplayAttachment,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4SessionNoteLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) note: SessionNote,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4BranchMetadataLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) record: BranchMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4EntryLabelLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) record: EntryLabel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4CheckpointLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) record: StoredCheckpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct V4ResetBoundaryLine {
    #[serde(rename = "type")]
    pub(super) record_type: String,
    pub(super) schema_version: u32,
    pub(super) record: ResetBoundary,
}

#[derive(Debug)]
pub(crate) struct ParsedV4Document {
    pub(crate) envelope: V4HeaderEnvelope,
    pub(crate) blobs: Vec<ValidatedV4Blob>,
    pub(super) transcript_entries: Vec<TranscriptArenaRow>,
    pub(super) adopted_receipts: Vec<V4InjectionReceiptLine>,
    pub(super) retention_records: Vec<V4RetentionRecordLine>,
    pub(super) journal_entries: Vec<V4JournalEntryLine>,
    pub(super) replay_attachments: Vec<StoredReplayAttachment>,
    pub(super) session_notes: Vec<SessionNote>,
    pub(super) branch_metadata: Vec<BranchMetadata>,
    pub(super) entry_labels: Vec<EntryLabel>,
    pub(super) checkpoints: Vec<StoredCheckpoint>,
    pub(super) reset_boundaries: Vec<ResetBoundary>,
}

pub(crate) fn parse_and_validate_v4(jsonl_v4: &str) -> Result<ParsedV4Document, SdkError> {
    parse_and_validate_v4_with_external_blobs(jsonl_v4, None)
}

pub(crate) fn parse_and_validate_v4_with_external_blobs(
    jsonl_v4: &str,
    external_blobs: Option<&BTreeMap<String, Vec<u8>>>,
) -> Result<ParsedV4Document, SdkError> {
    let mut non_empty_lines: Vec<(usize, &str)> = Vec::new();
    for (idx, raw_line) in jsonl_v4.split('\n').enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            continue;
        }
        non_empty_lines.push((line_no, trimmed));
    }

    let Some((&(hdr_line_no, hdr_raw), record_lines)) = non_empty_lines.split_first() else {
        return Err(JsonlMigrationError::InvalidFormat {
            line: 1,
            reason: "empty JSONL v4 input".to_owned(),
        }
        .into());
    };

    // Validate line 1 is `{"type":"oms_session_v4","schema_version":4,...}`.
    let hdr_obj = parse_json_object(hdr_line_no, hdr_raw)?;
    let hdr_type = required_non_empty_str(&hdr_obj, "type", hdr_line_no)?;
    if hdr_type != JSONL_V4_HEADER_TYPE {
        if hdr_type == "session" || hdr_type == "title" {
            let legacy_ver = hdr_obj.get("version").and_then(Value::as_u64);
            return Err(JsonlMigrationError::UnsupportedVersion {
                format: "OMS JSONL v4",
                expected: u64::from(JSONL_V4_SCHEMA_VERSION),
                found: legacy_ver,
            }
            .into());
        }
        return Err(JsonlMigrationError::InvalidFormat {
            line: hdr_line_no,
            reason: format!(
                "expected `{JSONL_V4_HEADER_TYPE}` header on line 1, found `{hdr_type}`"
            ),
        }
        .into());
    }

    let ver_u64 = hdr_obj.get("schema_version").and_then(Value::as_u64);
    if ver_u64 != Some(u64::from(JSONL_V4_SCHEMA_VERSION)) {
        return Err(JsonlMigrationError::UnsupportedVersion {
            format: "OMS JSONL v4",
            expected: u64::from(JSONL_V4_SCHEMA_VERSION),
            found: ver_u64,
        }
        .into());
    }

    let mut envelope: V4HeaderEnvelope =
        serde_json::from_str(hdr_raw).map_err(|error| JsonlMigrationError::InvalidFormat {
            line: hdr_line_no,
            reason: format!("invalid `{JSONL_V4_HEADER_TYPE}` header payload: {error}"),
        })?;
    if let Some(ref raw_uuid) = envelope.session_uuid {
        let normalized = validate_session_uuid(raw_uuid)?;
        envelope.session_uuid = Some(normalized);
    }
    let session_id = envelope.header.session_id;

    let found_records = record_lines.len() as u64;
    if let Some(announced) = envelope.record_count {
        if announced != found_records {
            return Err(JsonlMigrationError::InvalidFormat {
                line: hdr_line_no,
                reason: format!(
                    "the header announces {announced} records, but {found_records} follow; the file is incomplete or was changed"
                ),
            }
            .into());
        }
    }

    let mut blobs: Vec<ValidatedV4Blob> = Vec::new();
    let mut blob_hex_by_ref: HashMap<String, String> = HashMap::new();
    let mut transcript_entries: Vec<TranscriptArenaRow> = Vec::new();
    let mut seen_seqs: HashSet<u64> = HashSet::new();
    let mut prev_seq: u64 = 0;
    let mut seen_branch_entries: HashSet<(u64, u64)> = HashSet::new();
    let mut adopted_receipts: Vec<V4InjectionReceiptLine> = Vec::new();
    let mut seen_receipt_ids: HashSet<String> = HashSet::new();
    let mut retention_records: Vec<V4RetentionRecordLine> = Vec::new();
    let mut seen_retention_keys: HashSet<String> = HashSet::new();
    let mut journal_entries: Vec<V4JournalEntryLine> = Vec::new();
    let mut prev_journal_seq: u64 = 0;
    let mut replay_attachments: Vec<StoredReplayAttachment> = Vec::new();
    let mut session_notes: Vec<SessionNote> = Vec::new();
    let mut seen_note_ids: HashSet<String> = HashSet::new();
    let mut branch_metadata: Vec<BranchMetadata> = Vec::new();
    let mut seen_branch_metadata: HashSet<u64> = HashSet::new();
    let mut entry_labels: Vec<EntryLabel> = Vec::new();
    let mut seen_entry_labels: HashSet<(u64, u64)> = HashSet::new();
    let mut checkpoints: Vec<StoredCheckpoint> = Vec::new();
    let mut seen_checkpoints: HashSet<(u64, String)> = HashSet::new();
    let mut reset_boundaries: Vec<ResetBoundary> = Vec::new();

    for &(line_no, raw) in record_lines {
        let obj = parse_json_object(line_no, raw)?;
        let rtype = required_non_empty_str(&obj, "type", line_no)?;
        let line_ver = obj.get("schema_version").and_then(Value::as_u64);
        if line_ver != Some(u64::from(JSONL_V4_SCHEMA_VERSION)) {
            return Err(JsonlMigrationError::UnsupportedVersion {
                format: "OMS JSONL v4 record",
                expected: u64::from(JSONL_V4_SCHEMA_VERSION),
                found: line_ver,
            }
            .into());
        }

        match rtype {
            V4_BLOB_TYPE => {
                let blob_line: V4BlobLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_BLOB_TYPE}` record: {error}"),
                    }
                })?;
                if blob_line.scopes.is_empty() || blob_line.scopes.iter().any(String::is_empty) {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "blob `scopes` must contain at least one non-empty scope"
                            .to_owned(),
                    }
                    .into());
                }
                let expected_digest = ContentDigest::from_hex(&blob_line.sha256_hex)?;
                let bytes = if let Some(raw_hex) = &blob_line.bytes_hex {
                    hex::decode(raw_hex).map_err(|error| JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid hex in `bytes_hex`: {error}"),
                    })?
                } else {
                    let Some(ext_map) = external_blobs else {
                        return Err(JsonlMigrationError::InvalidFormat {
                            line: line_no,
                            reason: format!(
                                "blob `{}` omits inline `bytes_hex` and no external archive blobs were provided",
                                blob_line.blob_ref
                            ),
                        }
                        .into());
                    };
                    let Some(ext_bytes) = ext_map.get(expected_digest.as_hex()) else {
                        return Err(JsonlMigrationError::InvalidFormat {
                            line: line_no,
                            reason: format!(
                                "blob `{}` (`blobs/{}`) is missing from external archive blobs",
                                blob_line.blob_ref,
                                expected_digest.as_hex()
                            ),
                        }
                        .into());
                    };
                    ext_bytes.clone()
                };
                let (canonical_ref, computed_hex) =
                    verify_digest_and_blob_ref(&expected_digest, &bytes)?;
                if canonical_ref != blob_line.blob_ref {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "blob_ref `{}` does not match verified digest ref `{canonical_ref}`",
                            blob_line.blob_ref
                        ),
                    }
                    .into());
                }
                if blob_line.bytes_hex.is_some() {
                    if let Some(ext_bytes) = external_blobs.and_then(|map| map.get(&computed_hex)) {
                        if ext_bytes != &bytes {
                            return Err(JsonlMigrationError::InvalidFormat {
                                line: line_no,
                                reason: format!(
                                    "inline `bytes_hex` for blob `{}` does not match external archive bytes",
                                    blob_line.blob_ref
                                ),
                            }
                            .into());
                        }
                    }
                }
                blob_hex_by_ref
                    .insert(blob_line.blob_ref.as_str().to_owned(), computed_hex.clone());
                blobs.push(ValidatedV4Blob {
                    blob_ref: blob_line.blob_ref,
                    sha256_hex: computed_hex,
                    scopes: blob_line.scopes,
                    bytes,
                });
            }

            V4_TRANSCRIPT_ENTRY_TYPE => {
                let entry_line: V4TranscriptEntryLine =
                    serde_json::from_str(raw).map_err(|error| {
                        JsonlMigrationError::InvalidFormat {
                            line: line_no,
                            reason: format!("invalid `{V4_TRANSCRIPT_ENTRY_TYPE}` record: {error}"),
                        }
                    })?;
                if entry_line.seq == 0 || entry_line.seq <= prev_seq {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "transcript `seq` must be >= 1 and strictly increasing (prev {prev_seq}, got {})",
                            entry_line.seq
                        ),
                    }
                    .into());
                }
                if let Some(p_seq) = entry_line.parent_seq {
                    if p_seq >= entry_line.seq {
                        return Err(JsonlMigrationError::CycleDetected {
                            entry_id: format!("seq:{}", entry_line.seq),
                        }
                        .into());
                    }
                    if !seen_seqs.contains(&p_seq) {
                        return Err(JsonlMigrationError::InvalidFormat {
                            line: line_no,
                            reason: format!(
                                "transcript `parent_seq` {p_seq} not found prior to `seq` {}",
                                entry_line.seq
                            ),
                        }
                        .into());
                    }
                }
                if entry_line.branch_id.as_u64() == 0 || entry_line.entry_id == 0 {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "`branch_id` and `entry_id` must be >= 1".to_owned(),
                    }
                    .into());
                }
                if entry_line.entry_id != entry_line.message.entry_id
                    || entry_line.parent_entry_id != entry_line.message.parent_entry_id
                {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason:
                            "transcript envelope `entry_id`/`parent_entry_id` mismatch `message`"
                                .to_owned(),
                    }
                    .into());
                }
                if let Some(pe) = entry_line.parent_entry_id {
                    if pe >= entry_line.entry_id {
                        return Err(JsonlMigrationError::CycleDetected {
                            entry_id: format!("entry:{}", entry_line.entry_id),
                        }
                        .into());
                    }
                }
                if !seen_branch_entries.insert((entry_line.branch_id.as_u64(), entry_line.entry_id))
                {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "duplicate transcript `(branch_id={}, entry_id={})`",
                            entry_line.branch_id, entry_line.entry_id
                        ),
                    }
                    .into());
                }
                seen_seqs.insert(entry_line.seq);
                prev_seq = entry_line.seq;
                transcript_entries.push(TranscriptArenaRow {
                    seq: entry_line.seq,
                    parent_seq: entry_line.parent_seq,
                    branch_id: entry_line.branch_id,
                    entry_id: entry_line.entry_id,
                    parent_entry_id: entry_line.parent_entry_id,
                    created_at_unix_ms: entry_line.created_at_unix_ms,
                    message: entry_line.message,
                });
            }

            V4_INJECTION_RECEIPT_TYPE => {
                let receipt_line: V4InjectionReceiptLine =
                    serde_json::from_str(raw).map_err(|error| {
                        JsonlMigrationError::InvalidFormat {
                            line: line_no,
                            reason: format!(
                                "invalid `{V4_INJECTION_RECEIPT_TYPE}` record: {error}"
                            ),
                        }
                    })?;
                if receipt_line.branch_id.as_u64() == 0 {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "receipt `branch_id` must be >= 1".to_owned(),
                    }
                    .into());
                }
                receipt_line.receipt.validate_delivery_invariants()?;
                if receipt_line.receipt.delivery_state != DeliveryState::CanonicallyAdopted {
                    return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                        format!(
                            "JSONL v4 exported receipt `{}` must be CanonicallyAdopted, got {:?}",
                            receipt_line.receipt.injection_id, receipt_line.receipt.delivery_state
                        ),
                    )));
                }
                if !seen_receipt_ids.insert(receipt_line.receipt.injection_id.clone()) {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "duplicate injection receipt `{}`",
                            receipt_line.receipt.injection_id
                        ),
                    }
                    .into());
                }
                adopted_receipts.push(receipt_line);
            }

            V4_RETENTION_RECORD_TYPE => {
                let ret: V4RetentionRecordLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_RETENTION_RECORD_TYPE}` record: {error}"),
                    }
                })?;
                if ret.record.session_id != session_id {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "retention record `{}` session_id {} does not match header {}",
                            ret.record.idempotency_key, ret.record.session_id, session_id
                        ),
                    }
                    .into());
                }
                if ret.record.status == RetentionStatus::BackendAcknowledged
                    && ret.record.acknowledged_at_unix_ms.is_none()
                {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "retention record `{}` is BackendAcknowledged without `acknowledged_at_unix_ms`",
                            ret.record.idempotency_key
                        ),
                    }
                    .into());
                }
                if !seen_retention_keys.insert(ret.record.idempotency_key.as_str().to_owned()) {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "duplicate retention idempotency_key `{}`",
                            ret.record.idempotency_key
                        ),
                    }
                    .into());
                }
                retention_records.push(ret);
            }

            V4_JOURNAL_ENTRY_TYPE => {
                let j: V4JournalEntryLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_JOURNAL_ENTRY_TYPE}` record: {error}"),
                    }
                })?;
                if j.entry.session_id != session_id {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "journal entry session_id {} does not match header {}",
                            j.entry.session_id, session_id
                        ),
                    }
                    .into());
                }
                if j.entry.journal_seq == 0 || j.entry.journal_seq <= prev_journal_seq {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "journal_seq must be >= 1 and strictly increasing (prev {prev_journal_seq}, got {})",
                            j.entry.journal_seq
                        ),
                    }
                    .into());
                }
                prev_journal_seq = j.entry.journal_seq;
                journal_entries.push(j);
            }

            V4_REPLAY_ATTACHMENT_TYPE => {
                let line: V4ReplayAttachmentLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_REPLAY_ATTACHMENT_TYPE}` record: {error}"),
                    }
                })?;
                if line.record.branch_id.as_u64() == 0 || line.record.entry_id == 0 {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "replay attachment `branch_id` and `entry_id` must be >= 1"
                            .to_owned(),
                    }
                    .into());
                }
                replay_attachments.push(line.record);
            }

            V4_SESSION_NOTE_TYPE => {
                let line: V4SessionNoteLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_SESSION_NOTE_TYPE}` record: {error}"),
                    }
                })?;
                line.note.validate()?;
                if !seen_note_ids.insert(line.note.id.as_str().to_owned()) {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("duplicate session note `{}`", line.note.id),
                    }
                    .into());
                }
                if session_notes.len() >= MAX_SESSION_NOTES {
                    return Err(SdkError::Contract(ContractError::SchemaLimitExceeded {
                        field: "session_notes",
                        max: MAX_SESSION_NOTES,
                        actual: session_notes.len().saturating_add(1),
                    }));
                }
                session_notes.push(line.note);
            }

            V4_BRANCH_METADATA_TYPE => {
                let line: V4BranchMetadataLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_BRANCH_METADATA_TYPE}` record: {error}"),
                    }
                })?;
                if line.record.session_id != session_id {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "branch metadata session_id {} does not match header {}",
                            line.record.session_id, session_id
                        ),
                    }
                    .into());
                }
                if line.record.branch_id.as_u64() == 0
                    || line
                        .record
                        .parent_branch_id
                        .is_some_and(|parent| parent.as_u64() == 0)
                    || line.record.branch_of_entry_id == Some(0)
                {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "branch metadata IDs must be >= 1".to_owned(),
                    }
                    .into());
                }
                if !seen_branch_metadata.insert(line.record.branch_id.as_u64()) {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "duplicate branch metadata for branch_id {}",
                            line.record.branch_id
                        ),
                    }
                    .into());
                }
                branch_metadata.push(line.record);
            }

            V4_ENTRY_LABEL_TYPE => {
                let line: V4EntryLabelLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_ENTRY_LABEL_TYPE}` record: {error}"),
                    }
                })?;
                if line.record.session_id != session_id {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "entry label session_id {} does not match header {}",
                            line.record.session_id, session_id
                        ),
                    }
                    .into());
                }
                if line.record.branch_id.as_u64() == 0 || line.record.entry_id == 0 {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "entry label `branch_id` and `entry_id` must be >= 1".to_owned(),
                    }
                    .into());
                }
                validate_text(line_no, "entry label", &line.record.label)?;
                if !seen_entry_labels.insert((line.record.branch_id.as_u64(), line.record.entry_id))
                {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "duplicate entry label for `(branch_id={}, entry_id={})`",
                            line.record.branch_id, line.record.entry_id
                        ),
                    }
                    .into());
                }
                entry_labels.push(line.record);
            }

            V4_CHECKPOINT_TYPE => {
                let line: V4CheckpointLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_CHECKPOINT_TYPE}` record: {error}"),
                    }
                })?;
                if line.record.session_id != session_id {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "checkpoint session_id {} does not match header {}",
                            line.record.session_id, session_id
                        ),
                    }
                    .into());
                }
                if line.record.branch_id.as_u64() == 0 || line.record.entry_id == 0 {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "checkpoint `branch_id` and `entry_id` must be >= 1".to_owned(),
                    }
                    .into());
                }
                validate_text(line_no, "checkpoint name", &line.record.name)?;
                if !seen_checkpoints
                    .insert((line.record.branch_id.as_u64(), line.record.name.clone()))
                {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "duplicate checkpoint `{}` on branch {}",
                            line.record.name, line.record.branch_id
                        ),
                    }
                    .into());
                }
                checkpoints.push(line.record);
            }

            V4_RESET_BOUNDARY_TYPE => {
                let line: V4ResetBoundaryLine = serde_json::from_str(raw).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid `{V4_RESET_BOUNDARY_TYPE}` record: {error}"),
                    }
                })?;
                if line.record.session_id != session_id {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!(
                            "reset boundary session_id {} does not match header {}",
                            line.record.session_id, session_id
                        ),
                    }
                    .into());
                }
                if line.record.branch_id.as_u64() == 0 {
                    return Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: "reset boundary `branch_id` must be >= 1".to_owned(),
                    }
                    .into());
                }
                validate_text(line_no, "reset reason", &line.record.reason)?;
                reset_boundaries.push(line.record);
            }

            other => {
                return Err(JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("unknown JSONL v4 record type `{other}`"),
                }
                .into());
            }
        }
    }

    // Verify every non-erased adopted receipt has a matching verified blob in the v4 bundle.
    for rec in &adopted_receipts {
        if !rec.erased {
            let Some(blob_hex) = blob_hex_by_ref.get(rec.receipt.rendered_content_ref.as_str())
            else {
                return Err(JsonlMigrationError::InvalidFormat {
                    line: 1,
                    reason: format!(
                        "missing frozen content blob `{}` for adopted receipt `{}`",
                        rec.receipt.rendered_content_ref, rec.receipt.injection_id
                    ),
                }
                .into());
            };
            if blob_hex != rec.receipt.rendered_content_digest.as_hex() {
                return Err(JsonlMigrationError::InvalidFormat {
                    line: 1,
                    reason: format!(
                        "digest mismatch for adopted receipt `{}`: expected {}, blob {}",
                        rec.receipt.injection_id,
                        rec.receipt.rendered_content_digest.as_hex(),
                        blob_hex
                    ),
                }
                .into());
            }
        }
    }

    // Verify every non-deleted retention outbox record has a matching verified blob in the v4 bundle.
    for ret in &retention_records {
        if ret.record.status != RetentionStatus::Deleted {
            let expected_hex = sha256_hex_from_blob_ref(&ret.record.payload_ref)?;
            let Some(blob_hex) = blob_hex_by_ref.get(ret.record.payload_ref.as_str()) else {
                return Err(JsonlMigrationError::InvalidFormat {
                    line: 1,
                    reason: format!(
                        "missing retention payload blob `{}` for retention record `{}`",
                        ret.record.payload_ref, ret.record.idempotency_key
                    ),
                }
                .into());
            };
            if blob_hex != &expected_hex {
                return Err(JsonlMigrationError::InvalidFormat {
                    line: 1,
                    reason: format!(
                        "digest mismatch for retention record `{}`: expected {expected_hex}, blob {blob_hex}",
                        ret.record.idempotency_key
                    ),
                }
                .into());
            }
        }
    }

    // Verify every replay attachment has its payload blob in the v4 bundle.
    for stored in &replay_attachments {
        let payload_ref = stored.attachment.payload_ref.as_str();
        if !blob_hex_by_ref.contains_key(payload_ref) {
            return Err(JsonlMigrationError::InvalidFormat {
                line: 1,
                reason: format!(
                    "missing replay payload blob `{payload_ref}` for transcript entry {}",
                    stored.entry_id
                ),
            }
            .into());
        }
    }

    validate_reset_cutoffs(&transcript_entries, &reset_boundaries)?;

    Ok(ParsedV4Document {
        envelope,
        blobs,
        transcript_entries,
        adopted_receipts,
        retention_records,
        journal_entries,
        replay_attachments,
        session_notes,
        branch_metadata,
        entry_labels,
        checkpoints,
        reset_boundaries,
    })
}

/// New messages get entry IDs above the last one of their branch. A cutoff behind that entry would
/// hide them from the model.
fn validate_reset_cutoffs(
    transcript: &[TranscriptArenaRow],
    boundaries: &[ResetBoundary],
) -> Result<(), JsonlMigrationError> {
    let mut last_entries: HashMap<u64, u64> = HashMap::new();
    for row in transcript {
        let last = last_entries.entry(row.branch_id.as_u64()).or_default();
        *last = row.entry_id.max(*last);
    }

    for boundary in boundaries {
        let last = last_entries
            .get(&boundary.branch_id.as_u64())
            .copied()
            .unwrap_or(0);
        if boundary.after_entry_id > last {
            return Err(JsonlMigrationError::InvalidFormat {
                line: 1,
                reason: format!(
                    "reset boundary after entry {} is behind the last entry {last} of branch {}",
                    boundary.after_entry_id, boundary.branch_id
                ),
            });
        }
    }
    Ok(())
}

fn validate_text(line: usize, field: &str, text: &str) -> Result<(), JsonlMigrationError> {
    validate_stored_text(field, text).map_err(|error| JsonlMigrationError::InvalidFormat {
        line,
        reason: error.to_string(),
    })
}
