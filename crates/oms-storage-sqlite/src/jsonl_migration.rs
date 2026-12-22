//! Legacy `oh-my-soup` JSONL v3 session importer and versioned OMS v2 JSONL v4
//! interchange exporter/importer (RFC-0001 v5 §4.4 Slot 4, §7 Phase 2, §8.2).
//!
//! # Architectural Invariants
//! - **Format Separation (RFC-0001 §8.2)**: Never reuses legacy JSONL `v3` for OMS v2 state.
//!   `import_jsonl_v3` strictly accepts `version == 3`, while `export_jsonl_v4` / `import_jsonl_v4`
//!   exclusively use the distinct `{"type":"oms_session_v4","schema_version":4,...}` envelope.
//! - **All-or-Nothing Atomic Fenced Transactions**: All JSONL lines, versions, digests, and
//!   `(id, parentId)` / `(seq, parent_seq)` DAG invariants are validated *before* writing any rows,
//!   and the entire import executes inside a single `BEGIN IMMEDIATE` transaction so rejected
//!   inputs leave zero partial database rows.
//! - **Active-Branch Projection**: Honors the optional fixed-width 256-byte line-1 `title` slot,
//!   subsequent `title_change` overrides, `activeLeafId` on off-branch bookkeeping entries
//!   (`model_usage`, `custom`, etc.), `reset_boundary`, latest readable `compaction` summary +
//!   `firstKeptEntryId`, and 1:1 `toolCall <-> toolResult` canonical pairing (`parent_seq < seq`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentBlock, ContentDigest, ContractError, DeliveryState,
    EffectLifecycleState, EngineId, ExecutionContextScope, ExecutionOwner, InjectionReceipt,
    JournalEntry, LeaseEpoch, LogicalCallId, MessageRole, ProviderCallId, ProviderItemId,
    RetentionRecord, RetentionStatus, SESSION_SCHEMA_VERSION, SessionHeader, SessionId,
    ToolCallSpec, ToolOutcome, ToolOutput, ToolResultBlock, TurnId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    schema::{
        MoveState, UNSCOPED_BLOB_SCOPE, context_blob_scope, delivery_state_to_db, i64_to_u64,
        lifecycle_state_to_db, now_unix_ms, retention_status_to_db, session_blob_scope,
        sha256_hex_from_blob_ref, sqlite_err, u64_to_i64, verify_digest_and_blob_ref,
    },
    store::{SqliteSessionStore, persist_verified_blob_tx, verify_blob_persisted_tx},
};

/// Legacy `oh-my-soup` JSONL session version supported by [`SqliteSessionStore::import_jsonl_v3`].
pub const JSONL_V3_SESSION_VERSION: u64 = 3;

/// Fixed byte width (including trailing `\n`) of the optional line-1 `title` slot in JSONL v3.
pub const JSONL_V3_TITLE_SLOT_BYTES: usize = 256;

/// Line-1 envelope `type` discriminator for OMS v2 JSONL v4 exports (RFC-0001 §8.2).
pub const JSONL_V4_HEADER_TYPE: &str = "oms_session_v4";

/// Numeric interchange schema version for OMS v2 JSONL v4 exports.
pub const JSONL_V4_SCHEMA_VERSION: u32 = 4;

const V4_BLOB_TYPE: &str = "oms_blob_v4";
const V4_TRANSCRIPT_ENTRY_TYPE: &str = "oms_transcript_entry_v4";
const V4_INJECTION_RECEIPT_TYPE: &str = "oms_injection_receipt_v4";
const V4_RETENTION_RECORD_TYPE: &str = "oms_retention_record_v4";
const V4_JOURNAL_ENTRY_TYPE: &str = "oms_journal_entry_v4";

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

/// Summary report returned by [`SqliteSessionStore::import_jsonl_v3`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V3ImportReport {
    /// Persisted OMS v2 [`SessionHeader`] created for `target_session_id`.
    pub header: SessionHeader,
    /// Original `SessionHeader.id` from the legacy JSONL v3 file.
    pub legacy_session_id: String,
    /// Original workspace `cwd` recorded in the legacy JSONL v3 header.
    pub legacy_cwd: String,
    /// Original `parentSession` recorded in the legacy JSONL v3 header, if any.
    pub legacy_parent_session: Option<String>,
    /// Final resolved human-readable session title (header -> 256-byte slot -> `title_change`).
    pub title: Option<String>,
    /// `true` when line 1 contained a JSONL v3 `title` slot entry.
    pub had_title_slot: bool,
    /// Total v3 tree entries parsed from the file (both on-branch and off-branch).
    pub total_v3_entries: usize,
    /// Number of v3 tree entries along the resolved `root -> active_leaf` branch.
    pub active_branch_v3_entries: usize,
    /// Resolved v3 active leaf entry ID (`None` if empty or explicitly cleared via `activeLeafId: null`).
    pub active_leaf_id: Option<String>,
    /// Entry ID of the latest applied `reset_boundary` on the active branch, if any.
    pub applied_reset_boundary_id: Option<String>,
    /// Entry ID of the latest applied readable `compaction` on the active branch, if any.
    pub applied_compaction_id: Option<String>,
    /// Effective model (`provider/model`) resolved along the active branch, if any.
    pub active_model: Option<String>,
    /// Effective thinking level resolved along the active branch, if any.
    pub thinking_level: Option<String>,
    /// Count of canonical OMS v2 [`CanonicalMessage`] rows committed to `canonical_transcript`.
    pub imported_message_count: usize,
    /// Count of `toolCall <-> toolResult` pairs normalized into canonical call/result blocks.
    pub paired_tool_call_count: usize,
}

/// Physical row from `canonical_transcript` exposing SQLite arena sequence pointers
/// (`seq`, `parent_seq`) alongside logical branch entry IDs (`entry_id`, `parent_entry_id`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscriptArenaRow {
    pub seq: u64,
    pub parent_seq: Option<u64>,
    pub branch_id: BranchId,
    pub entry_id: u64,
    pub parent_entry_id: Option<u64>,
    pub created_at_unix_ms: u64,
    pub message: CanonicalMessage,
}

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

// ============================================================================
// Public Methods on `SqliteSessionStore`
// ============================================================================

impl SqliteSessionStore {
    /// Load all canonical transcript arena rows for `session_id` in ascending SQLite `seq` order,
    /// exposing physical `(seq, parent_seq)` arena pointers.
    pub fn load_transcript_arena(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<TranscriptArenaRow>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;

        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if exists.is_none() {
            return Err(SdkError::NotFound(format!(
                "session {session_id} not found"
            )));
        }

        load_transcript_arena_conn(&conn, session_id_i64)
    }

    /// Atomically validate and import a legacy `oh-my-soup` JSONL v3 session transcript into
    /// `target_session_id` under an active write lease `(writer_id, lease_epoch)`
    /// (RFC-0001 §4.4 Slot 4, §7 Phase 2, §8.2).
    ///
    /// Rejects non-v3 versions (`UnsupportedVersion`), cyclic `parentId` graphs (`CycleDetected`),
    /// and malformed JSONL lines (`InvalidFormat`) *before* writing any SQLite rows.
    pub fn import_jsonl_v3(
        &self,
        jsonl_text: &str,
        target_session_id: SessionId,
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<V3ImportReport, SdkError> {
        validate_nonzero_import_ids(target_session_id, writer_id, lease_epoch)?;

        // 1. Parse and validate entire JSONL v3 document + cycle-check full parentId graph
        //    in memory before opening any database write transaction.
        let parsed = parse_and_validate_v3(jsonl_text)?;
        let projected = project_v3_session(&parsed, target_session_id, writer_id, lease_epoch)?;

        // 2. Commit session header, verified blobs, and ordered canonical transcript arena
        //    atomically inside a single `BEGIN IMMEDIATE` SQLite transaction.
        let session_id_i64 = u64_to_i64(target_session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(projected.header.active_branch_id.as_u64(), "branch_id")?;
        let revision_i64 = u64_to_i64(projected.header.revision, "revision")?;
        let lease_holder_i64 = u64_to_i64(writer_id.as_u64(), "lease_holder")?;
        let lease_epoch_i64 = u64_to_i64(lease_epoch.as_u64(), "lease_epoch")?;
        let header_json = serde_json::to_string(&projected.header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;
        let scope = session_blob_scope(target_session_id);

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "session {target_session_id} already exists"
            )));
        }

        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 'Active')",
            params![
                session_id_i64,
                header_json,
                projected.title.as_deref(),
                revision_i64,
                lease_holder_i64,
                lease_epoch_i64
            ],
        )
        .map_err(sqlite_err)?;

        // RFC-0001 §4.4 Slot 4 & §8.2: persist blobs -> verify digest -> commit referencing entries.
        for blob in &projected.blobs {
            persist_verified_blob_tx(&tx, &blob.blob_ref, &scope, &blob.bytes, &blob.sha256_hex)?;
            verify_blob_persisted_tx(&tx, &blob.blob_ref, &blob.sha256_hex)?;
        }

        let mut prev_db_seq: Option<i64> = None;
        for msg in &projected.messages {
            let entry_id_i64 = u64_to_i64(msg.entry_id, "entry_id")?;
            let parent_entry_i64 = match msg.parent_entry_id {
                Some(parent_id) => Some(u64_to_i64(parent_id, "parent_entry_id")?),
                None => None,
            };
            let created_i64 = u64_to_i64(msg.created_at_unix_ms, "created_at_unix_ms")?;
            let msg_json = serde_json::to_string(msg).map_err(|error| {
                SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
            })?;

            tx.execute(
                "INSERT INTO canonical_transcript
                    (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    session_id_i64,
                    branch_id_i64,
                    entry_id_i64,
                    prev_db_seq,
                    parent_entry_i64,
                    msg_json,
                    created_i64
                ],
            )
            .map_err(sqlite_err)?;

            let inserted_seq = tx.last_insert_rowid();
            if let Some(p_seq) = prev_db_seq {
                if p_seq >= inserted_seq {
                    return Err(SdkError::Internal(format!(
                        "arena parent_seq < seq invariant violated: {p_seq} >= {inserted_seq}"
                    )));
                }
            }
            prev_db_seq = Some(inserted_seq);
        }

        tx.commit().map_err(sqlite_err)?;

        Ok(V3ImportReport {
            header: projected.header,
            legacy_session_id: parsed.header.id,
            legacy_cwd: parsed.header.cwd,
            legacy_parent_session: parsed.header.parent_session,
            title: projected.title,
            had_title_slot: parsed.had_title_slot,
            total_v3_entries: parsed.entries.len(),
            active_branch_v3_entries: projected.active_branch_v3_entries,
            active_leaf_id: projected.active_leaf_id,
            applied_reset_boundary_id: projected.applied_reset_boundary_id,
            applied_compaction_id: projected.applied_compaction_id,
            active_model: projected.active_model,
            thinking_level: projected.thinking_level,
            imported_message_count: projected.messages.len(),
            paired_tool_call_count: projected.paired_tool_call_count,
        })
    }

    /// Export `session_id` into the versioned OMS v2 **JSONL v4** interchange format
    /// (`{"type":"oms_session_v4","schema_version":4,...}`), cleanly distinct from legacy `v3`
    /// (RFC-0001 §4.4 Slot 4, §8.2).
    ///
    /// Preserves [`SessionHeader`], session title, `canonical_transcript` arena (`seq`, `parent_seq`),
    /// `CanonicallyAdopted` [`InjectionReceipt`]s (with verified frozen content blobs and erasure state),
    /// [`RetentionRecord`] outbox metadata, and durable [`JournalEntry`] history.
    pub fn export_jsonl_v4(&self, session_id: SessionId) -> Result<String, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(sqlite_err)?;

        let session_row: Option<(String, Option<String>, i64, String)> = tx
            .query_row(
                "SELECT header_json, title, revision, move_state
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (header_json, title, revision_i64, move_state_str) = session_row
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        let move_state = MoveState::from_db_str(&move_state_str)?;
        let mut header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        header.revision = i64_to_u64(revision_i64, "revision")?;

        // 1. Canonical transcript arena rows (preserving `seq` and `parent_seq`).
        let arena_rows = load_transcript_arena_conn(&tx, session_id_i64)?;

        // 2. All CanonicallyAdopted injection receipts across all branches of `session_id`.
        let mut adopted_receipts: Vec<V4InjectionReceiptLine> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT branch_id, receipt_json, erased, erased_at
                     FROM injection_receipts
                     WHERE session_id = ?1
                       AND delivery_state = 'CanonicallyAdopted'
                     ORDER BY branch_id ASC, ordering_key ASC, injection_id ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![session_id_i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (branch_i64, json, erased_int, erased_at_opt) = row.map_err(sqlite_err)?;
                let branch_id = BranchId::new(i64_to_u64(branch_i64, "branch_id")?);
                let receipt: InjectionReceipt = serde_json::from_str(&json).map_err(|error| {
                    SdkError::Internal(format!("corrupt receipt_json: {error}"))
                })?;
                let erased_at_unix_ms = match erased_at_opt {
                    Some(ts) => Some(i64_to_u64(ts, "erased_at")?),
                    None => None,
                };
                adopted_receipts.push(V4InjectionReceiptLine {
                    record_type: V4_INJECTION_RECEIPT_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    branch_id,
                    receipt,
                    erased: erased_int != 0,
                    erased_at_unix_ms,
                });
            }
        }

        // 3. Retention outbox metadata for `session_id`.
        let mut retention_lines: Vec<V4RetentionRecordLine> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT record_json FROM retention_outbox
                     WHERE session_id = ?1
                     ORDER BY created_at ASC, idempotency_key ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
                .map_err(sqlite_err)?;
            for row in rows {
                let json = row.map_err(sqlite_err)?;
                let record: RetentionRecord = serde_json::from_str(&json)
                    .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?;
                retention_lines.push(V4RetentionRecordLine {
                    record_type: V4_RETENTION_RECORD_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    record,
                });
            }
        }

        // 4. Execution journal entries for `session_id`.
        let mut journal_lines: Vec<V4JournalEntryLine> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT entry_json FROM execution_journal
                     WHERE session_id = ?1
                     ORDER BY seq ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
                .map_err(sqlite_err)?;
            for row in rows {
                let json = row.map_err(sqlite_err)?;
                let entry: JournalEntry = serde_json::from_str(&json)
                    .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;
                journal_lines.push(V4JournalEntryLine {
                    record_type: V4_JOURNAL_ENTRY_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    entry,
                });
            }
        }

        // 5. Export authorized blobs (session-scoped blobs + any session-authorized blobs
        //    referenced by receipts, canonical messages, or retention records).
        let sess_scope = session_blob_scope(session_id);
        let ctx_scope = context_blob_scope(&header.context_scope);
        let mut allowed_scopes: BTreeSet<String> = BTreeSet::new();
        allowed_scopes.insert(sess_scope.clone());
        allowed_scopes.insert(ctx_scope);
        allowed_scopes.insert(UNSCOPED_BLOB_SCOPE.to_owned());

        let mut candidate_blob_refs: BTreeSet<String> = BTreeSet::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT blob_ref FROM blob_scopes
                     WHERE session_scope = ?1
                     ORDER BY blob_ref ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![sess_scope], |row| row.get::<_, String>(0))
                .map_err(sqlite_err)?;
            for row in rows {
                candidate_blob_refs.insert(row.map_err(sqlite_err)?);
            }
        }
        for rec_line in &adopted_receipts {
            if !rec_line.erased {
                candidate_blob_refs
                    .insert(rec_line.receipt.rendered_content_ref.as_str().to_owned());
            }
        }
        for row in &arena_rows {
            collect_message_blob_refs(&row.message, &mut candidate_blob_refs);
        }
        for ret_line in &retention_lines {
            candidate_blob_refs.insert(ret_line.record.payload_ref.as_str().to_owned());
        }

        let mut blob_lines: Vec<V4BlobLine> = Vec::new();
        for blob_ref_str in candidate_blob_refs {
            let blob_row: Option<(String, Vec<u8>)> = tx
                .query_row(
                    "SELECT sha256_hex, bytes FROM blobs WHERE blob_ref = ?1",
                    params![blob_ref_str],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(sqlite_err)?;

            let Some((sha256_hex, bytes)) = blob_row else {
                continue;
            };

            let mut matched_scopes: Vec<String> = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT session_scope FROM blob_scopes
                         WHERE blob_ref = ?1
                         ORDER BY session_scope ASC",
                    )
                    .map_err(sqlite_err)?;
                let rows = stmt
                    .query_map(params![blob_ref_str], |row| row.get::<_, String>(0))
                    .map_err(sqlite_err)?;
                for row in rows {
                    let scope = row.map_err(sqlite_err)?;
                    if allowed_scopes.contains(&scope) {
                        matched_scopes.push(scope);
                    }
                }
            }

            // Enforce scope authorization: never export bytes belonging exclusively to another session!
            if matched_scopes.is_empty() {
                continue;
            }

            let digest = ContentDigest::from_hex(&sha256_hex)?;
            let (canonical_ref, _) = verify_digest_and_blob_ref(&digest, &bytes)?;
            if canonical_ref.as_str() != blob_ref_str {
                return Err(SdkError::Internal(format!(
                    "stored blob `{blob_ref_str}` does not match canonical digest ref `{canonical_ref}`"
                )));
            }

            blob_lines.push(V4BlobLine {
                record_type: V4_BLOB_TYPE.to_owned(),
                schema_version: JSONL_V4_SCHEMA_VERSION,
                blob_ref: canonical_ref,
                sha256_hex,
                scopes: matched_scopes,
                bytes_hex: hex::encode(&bytes),
            });
        }

        // Confirm every non-erased adopted receipt's frozen content blob is included.
        let exported_blob_set: HashSet<&str> = blob_lines
            .iter()
            .map(|blob| blob.blob_ref.as_str())
            .collect();
        for rec_line in &adopted_receipts {
            if !rec_line.erased
                && !exported_blob_set.contains(rec_line.receipt.rendered_content_ref.as_str())
            {
                return Err(SdkError::NotFound(format!(
                    "frozen content blob `{}` missing or unauthorized for adopted receipt `{}`",
                    rec_line.receipt.rendered_content_ref, rec_line.receipt.injection_id
                )));
            }
        }
        // Confirm every non-deleted retention outbox record's payload blob is included (Astra `H13`).
        for ret_line in &retention_lines {
            if ret_line.record.status != RetentionStatus::Deleted
                && !exported_blob_set.contains(ret_line.record.payload_ref.as_str())
            {
                return Err(SdkError::NotFound(format!(
                    "retention payload blob `{}` missing or unauthorized for retention record `{}`",
                    ret_line.record.payload_ref, ret_line.record.idempotency_key
                )));
            }
        }

        tx.commit().map_err(sqlite_err)?;

        // 6. Emit deterministic JSONL v4 lines: envelope header -> blobs -> arena -> receipts -> retention -> journal.
        let mut out = String::new();
        let envelope = V4HeaderEnvelope {
            record_type: JSONL_V4_HEADER_TYPE.to_owned(),
            schema_version: JSONL_V4_SCHEMA_VERSION,
            oms_session_schema: SESSION_SCHEMA_VERSION.to_owned(),
            header,
            title,
            move_state,
        };
        append_jsonl_line(&mut out, &envelope)?;
        for blob in &blob_lines {
            append_jsonl_line(&mut out, blob)?;
        }
        for row in &arena_rows {
            let line = V4TranscriptEntryLine {
                record_type: V4_TRANSCRIPT_ENTRY_TYPE.to_owned(),
                schema_version: JSONL_V4_SCHEMA_VERSION,
                seq: row.seq,
                parent_seq: row.parent_seq,
                branch_id: row.branch_id,
                entry_id: row.entry_id,
                parent_entry_id: row.parent_entry_id,
                created_at_unix_ms: row.created_at_unix_ms,
                message: row.message.clone(),
            };
            append_jsonl_line(&mut out, &line)?;
        }
        for rec in &adopted_receipts {
            append_jsonl_line(&mut out, rec)?;
        }
        for ret in &retention_lines {
            append_jsonl_line(&mut out, ret)?;
        }
        for j in &journal_lines {
            append_jsonl_line(&mut out, j)?;
        }

        Ok(out)
    }

    /// Atomically validate and import a versioned OMS v2 **JSONL v4** export into this store
    /// under an active write lease `(writer_id, lease_epoch)` (RFC-0001 §4.4 Slot 4, §8.2).
    ///
    /// Strictly rejects legacy `v3` files, wrong `schema_version`s, corrupt digests, and cyclic or
    /// invalid `(seq, parent_seq)` arena invariants *before* writing any SQLite rows.
    pub fn import_jsonl_v4(
        &self,
        jsonl_v4: &str,
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<SessionHeader, SdkError> {
        if writer_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "writer_id",
            )));
        }
        if lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        // 1. Parse and validate all v4 lines, digests, and arena DAG invariants in memory first.
        let parsed = parse_and_validate_v4(jsonl_v4)?;
        let mut header = parsed.envelope.header;
        if header.session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "session_id",
            )));
        }
        if header.active_branch_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "active_branch_id",
            )));
        }
        header.lease_holder = writer_id;
        header.lease_epoch = lease_epoch;

        let session_id = header.session_id;
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let revision_i64 = u64_to_i64(header.revision, "revision")?;
        let lease_holder_i64 = u64_to_i64(writer_id.as_u64(), "lease_holder")?;
        let lease_epoch_i64 = u64_to_i64(lease_epoch.as_u64(), "lease_epoch")?;
        let header_json = serde_json::to_string(&header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        let sess_scope = session_blob_scope(session_id);
        let ctx_scope = context_blob_scope(&header.context_scope);

        // 2. Commit everything atomically inside a single `BEGIN IMMEDIATE` transaction.
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "session {session_id} already exists"
            )));
        }

        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 'Active')",
            params![
                session_id_i64,
                header_json,
                parsed.envelope.title.as_deref(),
                revision_i64,
                lease_holder_i64,
                lease_epoch_i64
            ],
        )
        .map_err(sqlite_err)?;

        // Persist & digest-verify all blobs before committing referencing receipts/messages (RFC §8.2).
        for blob in &parsed.blobs {
            for scope in &blob.scopes {
                if scope != &sess_scope && scope != &ctx_scope && scope != UNSCOPED_BLOB_SCOPE {
                    return Err(SdkError::CapabilityDenied(format!(
                        "JSONL v4 blob `{}` carries unauthorized foreign scope `{scope}` for session {session_id}",
                        blob.blob_ref
                    )));
                }
                persist_verified_blob_tx(
                    &tx,
                    &blob.blob_ref,
                    scope,
                    &blob.bytes,
                    &blob.sha256_hex,
                )?;
            }
            verify_blob_persisted_tx(&tx, &blob.blob_ref, &blob.sha256_hex)?;
        }

        // Preserve exact `(seq, parent_seq)` whenever the destination arena has no colliding PKs
        // (guaranteed on a fresh `SqliteSessionStore`), or cleanly remap `(seq -> new_seq)` when
        // importing alongside existing sessions whose rowids already overlap.
        let max_existing_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM canonical_transcript",
                [],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        let preserve_exact_seq = match parsed.transcript_entries.first() {
            Some(first) => u64_to_i64(first.seq, "seq")? > max_existing_seq,
            None => true,
        };

        let mut seq_remap: HashMap<u64, i64> =
            HashMap::with_capacity(parsed.transcript_entries.len());
        for row in &parsed.transcript_entries {
            let branch_i64 = u64_to_i64(row.branch_id.as_u64(), "branch_id")?;
            let entry_i64 = u64_to_i64(row.entry_id, "entry_id")?;
            let parent_entry_i64 = match row.parent_entry_id {
                Some(pe) => Some(u64_to_i64(pe, "parent_entry_id")?),
                None => None,
            };
            let created_i64 = u64_to_i64(row.created_at_unix_ms, "created_at_unix_ms")?;
            let msg_json = serde_json::to_string(&row.message).map_err(|error| {
                SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
            })?;

            if preserve_exact_seq {
                let seq_i64 = u64_to_i64(row.seq, "seq")?;
                let parent_seq_i64 = match row.parent_seq {
                    Some(ps) => Some(u64_to_i64(ps, "parent_seq")?),
                    None => None,
                };
                tx.execute(
                    "INSERT INTO canonical_transcript
                        (seq, session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        seq_i64,
                        session_id_i64,
                        branch_i64,
                        entry_i64,
                        parent_seq_i64,
                        parent_entry_i64,
                        msg_json,
                        created_i64
                    ],
                )
                .map_err(sqlite_err)?;
                seq_remap.insert(row.seq, seq_i64);
            } else {
                let parent_seq_i64 = match row.parent_seq {
                    Some(ps) => Some(*seq_remap.get(&ps).ok_or_else(|| {
                        SdkError::InvalidArgument(format!("missing remapped parent_seq {ps}"))
                    })?),
                    None => None,
                };
                tx.execute(
                    "INSERT INTO canonical_transcript
                        (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        session_id_i64,
                        branch_i64,
                        entry_i64,
                        parent_seq_i64,
                        parent_entry_i64,
                        msg_json,
                        created_i64
                    ],
                )
                .map_err(sqlite_err)?;
                seq_remap.insert(row.seq, tx.last_insert_rowid());
            }
        }

        // Restore CanonicallyAdopted injection receipts (re-verifying persisted blob + session scope).
        for rec_line in &parsed.adopted_receipts {
            if !rec_line.erased {
                verify_blob_persisted_tx(
                    &tx,
                    &rec_line.receipt.rendered_content_ref,
                    rec_line.receipt.rendered_content_digest.as_hex(),
                )?;
                // Ensure the importing session's scope is authorized to read this receipt's blob.
                tx.execute(
                    "INSERT OR IGNORE INTO blob_scopes (blob_ref, session_scope) VALUES (?1, ?2)",
                    params![rec_line.receipt.rendered_content_ref.as_str(), sess_scope],
                )
                .map_err(sqlite_err)?;
            }

            let branch_i64 = u64_to_i64(rec_line.branch_id.as_u64(), "branch_id")?;
            let delivered_at_i64 = match rec_line.receipt.delivered_at_unix_ms {
                Some(ts) => Some(u64_to_i64(ts, "delivered_at_unix_ms")?),
                None => None,
            };
            let erased_i64: i64 = i64::from(rec_line.erased);
            let erased_at_i64 = match rec_line.erased_at_unix_ms {
                Some(ts) => Some(u64_to_i64(ts, "erased_at_unix_ms")?),
                None => None,
            };
            let receipt_json = serde_json::to_string(&rec_line.receipt).map_err(|error| {
                SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
            })?;

            tx.execute(
                "INSERT INTO injection_receipts
                    (injection_id, session_id, branch_id, ordering_key, receipt_json, delivery_state, delivered_at, erased, erased_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    rec_line.receipt.injection_id,
                    session_id_i64,
                    branch_i64,
                    rec_line.receipt.ordering_key,
                    receipt_json,
                    delivery_state_to_db(rec_line.receipt.delivery_state),
                    delivered_at_i64,
                    erased_i64,
                    erased_at_i64
                ],
            )
            .map_err(sqlite_err)?;
        }

        // Restore RetentionRecord outbox rows (verifying mandatory payload blobs exist, Astra `H13`).
        for ret_line in &parsed.retention_records {
            let record = &ret_line.record;
            if record.status != RetentionStatus::Deleted {
                let expected_hex = sha256_hex_from_blob_ref(&record.payload_ref)?;
                verify_blob_persisted_tx(&tx, &record.payload_ref, &expected_hex)?;
            }
            let branch_i64 = u64_to_i64(record.branch_id.as_u64(), "branch_id")?;
            let created_i64 = u64_to_i64(record.created_at_unix_ms, "created_at_unix_ms")?;
            let acked_i64 = match record.acknowledged_at_unix_ms {
                Some(ts) => Some(u64_to_i64(ts, "acknowledged_at_unix_ms")?),
                None => None,
            };
            let record_json = serde_json::to_string(record).map_err(|error| {
                SdkError::Internal(format!("failed to serialize RetentionRecord: {error}"))
            })?;

            tx.execute(
                "INSERT INTO retention_outbox
                    (idempotency_key, session_id, branch_id, module_id, record_json, status, created_at, acked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    record.idempotency_key.as_str(),
                    session_id_i64,
                    branch_i64,
                    record.module_id.as_str(),
                    record_json,
                    retention_status_to_db(record.status),
                    created_i64,
                    acked_i64
                ],
            )
            .map_err(sqlite_err)?;
        }

        // Restore execution_journal entries.
        for j_line in &parsed.journal_entries {
            let entry = &j_line.entry;
            let branch_i64 = u64_to_i64(entry.branch_id.as_u64(), "branch_id")?;
            let jseq_i64 = u64_to_i64(entry.journal_seq, "journal_seq")?;
            let effect_i64 = match entry.effect_id {
                Some(eid) => Some(u64_to_i64(eid.as_u64(), "effect_id")?),
                None => None,
            };
            let lcid_i64 = match entry.logical_call_id {
                Some(lcid) => Some(u64_to_i64(lcid.as_u64(), "logical_call_id")?),
                None => None,
            };
            let created_i64 = u64_to_i64(entry.recorded_at_unix_ms, "recorded_at_unix_ms")?;
            let entry_json = serde_json::to_string(entry).map_err(|error| {
                SdkError::Internal(format!("failed to serialize JournalEntry: {error}"))
            })?;

            tx.execute(
                "INSERT INTO execution_journal
                    (session_id, branch_id, journal_seq, entry_json, effect_id, logical_call_id, lifecycle_state, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    session_id_i64,
                    branch_i64,
                    jseq_i64,
                    entry_json,
                    effect_i64,
                    lcid_i64,
                    lifecycle_state_to_db(entry.state),
                    created_i64
                ],
            )
            .map_err(sqlite_err)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(header)
    }
}

// ============================================================================
// JSONL v3 Parsing, Graph Cycle Validation & Active-Branch Projection
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActiveLeafField {
    Absent,
    Cleared,
    Id(String),
}

#[derive(Debug, Clone)]
struct V3ParsedHeader {
    id: String,
    cwd: String,
    title: Option<String>,
    parent_session: Option<String>,
    timestamp_unix_ms: u64,
}

#[derive(Debug, Clone)]
struct PendingBlob {
    blob_ref: BlobRef,
    sha256_hex: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
enum V3ContentPart {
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
enum V3MessagePayload {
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
enum V3EntryPayload {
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
struct V3Entry {
    id: String,
    parent_id: Option<String>,
    timestamp_unix_ms: u64,
    active_leaf: ActiveLeafField,
    payload: V3EntryPayload,
}

impl V3Entry {
    fn selected_leaf_id(&self) -> Option<&str> {
        match &self.active_leaf {
            ActiveLeafField::Absent => Some(self.id.as_str()),
            ActiveLeafField::Cleared => None,
            ActiveLeafField::Id(id) => Some(id.as_str()),
        }
    }
}

#[derive(Debug)]
struct ParsedV3Document {
    had_title_slot: bool,
    slot_title: Option<String>,
    header: V3ParsedHeader,
    entries: Vec<V3Entry>,
    index_by_id: HashMap<String, usize>,
}

#[derive(Debug)]
struct ProjectedV3Session {
    header: SessionHeader,
    title: Option<String>,
    active_leaf_id: Option<String>,
    active_branch_v3_entries: usize,
    applied_reset_boundary_id: Option<String>,
    applied_compaction_id: Option<String>,
    active_model: Option<String>,
    thinking_level: Option<String>,
    messages: Vec<CanonicalMessage>,
    blobs: Vec<PendingBlob>,
    paired_tool_call_count: usize,
}

fn validate_nonzero_import_ids(
    session_id: SessionId,
    writer_id: EngineId,
    lease_epoch: LeaseEpoch,
) -> Result<(), SdkError> {
    if session_id.as_u64() == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "session_id",
        )));
    }
    if writer_id.as_u64() == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "writer_id",
        )));
    }
    if lease_epoch.as_u64() == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "lease_epoch",
        )));
    }
    Ok(())
}

fn parse_and_validate_v3(jsonl_text: &str) -> Result<ParsedV3Document, JsonlMigrationError> {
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

fn parse_json_object(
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

fn required_non_empty_str<'a>(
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

fn optional_str_field<'a>(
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

fn parse_v3_title_slot_object(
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

fn project_v3_session(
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

// ============================================================================
// JSONL v4 Wire DTOs & Validation
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct V4HeaderEnvelope {
    #[serde(rename = "type")]
    record_type: String,
    schema_version: u32,
    #[serde(default = "default_oms_session_schema")]
    oms_session_schema: String,
    header: SessionHeader,
    #[serde(default)]
    title: Option<String>,
    #[serde(default = "default_active_move_state")]
    move_state: MoveState,
}

fn default_oms_session_schema() -> String {
    SESSION_SCHEMA_VERSION.to_owned()
}

const fn default_active_move_state() -> MoveState {
    MoveState::Active
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct V4BlobLine {
    #[serde(rename = "type")]
    record_type: String,
    schema_version: u32,
    blob_ref: BlobRef,
    sha256_hex: String,
    scopes: Vec<String>,
    bytes_hex: String,
}

#[derive(Debug, Clone)]
struct ValidatedV4Blob {
    blob_ref: BlobRef,
    sha256_hex: String,
    scopes: Vec<String>,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct V4TranscriptEntryLine {
    #[serde(rename = "type")]
    record_type: String,
    schema_version: u32,
    seq: u64,
    parent_seq: Option<u64>,
    branch_id: BranchId,
    entry_id: u64,
    parent_entry_id: Option<u64>,
    created_at_unix_ms: u64,
    message: CanonicalMessage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct V4InjectionReceiptLine {
    #[serde(rename = "type")]
    record_type: String,
    schema_version: u32,
    branch_id: BranchId,
    receipt: InjectionReceipt,
    #[serde(default)]
    erased: bool,
    #[serde(default)]
    erased_at_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct V4RetentionRecordLine {
    #[serde(rename = "type")]
    record_type: String,
    schema_version: u32,
    record: RetentionRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct V4JournalEntryLine {
    #[serde(rename = "type")]
    record_type: String,
    schema_version: u32,
    entry: JournalEntry,
}

#[derive(Debug)]
struct ParsedV4Document {
    envelope: V4HeaderEnvelope,
    blobs: Vec<ValidatedV4Blob>,
    transcript_entries: Vec<V4TranscriptEntryLine>,
    adopted_receipts: Vec<V4InjectionReceiptLine>,
    retention_records: Vec<V4RetentionRecordLine>,
    journal_entries: Vec<V4JournalEntryLine>,
}

fn parse_and_validate_v4(jsonl_v4: &str) -> Result<ParsedV4Document, SdkError> {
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

    let envelope: V4HeaderEnvelope =
        serde_json::from_str(hdr_raw).map_err(|error| JsonlMigrationError::InvalidFormat {
            line: hdr_line_no,
            reason: format!("invalid `{JSONL_V4_HEADER_TYPE}` header payload: {error}"),
        })?;
    let session_id = envelope.header.session_id;

    let mut blobs: Vec<ValidatedV4Blob> = Vec::new();
    let mut blob_hex_by_ref: HashMap<String, String> = HashMap::new();
    let mut transcript_entries: Vec<V4TranscriptEntryLine> = Vec::new();
    let mut seen_seqs: HashSet<u64> = HashSet::new();
    let mut prev_seq: u64 = 0;
    let mut seen_branch_entries: HashSet<(u64, u64)> = HashSet::new();
    let mut adopted_receipts: Vec<V4InjectionReceiptLine> = Vec::new();
    let mut seen_receipt_ids: HashSet<String> = HashSet::new();
    let mut retention_records: Vec<V4RetentionRecordLine> = Vec::new();
    let mut seen_retention_keys: HashSet<String> = HashSet::new();
    let mut journal_entries: Vec<V4JournalEntryLine> = Vec::new();
    let mut prev_journal_seq: u64 = 0;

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
                let bytes = hex::decode(&blob_line.bytes_hex).map_err(|error| {
                    JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid hex in `bytes_hex`: {error}"),
                    }
                })?;
                let expected_digest = ContentDigest::from_hex(&blob_line.sha256_hex)?;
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
                transcript_entries.push(entry_line);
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

    // Verify every non-deleted retention outbox record has a matching verified blob in the v4 bundle (Astra `H13`).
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

    Ok(ParsedV4Document {
        envelope,
        blobs,
        transcript_entries,
        adopted_receipts,
        retention_records,
        journal_entries,
    })
}

// ============================================================================
// Shared SQLite, Serialization, Timestamp & Base64 Helpers
// ============================================================================

pub(crate) fn load_transcript_arena_conn(
    conn: &rusqlite::Connection,
    session_id_i64: i64,
) -> Result<Vec<TranscriptArenaRow>, SdkError> {
    let mut stmt = conn
        .prepare(
            "SELECT seq, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at
             FROM canonical_transcript
             WHERE session_id = ?1
             ORDER BY seq ASC",
        )
        .map_err(sqlite_err)?;

    let rows = stmt
        .query_map(params![session_id_i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (seq_i64, branch_i64, entry_i64, pseq_opt, pentry_opt, msg_json, created_i64) =
            row.map_err(sqlite_err)?;
        let seq = i64_to_u64(seq_i64, "seq")?;
        let parent_seq = match pseq_opt {
            Some(ps) => Some(i64_to_u64(ps, "parent_seq")?),
            None => None,
        };
        let branch_id = BranchId::new(i64_to_u64(branch_i64, "branch_id")?);
        let entry_id = i64_to_u64(entry_i64, "entry_id")?;
        let parent_entry_id = match pentry_opt {
            Some(pe) => Some(i64_to_u64(pe, "parent_entry_id")?),
            None => None,
        };
        let created_at_unix_ms = i64_to_u64(created_i64, "created_at")?;
        let message: CanonicalMessage = serde_json::from_str(&msg_json)
            .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;

        out.push(TranscriptArenaRow {
            seq,
            parent_seq,
            branch_id,
            entry_id,
            parent_entry_id,
            created_at_unix_ms,
            message,
        });
    }
    Ok(out)
}

pub(crate) fn collect_message_blob_refs(msg: &CanonicalMessage, out: &mut BTreeSet<String>) {
    for receipt in &msg.injection_receipts {
        out.insert(receipt.rendered_content_ref.as_str().to_owned());
    }
    collect_blocks_blob_refs(&msg.content, out);
}

fn collect_blocks_blob_refs(blocks: &[ContentBlock], out: &mut BTreeSet<String>) {
    for block in blocks {
        match block {
            ContentBlock::ImageRef { blob_ref, .. }
            | ContentBlock::ArtifactRef { blob_ref, .. } => {
                out.insert(blob_ref.as_str().to_owned());
            }
            ContentBlock::ToolResult(res) => {
                if let ToolOutcome::Completed { output } = &res.outcome {
                    collect_blocks_blob_refs(&output.content_blocks, out);
                    for art in &output.artifacts {
                        out.insert(art.blob_ref.as_str().to_owned());
                    }
                }
            }
            _ => {}
        }
    }
}

fn append_jsonl_line<T: Serialize>(buf: &mut String, record: &T) -> Result<(), SdkError> {
    let line = serde_json::to_string(record).map_err(|error| {
        SdkError::Internal(format!("failed to serialize JSONL v4 line: {error}"))
    })?;
    buf.push_str(&line);
    buf.push('\n');
    Ok(())
}

fn parse_optional_timestamp_field(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    line_no: usize,
) -> Result<Option<u64>, JsonlMigrationError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(whole_ms) = n.as_u64() {
                Ok(Some(whole_ms))
            } else if let Some(float_ms) = n.as_f64() {
                if float_ms.is_finite() && float_ms >= 0.0 {
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "the value is finite and non-negative, and dropping fractional milliseconds is intended"
                    )]
                    let ms = float_ms as u64;
                    Ok(Some(ms))
                } else {
                    Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid numeric timestamp `{n}` in `{field}`"),
                    })
                }
            } else {
                Err(JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("invalid numeric timestamp `{n}` in `{field}`"),
                })
            }
        }
        Some(Value::String(text)) => {
            if let Ok(raw_ms) = text.parse::<u64>() {
                return Ok(Some(raw_ms));
            }
            parse_iso8601_to_unix_ms(text).map(Some).ok_or_else(|| {
                JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("invalid ISO-8601 timestamp `{text}` in `{field}`"),
                }
            })
        }
        Some(other) => Err(JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: format!("timestamp `{field}` must be string or number, got `{other}`"),
        }),
    }
}

/// Pure-Rust RFC-3339 / ISO-8601 timestamp parser returning milliseconds since Unix epoch.
fn parse_iso8601_to_unix_ms(raw: &str) -> Option<u64> {
    let text = raw.trim();
    if text.len() < 19 {
        return None;
    }
    let [
        _,
        _,
        _,
        _,
        b'-',
        _,
        _,
        b'-',
        _,
        _,
        b'T' | b't' | b' ',
        _,
        _,
        b':',
        _,
        _,
        b':',
        ..,
    ] = text.as_bytes()
    else {
        return None;
    };

    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: u32 = text.get(5..7)?.parse().ok()?;
    let day: u32 = text.get(8..10)?.parse().ok()?;
    let hour: u32 = text.get(11..13)?.parse().ok()?;
    let minute: u32 = text.get(14..16)?.parse().ok()?;
    let second: u32 = text.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut rest = text.get(19..)?;
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digit_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            return None;
        }
        let (frac, after_frac) = after_dot.split_at_checked(digit_len)?;
        let mut ms_val: i64 = 0;
        for i in 0..3 {
            ms_val *= 10;
            if let Some(&digit) = frac.as_bytes().get(i) {
                ms_val += i64::from(digit - b'0');
            }
        }
        millis = ms_val;
        rest = after_frac;
    }

    let offset_seconds: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
        0
    } else {
        let (sign, tz): (i64, &str) = if let Some(east) = rest.strip_prefix('+') {
            (1, east)
        } else {
            (-1, rest.strip_prefix('-')?)
        };
        let (tz_h, tz_m): (u32, u32) = if tz.len() == 5 && tz.as_bytes().get(2) == Some(&b':') {
            (tz.get(0..2)?.parse().ok()?, tz.get(3..5)?.parse().ok()?)
        } else if tz.len() == 4 {
            (tz.get(0..2)?.parse().ok()?, tz.get(2..4)?.parse().ok()?)
        } else {
            return None;
        };
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        sign * (i64::from(tz_h) * 3600 + i64::from(tz_m) * 60)
    };

    let days = days_from_civil(year, month, day);
    let clamped_sec = second.min(59);
    let day_seconds = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(clamped_sec);
    let utc_seconds = days
        .checked_mul(86_400)?
        .checked_add(day_seconds)?
        .checked_sub(offset_seconds)?;
    let utc_ms = utc_seconds.checked_mul(1_000)?.checked_add(millis)?;
    u64::try_from(utc_ms).ok()
}

/// Howard Hinnant's exact Gregorian civil-date to Unix epoch day count algorithm.
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let month_i64 = month as i64;
    let day_i64 = day as i64;
    let y = year - if month_i64 <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month_i64 + if month_i64 > 2 { -3 } else { 9 }) + 2) / 5 + day_i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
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
