//! Import of a JSONL v3 session into the store.

use oms_contracts::{ContractError, EngineId, LeaseEpoch, SessionHeader, SessionId};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{v3_document::parse_and_validate_v3, v3_projection::project_v3_session};
use crate::{
    schema::{deterministic_session_uuid, session_blob_scope, sqlite_err, u64_to_i64},
    store::{
        SqliteSessionStore, ensure_session_not_deleted_tx, persist_verified_blob_tx,
        verify_blob_persisted_tx,
    },
};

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
    ///
    /// [`CanonicalMessage`]: oms_contracts::CanonicalMessage
    pub imported_message_count: usize,
    /// Count of `toolCall <-> toolResult` pairs normalized into canonical call/result blocks.
    pub paired_tool_call_count: usize,
}

impl SqliteSessionStore {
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
        ensure_session_not_deleted_tx(&tx, target_session_id)?;

        let session_uuid = deterministic_session_uuid(target_session_id);
        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state, session_uuid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 'Active', ?7)",
            params![
                session_id_i64,
                header_json,
                projected.title.as_deref(),
                revision_i64,
                lease_holder_i64,
                lease_epoch_i64,
                session_uuid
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
