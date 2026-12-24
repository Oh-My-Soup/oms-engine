//! Stored transcript rows with their arena pointers, and the blobs that messages refer to.

use std::collections::BTreeSet;

use oms_contracts::{BranchId, CanonicalMessage, ContentBlock, SessionId, ToolOutcome};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{
    schema::{i64_to_u64, sqlite_err, u64_to_i64},
    store::SqliteSessionStore,
};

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
}

pub(crate) fn load_transcript_arena_conn(
    conn: &Connection,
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

pub(crate) fn collect_blocks_blob_refs(blocks: &[ContentBlock], out: &mut BTreeSet<String>) {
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
