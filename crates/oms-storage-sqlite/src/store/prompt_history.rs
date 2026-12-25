//! Persistent bounded cross-session prompt history (`prompt_history`, `CS-37`).

use oms_contracts::SessionId;
use oms_sdk::SdkError;
use rusqlite::{TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::SqliteSessionStore;
use crate::schema::{i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64};

/// Default maximum rows retained in `prompt_history` (`CS-37`).
pub const DEFAULT_MAX_PROMPT_HISTORY_ROWS: usize = 1_000;

/// Absolute hard upper bound on retained `prompt_history` rows (`CS-37`).
pub const HARD_MAX_PROMPT_HISTORY_ROWS: usize = 10_000;

/// Maximum byte size of a single stored prompt history entry (`64 KiB`, `CS-37`).
pub const MAX_PROMPT_HISTORY_ENTRY_BYTES: usize = 64 * 1024;

/// Single persisted cross-session prompt history row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptHistoryEntry {
    pub id: u64,
    pub session_id: Option<SessionId>,
    pub prompt_text: String,
    pub created_at_unix_ms: u64,
}

impl SqliteSessionStore {
    /// Record a prompt in persistent cross-session `prompt_history`, pruning oldest rows beyond
    /// [`DEFAULT_MAX_PROMPT_HISTORY_ROWS`] inside the same transaction (`CS-37`).
    pub fn record_prompt_history(
        &self,
        session_id: Option<SessionId>,
        prompt_text: &str,
    ) -> Result<PromptHistoryEntry, SdkError> {
        self.record_prompt_history_bounded(session_id, prompt_text, DEFAULT_MAX_PROMPT_HISTORY_ROWS)
    }

    /// Record a prompt in persistent cross-session `prompt_history` with an explicit row bound
    /// (clamped to `1..=HARD_MAX_PROMPT_HISTORY_ROWS`, `CS-37`).
    pub fn record_prompt_history_bounded(
        &self,
        session_id: Option<SessionId>,
        prompt_text: &str,
        max_rows: usize,
    ) -> Result<PromptHistoryEntry, SdkError> {
        let trimmed = prompt_text.trim();
        if trimmed.is_empty() {
            return Err(SdkError::InvalidArgument(
                "prompt_text must not be empty".to_owned(),
            ));
        }
        if trimmed.len() > MAX_PROMPT_HISTORY_ENTRY_BYTES {
            return Err(SdkError::InvalidArgument(format!(
                "prompt_text exceeds maximum length of {MAX_PROMPT_HISTORY_ENTRY_BYTES} bytes"
            )));
        }
        if trimmed.bytes().any(|byte| byte == 0) {
            return Err(SdkError::InvalidArgument(
                "prompt_text must not contain NUL bytes".to_owned(),
            ));
        }

        let effective_cap = max_rows.clamp(1, HARD_MAX_PROMPT_HISTORY_ROWS);
        let sid_i64 = session_id
            .map(|sid| u64_to_i64(sid.as_u64(), "session_id"))
            .transpose()?;
        let created_at = now_unix_ms();

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        tx.execute(
            "INSERT INTO prompt_history (session_id, prompt_text, created_at)
             VALUES (?1, ?2, ?3)",
            params![sid_i64, trimmed, u64_to_i64(created_at, "created_at")?],
        )
        .map_err(sqlite_err)?;
        let inserted_id = tx.last_insert_rowid();

        let cap_i64 = i64::try_from(effective_cap).unwrap_or(i64::MAX);
        tx.execute(
            "DELETE FROM prompt_history
             WHERE id NOT IN (
                 SELECT id FROM prompt_history
                 ORDER BY created_at DESC, id DESC
                 LIMIT ?1
             )",
            params![cap_i64],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(PromptHistoryEntry {
            id: i64_to_u64(inserted_id, "id")?,
            session_id,
            prompt_text: trimmed.to_owned(),
            created_at_unix_ms: created_at,
        })
    }

    /// List cross-session prompt history entries ordered newest-first (`created_at DESC, id DESC`).
    pub fn list_prompt_history(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<PromptHistoryEntry>, SdkError> {
        let limit_i64 = i64::try_from(limit.min(HARD_MAX_PROMPT_HISTORY_ROWS)).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, prompt_text, created_at
                 FROM prompt_history
                 ORDER BY created_at DESC, id DESC
                 LIMIT ?1 OFFSET ?2",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![limit_i64, offset_i64], read_prompt_row)
            .map_err(sqlite_err)?;
        collect_prompt_rows(rows)
    }

    /// Search cross-session prompt history by Unicode-aware case-insensitive literal substring
    /// match, newest first. Special characters (`%`, `_`, `\`) match literally.
    pub fn search_prompt_history(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<PromptHistoryEntry>, SdkError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return self.list_prompt_history(limit, 0);
        }
        let effective_limit = limit.min(HARD_MAX_PROMPT_HISTORY_ROWS);
        if effective_limit == 0 {
            return Ok(Vec::new());
        }
        let needle_lower = trimmed.to_lowercase();

        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, prompt_text, created_at
                 FROM prompt_history
                 ORDER BY created_at DESC, id DESC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt.query_map([], read_prompt_row).map_err(sqlite_err)?;

        // Bundled SQLite `LOWER()`/`LIKE` fold ASCII only (no ICU); perform symmetric Unicode
        // lowercase substring matching in Rust over the bounded `prompt_history` table.
        let mut matched = Vec::new();
        for row in rows {
            let (id_i64, sid_opt, prompt_text, created_i64) = row.map_err(sqlite_err)?;
            if !prompt_text.to_lowercase().contains(&needle_lower) {
                continue;
            }
            let session_id = sid_opt
                .map(|val| i64_to_u64(val, "session_id").map(SessionId::new))
                .transpose()?;
            matched.push(PromptHistoryEntry {
                id: i64_to_u64(id_i64, "id")?,
                session_id,
                prompt_text,
                created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
            });
            if matched.len() >= effective_limit {
                break;
            }
        }
        Ok(matched)
    }
}

type RawPromptRow = (i64, Option<i64>, String, i64);

fn read_prompt_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPromptRow> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn collect_prompt_rows(
    rows: impl Iterator<Item = rusqlite::Result<RawPromptRow>>,
) -> Result<Vec<PromptHistoryEntry>, SdkError> {
    let mut out = Vec::new();
    for row in rows {
        let (id_i64, sid_opt, prompt_text, created_i64) = row.map_err(sqlite_err)?;
        let session_id = sid_opt
            .map(|val| i64_to_u64(val, "session_id").map(SessionId::new))
            .transpose()?;
        out.push(PromptHistoryEntry {
            id: i64_to_u64(id_i64, "id")?,
            session_id,
            prompt_text,
            created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
        });
    }
    Ok(out)
}
