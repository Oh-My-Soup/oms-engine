//! Read-only summaries of sessions and branches, for a user who looks for one of them.

use oms_contracts::{BranchId, CanonicalMessage, ContentBlock, SessionHeader, SessionId};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{SessionForkLineage, SqliteSessionStore, fork::fork_lineage_from_row};
use crate::schema::{MoveState, i64_to_u64, sqlite_err, u64_to_i64};

/// Longest part of a user message that a summary quotes, in characters.
const QUOTE_CHARS: usize = 240;

/// A session that has something to go back to can be written to, and has a message or a title.
/// Every start of a program creates a session, also if nobody uses it.
const IS_RESUMABLE: &str = "sessions.move_state = 'Active'
    AND (sessions.title IS NOT NULL OR EXISTS (
        SELECT 1 FROM canonical_transcript WHERE canonical_transcript.session_id = sessions.session_id
    ))";

/// The most recently used session comes first. Every change of a session updates this time.
const NEWEST_FIRST: &str =
    "json_extract(sessions.header_json, '$.updated_at_unix_ms') DESC, sessions.session_id DESC";

const SUMMARY_COLUMNS: &str = "sessions.header_json, sessions.title, sessions.move_state,
    sessions.parent_session_id, sessions.fork_from_branch_id, sessions.fork_label,
    sessions.pinned";

/// What a user needs to recognize a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub header: SessionHeader,
    pub title: Option<String>,
    pub move_state: MoveState,
    /// Where the session was forked from.
    pub fork: Option<SessionForkLineage>,
    pub active_branch: BranchSummary,
    /// Whether this session is pinned by the user.
    pub pinned: bool,
}

/// What a user needs to recognize a branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchSummary {
    pub branch_id: BranchId,
    /// Messages of every role.
    pub message_count: u64,
    pub user_message_count: u64,
    /// The start of the first message of the user, if it has text.
    pub first_user_text: Option<String>,
    /// The start of the last message of the user, if it has text.
    pub last_user_text: Option<String>,
    pub last_message_at_unix_ms: Option<u64>,
}

impl SqliteSessionStore {
    /// List up to `limit` sessions that a user can go back to, the most recently used one first.
    ///
    /// Sessions that were never used, and sessions that are frozen or were moved away, are left
    /// out.
    pub fn list_recent_sessions(&self, limit: usize) -> Result<Vec<SessionSummary>, SdkError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {SUMMARY_COLUMNS} FROM sessions
                 WHERE {IS_RESUMABLE}
                 ORDER BY sessions.pinned DESC, {NEWEST_FIRST}
                 LIMIT ?1"
            ))
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![row_limit(limit)], SummaryRow::read)
            .map_err(sqlite_err)?;
        summarize(&conn, rows)
    }

    /// Return the most recently used session that `accepts` takes, among those that
    /// [`Self::list_recent_sessions`] lists.
    pub fn latest_session(
        &self,
        accepts: impl Fn(&SessionHeader) -> bool,
    ) -> Result<Option<SessionHeader>, SdkError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT header_json FROM sessions
                 WHERE {IS_RESUMABLE}
                 ORDER BY {NEWEST_FIRST}"
            ))
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        for row in rows {
            let header = parse_header(&row.map_err(sqlite_err)?)?;
            if accepts(&header) {
                return Ok(Some(header));
            }
        }
        Ok(None)
    }

    /// Summarize one session, whatever its state is. `None` if it does not exist.
    pub fn load_session_summary(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionSummary>, SdkError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                &format!("SELECT {SUMMARY_COLUMNS} FROM sessions WHERE session_id = ?1"),
                params![u64_to_i64(session_id.as_u64(), "session_id")?],
                SummaryRow::read,
            )
            .optional()
            .map_err(sqlite_err)?;
        row.map(|row| row.summarize(&conn)).transpose()
    }

    /// Summarize the session, everything that it was forked from, and every fork of those.
    ///
    /// The result has at most `limit` sessions. The session and its ancestors come first.
    pub fn load_session_family(
        &self,
        session_id: SessionId,
        limit: usize,
    ) -> Result<Vec<SessionSummary>, SdkError> {
        let conn = self.lock_conn()?;
        // `UNION` drops rows that it has seen, so a cycle in a damaged database ends the search.
        let mut stmt = conn
            .prepare(&format!(
                "WITH RECURSIVE
                 ancestors(session_id, parent_session_id) AS (
                     SELECT session_id, parent_session_id FROM sessions WHERE session_id = ?1
                     UNION
                     SELECT parent.session_id, parent.parent_session_id
                     FROM ancestors
                     JOIN sessions parent ON parent.session_id = ancestors.parent_session_id
                 ),
                 family(session_id) AS (
                     SELECT session_id FROM ancestors
                     UNION
                     SELECT child.session_id
                     FROM family
                     JOIN sessions child ON child.parent_session_id = family.session_id
                 )
                 SELECT {SUMMARY_COLUMNS} FROM sessions
                 WHERE sessions.session_id IN (SELECT session_id FROM family)
                 ORDER BY sessions.session_id NOT IN (SELECT session_id FROM ancestors),
                          sessions.session_id
                 LIMIT ?2"
            ))
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(
                params![
                    u64_to_i64(session_id.as_u64(), "session_id")?,
                    row_limit(limit)
                ],
                SummaryRow::read,
            )
            .map_err(sqlite_err)?;
        summarize(&conn, rows)
    }

    /// Summarize the active branch of a session and every other branch that has messages, in the
    /// order of their IDs.
    pub fn list_branches(&self, session_id: SessionId) -> Result<Vec<BranchSummary>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT json_extract(header_json, '$.active_branch_id') FROM sessions
                 WHERE session_id = ?1
                 UNION
                 SELECT branch_id FROM canonical_transcript WHERE session_id = ?1
                 ORDER BY 1",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64], |row| row.get::<_, i64>(0))
            .map_err(sqlite_err)?;
        let mut branches = Vec::new();
        for row in rows {
            let branch_id = BranchId::new(i64_to_u64(row.map_err(sqlite_err)?, "branch_id")?);
            branches.push(summarize_branch(&conn, session_id_i64, branch_id)?);
        }
        if branches.is_empty() {
            return Err(SdkError::NotFound(format!(
                "session {} not found",
                session_id.as_u64()
            )));
        }
        Ok(branches)
    }
}

/// The columns [`SUMMARY_COLUMNS`] of a session.
struct SummaryRow {
    header_json: String,
    title: Option<String>,
    move_state: String,
    parent_session_id: Option<i64>,
    fork_from_branch_id: Option<i64>,
    fork_label: Option<String>,
    pinned: i64,
}

impl SummaryRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            header_json: row.get(0)?,
            title: row.get(1)?,
            move_state: row.get(2)?,
            parent_session_id: row.get(3)?,
            fork_from_branch_id: row.get(4)?,
            fork_label: row.get(5)?,
            pinned: row.get(6)?,
        })
    }

    fn summarize(self, conn: &Connection) -> Result<SessionSummary, SdkError> {
        let header = parse_header(&self.header_json)?;
        let session_id_i64 = u64_to_i64(header.session_id.as_u64(), "session_id")?;
        Ok(SessionSummary {
            active_branch: summarize_branch(conn, session_id_i64, header.active_branch_id)?,
            header,
            title: self.title,
            move_state: MoveState::from_db_str(&self.move_state)?,
            fork: fork_lineage_from_row(
                self.parent_session_id,
                self.fork_from_branch_id,
                self.fork_label,
            )?,
            pinned: self.pinned != 0,
        })
    }
}

fn summarize(
    conn: &Connection,
    rows: impl Iterator<Item = rusqlite::Result<SummaryRow>>,
) -> Result<Vec<SessionSummary>, SdkError> {
    rows.map(|row| row.map_err(sqlite_err)?.summarize(conn))
        .collect()
}

fn summarize_branch(
    conn: &Connection,
    session_id_i64: i64,
    branch_id: BranchId,
) -> Result<BranchSummary, SdkError> {
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
    let (message_count, user_message_count, last_message_at): (i64, i64, Option<i64>) = conn
        .prepare_cached(
            "SELECT COUNT(*),
                    COUNT(*) FILTER (WHERE json_extract(message_json, '$.role') = 'user'),
                    MAX(created_at)
             FROM canonical_transcript
             WHERE session_id = ?1 AND branch_id = ?2",
        )
        .and_then(|mut stmt| {
            stmt.query_row(params![session_id_i64, branch_id_i64], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
        })
        .map_err(sqlite_err)?;

    // A long transcript is not read to its other end for one message.
    let quote = |order: &str| {
        let json: Option<String> = conn
            .prepare_cached(&format!(
                "SELECT message_json FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2
                   AND json_extract(message_json, '$.role') = 'user'
                 ORDER BY entry_id {order}
                 LIMIT 1"
            ))
            .and_then(|mut stmt| {
                stmt.query_row(params![session_id_i64, branch_id_i64], |row| row.get(0))
                    .optional()
            })
            .map_err(sqlite_err)?;
        json.map_or(Ok(None), |json| quote_message(&json))
    };
    let has_user_message = user_message_count > 0;
    Ok(BranchSummary {
        branch_id,
        message_count: i64_to_u64(message_count, "message_count")?,
        user_message_count: i64_to_u64(user_message_count, "user_message_count")?,
        first_user_text: if has_user_message {
            quote("ASC")?
        } else {
            None
        },
        last_user_text: if has_user_message {
            quote("DESC")?
        } else {
            None
        },
        last_message_at_unix_ms: last_message_at
            .map(|at| i64_to_u64(at, "created_at"))
            .transpose()?,
    })
}

/// The start of the text in a stored message.
fn quote_message(message_json: &str) -> Result<Option<String>, SdkError> {
    let message: CanonicalMessage = serde_json::from_str(message_json)
        .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;
    Ok(message.content.iter().find_map(|block| match block {
        ContentBlock::Text { text } if !text.trim().is_empty() => {
            Some(text.trim_start().chars().take(QUOTE_CHARS).collect())
        }
        _ => None,
    }))
}

fn parse_header(header_json: &str) -> Result<SessionHeader, SdkError> {
    serde_json::from_str(header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))
}

fn row_limit(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}
