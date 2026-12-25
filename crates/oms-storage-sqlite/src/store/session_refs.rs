//! Fail-closed session reference resolution (`resolve_session_ref`) supporting exact UUID,
//! unique UUID prefix, explicit `session:<id>`, numeric ID, and unique title prefix/substring
//! matching.

use oms_contracts::SessionId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::SqliteSessionStore;
use crate::schema::{deterministic_session_uuid, i64_to_u64};

/// Candidate session returned on successful resolution or listed inside
/// [`SessionRefError::Ambiguous`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRefCandidate {
    pub session_id: SessionId,
    pub session_uuid: String,
    pub title: Option<String>,
}

/// Typed fail-closed error returned by [`SqliteSessionStore::resolve_session_ref`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionRefError {
    /// Query string was empty or whitespace-only.
    #[error("session reference query must not be empty")]
    EmptyQuery,
    /// No stored session matched the query.
    #[error("no session matched reference `{query}`")]
    NotFound { query: String },
    /// Multiple stored sessions matched at the winning specificity tier; callers must
    /// disambiguate explicitly instead of picking arbitrarily (`CS-34`).
    #[error("ambiguous session reference `{query}` matched {} sessions", candidates.len())]
    Ambiguous {
        query: String,
        candidates: Vec<SessionRefCandidate>,
    },
    /// Underlying SQLite storage failure.
    #[error("storage error resolving session reference: {0}")]
    Storage(String),
}

/// Minimum character length for a hex/hyphen UUID prefix query so short strings never match
/// unrelated sessions by accident.
const MIN_UUID_PREFIX_LEN: usize = 4;

impl SqliteSessionStore {
    /// Resolve a user-supplied session reference string fail-closed using strict specificity tiers:
    ///
    /// 1. Exact canonical UUID match (case-insensitive)
    /// 2. Explicit `session:<id>` typed reference
    /// 3. Exact canonical numeric session ID (`<u64>`, without leading zeros)
    /// 4. Unique UUID prefix match (`>= 4` hex/hyphen characters, case-insensitive, failing closed on ambiguity)
    /// 5. Unique title prefix match (case-insensitive, failing closed on ambiguity)
    /// 6. Unique title substring match (case-insensitive, failing closed on ambiguity)
    pub fn resolve_session_ref(&self, query: &str) -> Result<SessionRefCandidate, SessionRefError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Err(SessionRefError::EmptyQuery);
        }

        let candidates = self.load_all_ref_candidates()?;
        let ascii_lower = trimmed.to_ascii_lowercase();
        let unicode_lower = trimmed.to_lowercase();

        // Tier 1: Exact UUID match.
        if let Some(exact_uuid) = candidates
            .iter()
            .find(|cand| cand.session_uuid.eq_ignore_ascii_case(&ascii_lower))
        {
            return Ok(exact_uuid.clone());
        }

        // Tier 2: Explicit `session:<id>` reference.
        if let Some(raw_id) = ascii_lower.strip_prefix("session:") {
            if let Ok(parsed_id) = raw_id.parse::<u64>() {
                if let Some(found) = candidates
                    .iter()
                    .find(|cand| cand.session_id.as_u64() == parsed_id)
                {
                    return Ok(found.clone());
                }
            }
            return Err(SessionRefError::NotFound {
                query: trimmed.to_owned(),
            });
        }

        // Tier 3: Exact canonical numeric SessionId (no leading zeros so hex prefixes like `0001`
        // fall through to UUID prefix matching instead of shadowing `SessionId(1)`).
        if !ascii_lower.starts_with('0') {
            if let Ok(numeric_id) = ascii_lower.parse::<u64>() {
                if let Some(found) = candidates
                    .iter()
                    .find(|cand| cand.session_id.as_u64() == numeric_id)
                {
                    return Ok(found.clone());
                }
            }
        }

        // Tier 4: Unique UUID prefix match (>= 4 hex digits / hyphens).
        if is_uuid_prefix_shape(&ascii_lower) {
            let uuid_matches: Vec<SessionRefCandidate> = candidates
                .iter()
                .filter(|cand| cand.session_uuid.starts_with(&ascii_lower))
                .cloned()
                .collect();
            match uuid_matches.len() {
                1 => {
                    if let Some(only) = uuid_matches.into_iter().next() {
                        return Ok(only);
                    }
                }
                count if count > 1 => {
                    return Err(SessionRefError::Ambiguous {
                        query: trimmed.to_owned(),
                        candidates: uuid_matches,
                    });
                }
                _ => {}
            }
        }

        // Tier 5: Title prefix match (Unicode case-insensitive).
        let title_prefix_matches: Vec<SessionRefCandidate> = candidates
            .iter()
            .filter(|cand| {
                cand.title
                    .as_deref()
                    .is_some_and(|title| title.to_lowercase().starts_with(&unicode_lower))
            })
            .cloned()
            .collect();
        match title_prefix_matches.len() {
            1 => {
                if let Some(only) = title_prefix_matches.into_iter().next() {
                    return Ok(only);
                }
            }
            count if count > 1 => {
                return Err(SessionRefError::Ambiguous {
                    query: trimmed.to_owned(),
                    candidates: title_prefix_matches,
                });
            }
            _ => {}
        }

        // Tier 6: Title substring match (Unicode case-insensitive).
        let title_sub_matches: Vec<SessionRefCandidate> = candidates
            .iter()
            .filter(|cand| {
                cand.title
                    .as_deref()
                    .is_some_and(|title| title.to_lowercase().contains(&unicode_lower))
            })
            .cloned()
            .collect();
        match title_sub_matches.len() {
            1 => {
                if let Some(only) = title_sub_matches.into_iter().next() {
                    return Ok(only);
                }
            }
            count if count > 1 => {
                return Err(SessionRefError::Ambiguous {
                    query: trimmed.to_owned(),
                    candidates: title_sub_matches,
                });
            }
            _ => {}
        }

        Err(SessionRefError::NotFound {
            query: trimmed.to_owned(),
        })
    }

    fn load_all_ref_candidates(&self) -> Result<Vec<SessionRefCandidate>, SessionRefError> {
        let conn = self
            .lock_conn()
            .map_err(|err| SessionRefError::Storage(err.to_string()))?;
        // An aborted inbound move leaves a row that has no UUID and cannot be opened.
        let mut stmt = conn
            .prepare(
                "SELECT session_id, session_uuid, title
                 FROM sessions
                 WHERE move_state <> 'AbortedInbound'
                 ORDER BY session_id ASC",
            )
            .map_err(|err| SessionRefError::Storage(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(|err| SessionRefError::Storage(err.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (sid_i64, uuid_opt, title) =
                row.map_err(|err| SessionRefError::Storage(err.to_string()))?;
            let sid = SessionId::new(
                i64_to_u64(sid_i64, "session_id")
                    .map_err(|err| SessionRefError::Storage(err.to_string()))?,
            );
            let session_uuid = uuid_opt.map_or_else(
                || deterministic_session_uuid(sid),
                |val| val.to_ascii_lowercase(),
            );
            out.push(SessionRefCandidate {
                session_id: sid,
                session_uuid,
                title,
            });
        }
        Ok(out)
    }
}

fn is_uuid_prefix_shape(query: &str) -> bool {
    query.len() >= MIN_UUID_PREFIX_LEN
        && query.len() <= 36
        && query.as_bytes().first().is_some_and(u8::is_ascii_hexdigit)
        && query
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}
