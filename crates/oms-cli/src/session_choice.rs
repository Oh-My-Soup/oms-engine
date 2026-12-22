//! Picks the ID of a new session.

use oms_contracts::SessionId;
use oms_sdk::SessionStore;
use oms_storage_sqlite::SqliteSessionStore;

use crate::CliResult;

/// The lowest session ID that `store` does not use yet.
pub(crate) async fn next_unused_session_id(store: &SqliteSessionStore) -> CliResult<SessionId> {
    let mut candidate = SessionId::initial();
    while store
        .load_header(candidate)
        .await
        .map_err(|error| format!("failed checking session {}: {error}", candidate.as_u64()))?
        .is_some()
    {
        candidate = candidate
            .checked_next()
            .map_err(|error| format!("exhausted session IDs: {error}"))?;
    }
    Ok(candidate)
}
