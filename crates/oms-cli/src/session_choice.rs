//! Picks the ID of a new session.

use oms_contracts::SessionId;
use oms_storage_sqlite::SqliteSessionStore;

use crate::CliResult;

/// Allocate the next monotonic session ID that `store` has never used or deleted.
pub(crate) async fn next_unused_session_id(store: &SqliteSessionStore) -> CliResult<SessionId> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || store.allocate_session_id())
        .await
        .map_err(|error| format!("session ID allocation task failed: {error}"))?
        .map_err(|error| format!("failed allocating session ID: {error}"))
}
