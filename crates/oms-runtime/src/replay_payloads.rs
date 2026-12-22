//! Replay payloads of a session, kept in the SQLite session store (RFC-0001 §4.4 Slot 1).

use oms_contracts::{BlobRef, ContentDigest, SessionId};
use oms_provider_support::{InMemoryReplayPayloadStore, ReplayPayloadStore};
use oms_security_runtime::StreamingLiteralRedactor;
use oms_storage_sqlite::{SqliteSessionStore, session_blob_scope};

/// [`ReplayPayloadStore`] that keeps the payloads of one session with the session, so that a
/// resumed or moved session can replay them.
///
/// A payload is provider data that cannot be changed. If it contains a registered secret, or the
/// database does not accept it, it is kept in memory and is lost when the process ends.
#[derive(Debug)]
pub struct SqliteReplayPayloadStore {
    store: SqliteSessionStore,
    session_id: SessionId,
    redactor: Option<StreamingLiteralRedactor>,
    in_memory: InMemoryReplayPayloadStore,
}

impl SqliteReplayPayloadStore {
    pub fn new(store: SqliteSessionStore, session_id: SessionId) -> Self {
        Self {
            store,
            session_id,
            redactor: None,
            in_memory: InMemoryReplayPayloadStore::new(),
        }
    }

    /// Keep payloads that contain one of the redactor's secrets out of the database.
    pub fn with_redactor(mut self, redactor: StreamingLiteralRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    fn persist(&self, blob_ref: &BlobRef, bytes: &[u8]) -> bool {
        let holds_secret = self
            .redactor
            .as_ref()
            .is_some_and(|redactor| redactor.redact_bytes(bytes) != bytes);
        !holds_secret
            && self
                .store
                .store_replay_payload(self.session_id, &ContentDigest::sha256_of(bytes), bytes)
                .is_ok_and(|stored_ref| stored_ref == *blob_ref)
    }
}

impl ReplayPayloadStore for SqliteReplayPayloadStore {
    fn store_bytes(&self, blob_ref: BlobRef, bytes: Vec<u8>) {
        if !self.persist(&blob_ref, &bytes) {
            self.in_memory.store_bytes(blob_ref, bytes);
        }
    }

    fn load_bytes(&self, blob_ref: &BlobRef) -> Option<Vec<u8>> {
        self.in_memory.load_bytes(blob_ref).or_else(|| {
            self.store
                .load_blob_scoped(blob_ref, &session_blob_scope(self.session_id))
                .ok()
        })
    }
}
