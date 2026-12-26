//! Compaction-surviving `/notes` persistence ([`SessionNotesStore`]) and prompt-planner
//! injection helpers (`CS-55`, `R13`/`R14`).
//!
//! Enforces:
//! - Both registered literal secret redaction AND generic credential/token pattern scrubbing on
//!   `note.id`, `note.body`, `list_notes`, and `render_notes_block` (`CS-55`).
//! - Atomic [`StorageFence`] write-lease + `MoveState::Active` fencing on all mutating CRUD
//!   operations (`R13`/`R14`).

use std::fmt::Write as _;

use oms_contracts::{
    ArtifactDigest, ContentDigest, ExecutionContextScope, MAX_BOUNDED_ID_LEN,
    MAX_SESSION_NOTE_BODY_BYTES, ModuleId, ModuleIdentity, ModuleTransport, PromptContribution,
    PromptRegion, PublisherId, SessionId, SessionNote, SessionNoteId, StorageFence,
    StoreTrustRootId, TargetTriple, TrustClass,
};
use oms_security_runtime::{
    GENERIC_REDACTION_SENTINEL, StreamingLiteralRedactor, scrub_generic_secret_patterns,
};
use oms_storage_sqlite::{SqliteSessionStore, session_blob_scope};
use semver::Version;

use super::session::SessionCoordinator;
use crate::error::RuntimeError;

/// Runtime facade over SQLite's compaction-surviving `session_notes` table with automatic
/// literal + generic secret redaction (`CS-55`) and [`StorageFence`] write fencing (`R13`/`R14`).
#[derive(Clone)]
pub struct SessionNotesStore {
    store: SqliteSessionStore,
    redactor: Option<StreamingLiteralRedactor>,
}

impl std::fmt::Debug for SessionNotesStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionNotesStore")
            .field("has_redactor", &self.redactor.is_some())
            .finish_non_exhaustive()
    }
}

impl SessionNotesStore {
    /// Wrap `store` as a durable [`SessionNotesStore`].
    pub const fn new(store: SqliteSessionStore) -> Self {
        Self {
            store,
            redactor: None,
        }
    }

    /// Attach a [`StreamingLiteralRedactor`] so registered secrets are redacted on write, read,
    /// and prompt rendering (`CS-55`).
    pub fn with_redactor(mut self, redactor: StreamingLiteralRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    fn redact_text(&self, input: &str) -> String {
        let after_literals = match &self.redactor {
            Some(redactor) => {
                let bytes = redactor.redact_bytes(input.as_bytes());
                String::from_utf8_lossy(&bytes).into_owned()
            }
            None => input.to_owned(),
        };
        scrub_generic_secret_patterns(&after_literals).0
    }

    fn redact_note(&self, note: &SessionNote) -> Result<SessionNote, RuntimeError> {
        let raw_id = self.redact_text(note.id.as_str());
        let bounded_id = truncate_utf8_trimmed(&raw_id, MAX_BOUNDED_ID_LEN);
        let safe_id = if bounded_id.is_empty() {
            GENERIC_REDACTION_SENTINEL.to_owned()
        } else {
            bounded_id
        };
        let redacted_id = SessionNoteId::new(safe_id)?;

        let raw_body = self.redact_text(&note.body);
        let bounded_body = truncate_utf8(&raw_body, MAX_SESSION_NOTE_BODY_BYTES);
        let safe_body = if bounded_body.trim().is_empty() {
            GENERIC_REDACTION_SENTINEL.to_owned()
        } else {
            bounded_body
        };
        Ok(SessionNote::new(
            redacted_id,
            safe_body,
            note.created_at_unix_ms,
            note.pinned,
        )?)
    }

    /// Persist or update a typed [`SessionNote`] under `fence`, redacting both `note.id` and
    /// `note.body` against registered literals AND generic secret patterns (`CS-55`, `R13`/`R14`).
    pub fn add_note(
        &self,
        fence: &StorageFence,
        note: &SessionNote,
    ) -> Result<(SessionNote, u64), RuntimeError> {
        let redacted = self.redact_note(note)?;
        Ok(self.store.add_session_note(fence, &redacted)?)
    }

    /// List all persisted notes for `session_id` in deterministic pinned-first order, re-redacting
    /// every note's `id` and `body` on read to prevent leaks across key rotation or pre-existing
    /// rows (`CS-55`).
    pub fn list_notes(&self, session_id: SessionId) -> Result<Vec<SessionNote>, RuntimeError> {
        let raw_notes = self.store.list_session_notes(session_id)?;
        let mut out = Vec::with_capacity(raw_notes.len());
        for note in &raw_notes {
            out.push(self.redact_note(note)?);
        }
        Ok(out)
    }

    /// Remove a single note from `fence.session_id` by [`SessionNoteId`] under atomic fenced CAS.
    pub fn remove_note(
        &self,
        fence: &StorageFence,
        note_id: &SessionNoteId,
    ) -> Result<(bool, u64), RuntimeError> {
        Ok(self.store.remove_session_note(fence, note_id)?)
    }

    /// Clear all notes attached to `fence.session_id` under atomic fenced CAS.
    pub fn clear_notes(&self, fence: &StorageFence) -> Result<(usize, u64), RuntimeError> {
        Ok(self.store.clear_session_notes(fence)?)
    }

    /// Render persisted session notes into a deterministic, fully redacted markdown block for
    /// prompt planner injection (`None` when the session has zero notes).
    pub fn render_notes_block(
        &self,
        session_id: SessionId,
    ) -> Result<Option<String>, RuntimeError> {
        let notes = self.list_notes(session_id)?;
        if notes.is_empty() {
            return Ok(None);
        }
        let mut rendered = String::from("# Session Notes\n");
        for note in &notes {
            let pin_tag = if note.pinned { " [pinned]" } else { "" };
            if writeln!(rendered, "- ({}){pin_tag}: {}", note.id.as_str(), note.body).is_err() {
                return Err(RuntimeError::Internal(
                    "failed to render session notes block".to_owned(),
                ));
            }
        }
        Ok(Some(self.redact_text(&rendered)))
    }
}

/// Build the deterministic trusted [`ModuleIdentity`] representing runtime-owned session notes.
pub(super) fn session_notes_module_identity() -> Result<ModuleIdentity, RuntimeError> {
    Ok(ModuleIdentity {
        store_trust_root_id: StoreTrustRootId::new("local-builtin")?,
        publisher_id: PublisherId::new("oms-core")?,
        module_id: ModuleId::new("oms-session-notes")?,
        version: Version::new(0, 1, 0),
        target_triple: TargetTriple::new("host")?,
        transport: ModuleTransport::StaticRust,
        artifact_digest: ArtifactDigest::sha256_of(b"oms-session-notes:0.1.0"),
    })
}

impl SessionCoordinator {
    /// Construct a [`SessionNotesStore`] bound to this coordinator's SQLite store and redactor.
    pub fn session_notes_store(&self) -> SessionNotesStore {
        let base = SessionNotesStore::new(self.store.clone());
        match &self.redactor {
            Some(redactor) => base.with_redactor(redactor.clone()),
            None => base,
        }
    }

    /// Add or update a compaction-surviving [`SessionNote`] on this session under atomic
    /// [`StorageFence`] write-lease + `MoveState::Active` fencing (`R13`/`R14`, `CS-55`).
    pub async fn add_session_note(
        &mut self,
        note: SessionNote,
    ) -> Result<SessionNote, RuntimeError> {
        let notes_store = self.session_notes_store();
        let redacted = notes_store.redact_note(&note)?;
        self.change_session(move |store, fence| store.add_session_note(fence, &redacted))
            .await
    }

    /// List all compaction-surviving [`SessionNote`]s attached to this session (redacted).
    pub fn list_session_notes(&self) -> Result<Vec<SessionNote>, RuntimeError> {
        self.session_notes_store().list_notes(self.session_id)
    }

    /// Remove one [`SessionNote`] by [`SessionNoteId`] under atomic fenced CAS.
    pub async fn remove_session_note(
        &mut self,
        note_id: &SessionNoteId,
    ) -> Result<bool, RuntimeError> {
        let id = note_id.clone();
        self.change_session(move |store, fence| store.remove_session_note(fence, &id))
            .await
    }

    /// Clear all [`SessionNote`]s attached to this session under atomic fenced CAS.
    pub async fn clear_session_notes(&mut self) -> Result<usize, RuntimeError> {
        self.change_session(SqliteSessionStore::clear_session_notes)
            .await
    }

    /// Build a deterministic [`PromptContribution`] from persisted SQLite `session_notes` so
    /// notes are injected into the prompt planner on every run and survive compaction.
    pub(super) fn build_session_notes_contribution(
        &self,
    ) -> Result<Option<PromptContribution>, RuntimeError> {
        let Some(rendered) = self
            .session_notes_store()
            .render_notes_block(self.session_id)?
        else {
            return Ok(None);
        };
        let bytes = rendered.as_bytes();
        let digest = ContentDigest::sha256_of(bytes);
        let blob_ref =
            self.store
                .store_blob_scoped(&session_blob_scope(self.session_id), &digest, bytes)?;
        Ok(Some(PromptContribution {
            module_identity: session_notes_module_identity()?,
            contribution_id: format!("session_notes:{}", digest.as_hex()),
            placement: PromptRegion::VolatileTail,
            trust_class: TrustClass::TrustedStatic,
            priority: 100,
            scope: ExecutionContextScope::Session {
                session_id: self.session_id,
                branch_id: self.branch_id,
            },
            content_ref: blob_ref,
            estimated_cost: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            provenance: format!("session_notes:session:{}", self.session_id.as_u64()),
        }))
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let cut = input.floor_char_boundary(max_bytes);
    input.get(..cut).unwrap_or_default().to_owned()
}

fn truncate_utf8_trimmed(input: &str, max_bytes: usize) -> String {
    let trimmed = input.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let cut = trimmed.floor_char_boundary(max_bytes);
    trimmed.get(..cut).unwrap_or_default().trim().to_owned()
}
