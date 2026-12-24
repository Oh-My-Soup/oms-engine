//! Compaction-surviving `/notes` persistence ([`SessionNotesStore`]) and prompt-planner
//! injection helpers (`[P1-03]`, `CS-55`).

use std::fmt::Write as _;

use oms_contracts::{
    ArtifactDigest, ContentDigest, ExecutionContextScope, ModuleId, ModuleIdentity,
    ModuleTransport, PromptContribution, PromptRegion, PublisherId, SessionId, SessionNote,
    SessionNoteId, StoreTrustRootId, TargetTriple, TrustClass,
};
use oms_security_runtime::StreamingLiteralRedactor;
use oms_storage_sqlite::{SqliteSessionStore, session_blob_scope};
use semver::Version;

use super::session::SessionCoordinator;
use crate::error::RuntimeError;

/// Runtime facade over SQLite's compaction-surviving `session_notes` table with automatic
/// literal secret redaction (`CS-55`).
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

    /// Attach a [`StreamingLiteralRedactor`] so registered secrets are redacted prior to writing
    /// notes into SQLite (`CS-55`).
    pub fn with_redactor(mut self, redactor: StreamingLiteralRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Persist or update a typed [`SessionNote`] for `session_id` (redacting any registered
    /// secret literals before storage).
    pub fn add_note(
        &self,
        session_id: SessionId,
        mut note: SessionNote,
    ) -> Result<SessionNote, RuntimeError> {
        if let Some(redactor) = &self.redactor {
            let redacted_bytes = redactor.redact_bytes(note.body.as_bytes());
            note.body = String::from_utf8_lossy(&redacted_bytes).into_owned();
        }
        note.validate()?;
        Ok(self.store.add_session_note(session_id, &note)?)
    }

    /// List all persisted notes for `session_id` in deterministic pinned-first order.
    pub fn list_notes(&self, session_id: SessionId) -> Result<Vec<SessionNote>, RuntimeError> {
        Ok(self.store.list_session_notes(session_id)?)
    }

    /// Remove a single note from `session_id` by [`SessionNoteId`].
    pub fn remove_note(
        &self,
        session_id: SessionId,
        note_id: &SessionNoteId,
    ) -> Result<bool, RuntimeError> {
        Ok(self.store.remove_session_note(session_id, note_id)?)
    }

    /// Clear all notes attached to `session_id`, returning the count removed.
    pub fn clear_notes(&self, session_id: SessionId) -> Result<usize, RuntimeError> {
        Ok(self.store.clear_session_notes(session_id)?)
    }

    /// Render persisted session notes into a deterministic markdown block for prompt planner
    /// injection (`None` when the session has zero notes).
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
        Ok(Some(rendered))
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

    /// Add or update a compaction-surviving [`SessionNote`] on this session.
    pub fn add_session_note(&self, note: SessionNote) -> Result<SessionNote, RuntimeError> {
        self.session_notes_store().add_note(self.session_id, note)
    }

    /// List all compaction-surviving [`SessionNote`]s attached to this session.
    pub fn list_session_notes(&self) -> Result<Vec<SessionNote>, RuntimeError> {
        self.session_notes_store().list_notes(self.session_id)
    }

    /// Remove one [`SessionNote`] by [`SessionNoteId`].
    pub fn remove_session_note(&self, note_id: &SessionNoteId) -> Result<bool, RuntimeError> {
        self.session_notes_store()
            .remove_note(self.session_id, note_id)
    }

    /// Clear all [`SessionNote`]s attached to this session.
    pub fn clear_session_notes(&self) -> Result<usize, RuntimeError> {
        self.session_notes_store().clear_notes(self.session_id)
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
