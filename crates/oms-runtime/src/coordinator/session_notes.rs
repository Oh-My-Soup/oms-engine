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
    ArtifactDigest, ContentDigest, ExecutionContextScope, ModuleId, ModuleIdentity,
    ModuleTransport, PromptContribution, PromptRegion, PublisherId, SessionId, SessionNote,
    SessionNoteId, StorageFence, StoreTrustRootId, TargetTriple, TrustClass,
};
use oms_security_runtime::StreamingLiteralRedactor;
use oms_storage_sqlite::{SqliteSessionStore, session_blob_scope};
use semver::Version;

use super::session::SessionCoordinator;
use crate::error::RuntimeError;

const REDACTED_MARKER: &str = "[REDACTED]";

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
        scrub_generic_secret_patterns(&after_literals)
    }

    fn redact_note(&self, note: &SessionNote) -> Result<SessionNote, RuntimeError> {
        let redacted_id = SessionNoteId::new(self.redact_text(note.id.as_str()))?;
        let redacted_body = self.redact_text(&note.body);
        Ok(SessionNote::new(
            redacted_id,
            redacted_body,
            note.created_at_ms,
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

/// Zero-dependency generic secret pattern scrubber for notes (`CS-55`):
/// scrubs PEM private key blocks, HTTP `Bearer`/`Basic` credentials, key=value and JSON-encoded
/// secret assignments, and well-known API/cloud token prefixes.
fn scrub_generic_secret_patterns(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let Some(tail) = input.get(idx..) else {
            break;
        };

        if let Some(consumed) = match_pem_block(tail) {
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(consumed);
            continue;
        }
        if let Some((prefix_len, total_len)) = match_auth_scheme(tail) {
            if let Some(prefix) = tail.get(..prefix_len) {
                out.push_str(prefix);
            }
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(total_len);
            continue;
        }
        if let Some(consumed) = match_known_token_prefix(input, idx) {
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(consumed);
            continue;
        }
        if let Some((prefix_len, total_len)) = match_sensitive_assignment(input, idx) {
            if let Some(prefix) = tail.get(..prefix_len) {
                out.push_str(prefix);
            }
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(total_len);
            continue;
        }

        if let Some(ch) = tail.chars().next() {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn match_pem_block(tail: &str) -> Option<usize> {
    if !tail.starts_with("-----BEGIN ") {
        return None;
    }
    let header_end = tail.find("-----")?;
    let after_begin = tail.get(header_end.saturating_add(5)..)?;
    let close_begin = after_begin.find("-----")?;
    let label = after_begin.get(..close_begin)?;
    if !label.contains("PRIVATE KEY") {
        return None;
    }
    let end_marker = format!("-----END {label}-----");
    let end_idx = tail.find(&end_marker)?;
    Some(end_idx.saturating_add(end_marker.len()))
}

fn match_auth_scheme(tail: &str) -> Option<(usize, usize)> {
    for scheme in ["bearer", "basic"] {
        if tail.len() <= scheme.len() {
            continue;
        }
        let head = tail.get(..scheme.len())?;
        if !head.eq_ignore_ascii_case(scheme) {
            continue;
        }
        let rest = tail.get(scheme.len()..)?;
        let ws_len = rest
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        if ws_len == 0 {
            continue;
        }
        let token_start = scheme.len().saturating_add(ws_len);
        let token_tail = tail.get(token_start..)?;
        let token_len = token_tail
            .bytes()
            .take_while(|&byte| is_token_byte(byte))
            .count();
        if token_len >= 6 {
            return Some((token_start, token_start.saturating_add(token_len)));
        }
    }
    None
}

fn match_known_token_prefix(input: &str, idx: usize) -> Option<usize> {
    if idx > 0 {
        let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return None;
        }
    }
    let tail = input.get(idx..)?;
    let prefixes: &[(&str, usize)] = &[
        ("github_pat_", 20),
        ("ghp_", 16),
        ("gho_", 16),
        ("ghu_", 16),
        ("ghs_", 16),
        ("ghr_", 16),
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("sk-", 16),
        ("AKIA", 20),
        ("ASIA", 20),
    ];
    for &(prefix, min_len) in prefixes {
        if tail.starts_with(prefix) {
            let len = tail.bytes().take_while(|&byte| is_token_byte(byte)).count();
            if len >= min_len {
                return Some(len);
            }
        }
    }
    None
}

fn match_sensitive_assignment(input: &str, idx: usize) -> Option<(usize, usize)> {
    if idx > 0 {
        let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' {
            return None;
        }
    }
    let tail = input.get(idx..)?;
    let keys = [
        "aws_secret_access_key",
        "dpop_private_key",
        "refresh_token",
        "client_secret",
        "access_token",
        "authorization",
        "x-api-key",
        "api_key",
        "apikey",
        "password",
        "secret",
        "token",
    ];
    for key in keys {
        let quoted_prefix = tail.starts_with('"') || tail.starts_with('\'');
        let quote_offset = usize::from(quoted_prefix);
        let after_quote = tail.get(quote_offset..)?;
        if after_quote.len() < key.len() {
            continue;
        }
        let candidate = after_quote.get(..key.len())?;
        if !candidate.eq_ignore_ascii_case(key) {
            continue;
        }
        let mut cursor = quote_offset.saturating_add(key.len());
        if quoted_prefix {
            let closing = tail.as_bytes().get(cursor).copied()?;
            if closing != b'"' && closing != b'\'' {
                continue;
            }
            cursor = cursor.saturating_add(1);
        }
        let ws1 = tail
            .get(cursor..)?
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        cursor = cursor.saturating_add(ws1);
        let sep = tail.as_bytes().get(cursor).copied()?;
        if sep != b'=' && sep != b':' {
            continue;
        }
        cursor = cursor.saturating_add(1);
        let ws2 = tail
            .get(cursor..)?
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        cursor = cursor.saturating_add(ws2);
        let val_quoted = matches!(tail.as_bytes().get(cursor).copied(), Some(b'"' | b'\''));
        if val_quoted {
            cursor = cursor.saturating_add(1);
        }
        let val_start = cursor;
        let val_len = tail
            .get(val_start..)?
            .bytes()
            .take_while(|&byte| {
                if val_quoted {
                    byte != b'"' && byte != b'\'' && byte != b'\n' && byte != b'\r'
                } else {
                    !byte.is_ascii_whitespace()
                        && !matches!(byte, b',' | b';' | b'}' | b']' | b'"' | b'\'')
                }
            })
            .count();
        if val_len >= 4 {
            return Some((val_start, val_start.saturating_add(val_len)));
        }
    }
    None
}

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}
