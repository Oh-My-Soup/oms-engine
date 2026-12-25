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
        let raw_id = self.redact_text(note.id.as_str());
        let bounded_id = truncate_utf8_trimmed(&raw_id, MAX_BOUNDED_ID_LEN);
        let safe_id = if bounded_id.is_empty() {
            REDACTED_MARKER.to_owned()
        } else {
            bounded_id
        };
        let redacted_id = SessionNoteId::new(safe_id)?;

        let raw_body = self.redact_text(&note.body);
        let bounded_body = truncate_utf8(&raw_body, MAX_SESSION_NOTE_BODY_BYTES);
        let safe_body = if bounded_body.trim().is_empty() {
            REDACTED_MARKER.to_owned()
        } else {
            bounded_body
        };
        Ok(SessionNote::new(
            redacted_id,
            safe_body,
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
        if let Some((prefix_len, total_len)) = match_sensitive_assignment(input, idx) {
            if let Some(prefix) = tail.get(..prefix_len) {
                out.push_str(prefix);
            }
            out.push_str(REDACTED_MARKER);
            idx = idx.saturating_add(total_len);
            continue;
        }
        if let Some((prefix_len, total_len)) = match_auth_scheme(input, idx) {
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
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const DASHES: &str = "-----";

    let after_begin = tail.strip_prefix(BEGIN_PREFIX)?;
    let line_limit = after_begin.find(['\n', '\r']).unwrap_or(after_begin.len());
    let header_segment = after_begin.get(..line_limit)?;
    let close_rel = header_segment.find(DASHES)?;
    let label = header_segment.get(..close_rel)?.trim();
    if !is_private_key_pem_label(label) {
        return None;
    }

    let header_len = BEGIN_PREFIX
        .len()
        .saturating_add(close_rel)
        .saturating_add(DASHES.len());
    let body_tail = tail.get(header_len..)?;
    let end_marker = format!("-----END {label}-----");
    if let Some(end_rel) = body_tail.find(&end_marker) {
        Some(
            header_len
                .saturating_add(end_rel)
                .saturating_add(end_marker.len()),
        )
    } else {
        // Unterminated or spoofed PEM private key block: redact through end of input (fail-closed).
        Some(tail.len())
    }
}

fn is_private_key_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label.contains("PRIVATE KEY")
        && label.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(byte, b' ' | b'-')
        })
}

fn match_auth_scheme(input: &str, idx: usize) -> Option<(usize, usize)> {
    if idx > 0 {
        let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
        if prev.is_ascii_alphanumeric() {
            return None;
        }
    }
    let tail = input.get(idx..)?;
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
        let mut token_start = scheme.len().saturating_add(ws_len);
        let quote = match tail.get(token_start..) {
            Some(slice) if slice.starts_with("\\\"") => {
                token_start = token_start.saturating_add(2);
                Some(QuoteStyle::EscapedDouble)
            }
            Some(slice) if slice.starts_with('"') => {
                token_start = token_start.saturating_add(1);
                Some(QuoteStyle::Single(b'"'))
            }
            Some(slice) if slice.starts_with('\'') => {
                token_start = token_start.saturating_add(1);
                Some(QuoteStyle::Single(b'\''))
            }
            _ => None,
        };
        let token_tail = tail.get(token_start..)?;
        if token_tail.starts_with(REDACTED_MARKER) {
            return None;
        }
        let token_len = match quote {
            Some(style) => take_quoted_value_len(token_tail, style),
            None => token_tail
                .bytes()
                .take_while(|&byte| is_token_byte(byte))
                .count(),
        };
        if token_len >= 6 {
            return Some((token_start, token_start.saturating_add(token_len)));
        }
    }
    None
}

fn match_known_token_prefix(input: &str, idx: usize) -> Option<usize> {
    if idx > 0 {
        let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
        if prev.is_ascii_alphanumeric() {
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
        ("sk-live-", 16),
        ("sk-test-", 16),
        ("sk-", 16),
        ("glpat-", 16),
        ("xai-", 16),
        ("gsk_", 16),
        ("AIza", 16),
        ("hf_", 16),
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

#[derive(Clone, Copy)]
enum QuoteStyle {
    Single(u8),
    EscapedDouble,
}

const MAX_QUOTED_KEY_BYTES: usize = 128;

const SENSITIVE_ASSIGNMENT_KEYS: &[&str] = &[
    "aws_secret_access_key",
    "awssecretaccesskey",
    "proxy-authorization",
    "aws_access_key_id",
    "awsaccesskeyid",
    "aws_session_token",
    "awssessiontoken",
    "secret_access_key",
    "secretaccesskey",
    "dpop_private_key",
    "dpop-private-key",
    "dpopprivatekey",
    "x-access-token",
    "x-secret-key",
    "x-auth-token",
    "authorization",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "client_secret",
    "client-secret",
    "clientsecret",
    "session_token",
    "session-token",
    "sessiontoken",
    "access_token",
    "access-token",
    "accesstoken",
    "bearer_token",
    "bearer-token",
    "bearertoken",
    "private_key",
    "private-key",
    "privatekey",
    "secret_key",
    "secret-key",
    "secretkey",
    "auth_token",
    "auth-token",
    "authtoken",
    "api_secret",
    "api-secret",
    "apisecret",
    "signing_key",
    "signing-key",
    "signingkey",
    "x-api-key",
    "password",
    "api_key",
    "api-key",
    "apikey",
    "passwd",
    "secret",
    "token",
];

const fn is_quoted_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/')
}

const fn is_sensitive_prefix_boundary(prev: u8, first: u8, second: Option<u8>) -> bool {
    !prev.is_ascii_alphanumeric()
        || ((prev.is_ascii_lowercase() || prev.is_ascii_digit()) && first.is_ascii_uppercase())
        || (prev.is_ascii_uppercase()
            && first.is_ascii_uppercase()
            && matches!(second, Some(byte) if byte.is_ascii_lowercase()))
}

fn match_sensitive_key_suffix(raw_key: &str) -> Option<&'static str> {
    let raw_bytes = raw_key.as_bytes();
    for &key in SENSITIVE_ASSIGNMENT_KEYS {
        if raw_key.len() < key.len() {
            continue;
        }
        let prefix_len = raw_key.len().saturating_sub(key.len());
        let suffix = raw_key.get(prefix_len..)?;
        if !suffix.eq_ignore_ascii_case(key) {
            continue;
        }
        if prefix_len == 0 {
            return Some(key);
        }
        let prev = raw_bytes.get(prefix_len.saturating_sub(1)).copied()?;
        let first = suffix.as_bytes().first().copied()?;
        let second = suffix.as_bytes().get(1).copied();
        if is_sensitive_prefix_boundary(prev, first, second) {
            return Some(key);
        }
    }
    None
}

fn match_sensitive_assignment(input: &str, idx: usize) -> Option<(usize, usize)> {
    let tail = input.get(idx..)?;
    let key_quote = if tail.starts_with("\\\"") {
        Some(QuoteStyle::EscapedDouble)
    } else if tail.starts_with('"') {
        Some(QuoteStyle::Single(b'"'))
    } else if tail.starts_with('\'') {
        Some(QuoteStyle::Single(b'\''))
    } else {
        None
    };

    let quote_offset = match key_quote {
        Some(QuoteStyle::EscapedDouble) => 2,
        Some(QuoteStyle::Single(_)) => 1,
        None => 0,
    };
    let after_quote = tail.get(quote_offset..)?;

    let (matched_key, mut cursor) =
        if let Some(style) = key_quote {
            let key_len = after_quote
                .bytes()
                .take(MAX_QUOTED_KEY_BYTES.saturating_add(1))
                .take_while(|&byte| is_quoted_key_byte(byte))
                .count();
            if key_len == 0 || key_len > MAX_QUOTED_KEY_BYTES {
                return None;
            }
            let raw_key = after_quote.get(..key_len)?;
            let close_pos = quote_offset.saturating_add(key_len);
            let after_close = match style {
                QuoteStyle::EscapedDouble => {
                    if !tail.get(close_pos..)?.starts_with("\\\"") {
                        return None;
                    }
                    close_pos.saturating_add(2)
                }
                QuoteStyle::Single(q_byte) => {
                    if tail.as_bytes().get(close_pos).copied() != Some(q_byte) {
                        return None;
                    }
                    close_pos.saturating_add(1)
                }
            };
            let matched = match_sensitive_key_suffix(raw_key)?;
            (matched, after_close)
        } else {
            let first_key_byte = after_quote.as_bytes().first().copied()?;
            if idx > 0 {
                let prev = input.as_bytes().get(idx.saturating_sub(1)).copied()?;
                let second = after_quote.as_bytes().get(1).copied();
                if !is_sensitive_prefix_boundary(prev, first_key_byte, second) {
                    return None;
                }
            }
            let mut found = None;
            for &key in SENSITIVE_ASSIGNMENT_KEYS {
                if after_quote.len() < key.len() {
                    continue;
                }
                let Some(candidate) = after_quote.get(..key.len()) else {
                    continue;
                };
                if !candidate.eq_ignore_ascii_case(key) {
                    continue;
                }
                if tail.as_bytes().get(key.len()).is_some_and(|next| {
                    next.is_ascii_alphanumeric() || *next == b'_' || *next == b'-'
                }) {
                    continue;
                }
                found = Some((key, key.len()));
                break;
            }
            found?
        };

    let ws1 = tail
        .get(cursor..)?
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    cursor = cursor.saturating_add(ws1);
    let sep = tail.as_bytes().get(cursor).copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    cursor = cursor.saturating_add(1);
    let ws2 = tail
        .get(cursor..)?
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    cursor = cursor.saturating_add(ws2);

    let val_quote = match tail.get(cursor..) {
        Some(slice) if slice.starts_with("\\\"") => {
            cursor = cursor.saturating_add(2);
            Some(QuoteStyle::EscapedDouble)
        }
        Some(slice) if slice.starts_with('"') => {
            cursor = cursor.saturating_add(1);
            Some(QuoteStyle::Single(b'"'))
        }
        Some(slice) if slice.starts_with('\'') => {
            cursor = cursor.saturating_add(1);
            Some(QuoteStyle::Single(b'\''))
        }
        _ => None,
    };
    let val_start = cursor;
    let val_tail = tail.get(val_start..)?;
    if val_tail.starts_with(REDACTED_MARKER) {
        return None;
    }

    let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
    let val_len = match val_quote {
        Some(style) => take_quoted_value_len(val_tail, style),
        None if is_auth_header => take_auth_header_value_len(val_tail),
        None => take_unquoted_assignment_len(val_tail),
    };
    if val_len >= 4 {
        Some((val_start, val_start.saturating_add(val_len)))
    } else {
        None
    }
}

fn take_quoted_value_len(text: &str, style: QuoteStyle) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if matches!(byte, b'\n' | b'\r') {
            return text.get(..idx).map_or(0, |slice| slice.trim_end().len());
        }
        match style {
            QuoteStyle::EscapedDouble => {
                if byte == b'\\' && bytes.get(idx.saturating_add(1)) == Some(&b'"') {
                    return idx;
                }
                if byte == b'\\' {
                    idx = advance_escaped_char(text, idx);
                    continue;
                }
                idx = idx.saturating_add(1);
            }
            QuoteStyle::Single(q_byte) => {
                if byte == b'\\' && q_byte == b'"' {
                    idx = advance_escaped_char(text, idx);
                    continue;
                }
                if byte == q_byte {
                    return idx;
                }
                idx = idx.saturating_add(1);
            }
        }
    }
    text.trim_end_matches(['\r', '\n']).len()
}

fn take_auth_header_value_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    let mut in_quote: Option<u8> = None;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if matches!(byte, b'\r' | b'\n') {
            break;
        }
        if let Some(q_byte) = in_quote {
            if byte == b'\\' && q_byte == b'"' {
                idx = advance_escaped_char(text, idx);
                continue;
            }
            idx = idx.saturating_add(1);
            if byte == q_byte {
                in_quote = None;
            }
            continue;
        }
        if matches!(byte, b'}' | b']') {
            break;
        }
        if byte == b'"' || byte == b'\'' {
            in_quote = Some(byte);
            idx = idx.saturating_add(1);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    let clamped = text.floor_char_boundary(idx.min(bytes.len()));
    text.get(..clamped)
        .map_or(0, |slice| slice.trim_end().len())
}

fn take_unquoted_assignment_len(text: &str) -> usize {
    text.bytes()
        .take_while(|&byte| {
            !byte.is_ascii_whitespace()
                && !matches!(
                    byte,
                    b',' | b';' | b'}' | b']' | b')' | b'"' | b'\'' | b'\\' | b'<' | b'>'
                )
        })
        .count()
}

fn advance_escaped_char(text: &str, backslash_idx: usize) -> usize {
    let next_idx = backslash_idx.saturating_add(1);
    let Some(rest) = text.get(next_idx..) else {
        return text.len();
    };
    match rest.chars().next() {
        Some(ch) => next_idx.saturating_add(ch.len_utf8()),
        None => text.len(),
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

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}
