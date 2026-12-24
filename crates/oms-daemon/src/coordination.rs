//! In-daemon cross-session named mutex registry (`MutexRegistry`) and workspace transcript
//! metadata index (`TranscriptBroker`) (`[P1-01]`).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use oms_contracts::{LeaseEpoch, SessionId};
use serde::{Deserialize, Serialize};

use crate::{error::DaemonError, state_store::DaemonStateStore};

/// Hard maximum byte length of a named mutex identifier (`CS-37`).
pub const MAX_MUTEX_NAME_LEN: usize = 128;

/// Hard maximum number of concurrent named mutex records tracked in-daemon (`CS-37`).
pub const MAX_ACTIVE_MUTEXES: usize = 4_096;

/// Hard maximum number of entries returned by a single transcript listing call (`CS-37`).
pub const MAX_TRANSCRIPT_LIST_LIMIT: usize = 1_000;

/// Active or last-known named cross-session mutex lease record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutexLeaseRecord {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_id: Option<String>,
    pub lease_epoch: LeaseEpoch,
    pub acquired_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

impl MutexLeaseRecord {
    /// Returns `true` if a holder owns an unexpired lock at `now_unix_ms`.
    pub fn is_held_and_valid(&self, now_unix_ms: u64) -> bool {
        self.holder_id.is_some() && now_unix_ms < self.expires_at_unix_ms
    }
}

/// Safe in-daemon named cross-session lock registry with TTL expiry and monotonic lease epochs.
pub struct MutexRegistry {
    records: Mutex<BTreeMap<String, MutexLeaseRecord>>,
}

impl Default for MutexRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MutexRegistry {
    /// Construct an empty [`MutexRegistry`].
    pub fn new() -> Self {
        Self {
            records: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, MutexLeaseRecord>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Acquire a named cross-session mutex for `holder_id` with duration `ttl_ms`.
    ///
    /// Re-acquiring by the same live `holder_id` renews the lease in place; attempting to acquire
    /// a mutex currently held by another unexpired holder fails with [`DaemonError::MutexConflict`].
    pub fn acquire(
        &self,
        name: &str,
        holder_id: &str,
        ttl_ms: u64,
        now_unix_ms: u64,
    ) -> Result<MutexLeaseRecord, DaemonError> {
        validate_mutex_name(name)?;
        validate_holder_id(holder_id)?;
        if ttl_ms == 0 {
            return Err(DaemonError::InvalidArgument(
                "mutex ttl_ms must be > 0".to_owned(),
            ));
        }
        let expires_at = now_unix_ms.checked_add(ttl_ms).ok_or_else(|| {
            DaemonError::InvalidArgument(format!("mutex ttl_ms {ttl_ms} overflows timestamp"))
        })?;

        let mut guard = self.lock();
        if let Some(existing) = guard.get_mut(name) {
            if existing.is_held_and_valid(now_unix_ms) {
                if existing.holder_id.as_deref() == Some(holder_id) {
                    existing.expires_at_unix_ms = expires_at;
                    return Ok(existing.clone());
                }
                return Err(DaemonError::MutexConflict(format!(
                    "mutex `{name}` is held by {:?} (epoch {}) until {}",
                    existing.holder_id,
                    existing.lease_epoch.as_u64(),
                    existing.expires_at_unix_ms
                )));
            }
            let next_epoch = existing
                .lease_epoch
                .checked_next()
                .map_err(|error| DaemonError::InvalidArgument(error.to_string()))?;
            existing.holder_id = Some(holder_id.to_owned());
            existing.lease_epoch = next_epoch;
            existing.acquired_at_unix_ms = now_unix_ms;
            existing.expires_at_unix_ms = expires_at;
            return Ok(existing.clone());
        }

        // Reclaim expired unreferenced entries before enforcing the hard bound.
        if guard.len() >= MAX_ACTIVE_MUTEXES {
            guard.retain(|_, record| record.is_held_and_valid(now_unix_ms));
            if guard.len() >= MAX_ACTIVE_MUTEXES {
                return Err(DaemonError::InvalidArgument(format!(
                    "active mutex limit ({MAX_ACTIVE_MUTEXES}) reached"
                )));
            }
        }

        let record = MutexLeaseRecord {
            name: name.to_owned(),
            holder_id: Some(holder_id.to_owned()),
            lease_epoch: LeaseEpoch::initial(),
            acquired_at_unix_ms: now_unix_ms,
            expires_at_unix_ms: expires_at,
        };
        guard.insert(name.to_owned(), record.clone());
        Ok(record)
    }

    /// Renew TTL for an active mutex lease matching `(holder_id, lease_epoch)`.
    pub fn renew(
        &self,
        name: &str,
        holder_id: &str,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
        now_unix_ms: u64,
    ) -> Result<MutexLeaseRecord, DaemonError> {
        validate_mutex_name(name)?;
        validate_holder_id(holder_id)?;
        if ttl_ms == 0 {
            return Err(DaemonError::InvalidArgument(
                "mutex ttl_ms must be > 0".to_owned(),
            ));
        }
        let expires_at = now_unix_ms.checked_add(ttl_ms).ok_or_else(|| {
            DaemonError::InvalidArgument(format!("mutex ttl_ms {ttl_ms} overflows timestamp"))
        })?;

        let mut guard = self.lock();
        let record = guard
            .get_mut(name)
            .ok_or_else(|| DaemonError::MutexNotFound(name.to_owned()))?;
        if !record.is_held_and_valid(now_unix_ms)
            || record.holder_id.as_deref() != Some(holder_id)
            || record.lease_epoch != lease_epoch
        {
            return Err(DaemonError::StaleLeaseEpoch(format!(
                "mutex `{name}` holder/epoch mismatch or expired"
            )));
        }
        record.expires_at_unix_ms = expires_at;
        Ok(record.clone())
    }

    /// Release an active mutex lease matching `(holder_id, lease_epoch)`.
    pub fn release(
        &self,
        name: &str,
        holder_id: &str,
        lease_epoch: LeaseEpoch,
        now_unix_ms: u64,
    ) -> Result<(), DaemonError> {
        validate_mutex_name(name)?;
        validate_holder_id(holder_id)?;
        let mut guard = self.lock();
        let record = guard
            .get_mut(name)
            .ok_or_else(|| DaemonError::MutexNotFound(name.to_owned()))?;
        if !record.is_held_and_valid(now_unix_ms)
            || record.holder_id.as_deref() != Some(holder_id)
            || record.lease_epoch != lease_epoch
        {
            return Err(DaemonError::StaleLeaseEpoch(format!(
                "mutex `{name}` release rejected: holder/epoch mismatch or already expired"
            )));
        }
        record.holder_id = None;
        record.expires_at_unix_ms = now_unix_ms;
        Ok(())
    }

    /// Inspect a named mutex record if known.
    pub fn inspect(&self, name: &str) -> Option<MutexLeaseRecord> {
        self.lock().get(name).cloned()
    }

    /// List all currently held unexpired mutex records at `now_unix_ms`.
    pub fn list_active(&self, now_unix_ms: u64) -> Vec<MutexLeaseRecord> {
        self.lock()
            .values()
            .filter(|record| record.is_held_and_valid(now_unix_ms))
            .cloned()
            .collect()
    }
}

fn validate_mutex_name(name: &str) -> Result<(), DaemonError> {
    if name.is_empty() || name.len() > MAX_MUTEX_NAME_LEN {
        return Err(DaemonError::InvalidArgument(format!(
            "mutex name must be 1..={MAX_MUTEX_NAME_LEN} bytes"
        )));
    }
    if !name.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
    }) {
        return Err(DaemonError::InvalidArgument(format!(
            "mutex name `{name}` contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_holder_id(holder_id: &str) -> Result<(), DaemonError> {
    if holder_id.trim().is_empty() || holder_id.len() > MAX_MUTEX_NAME_LEN {
        return Err(DaemonError::InvalidArgument(format!(
            "mutex holder_id must be 1..={MAX_MUTEX_NAME_LEN} non-blank bytes"
        )));
    }
    if holder_id.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(DaemonError::InvalidArgument(
            "mutex holder_id must not contain ASCII control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Compact metadata record indexed per session by [`TranscriptBroker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptIndexEntry {
    pub session_id: SessionId,
    pub workspace_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub message_count: u64,
    pub updated_at_unix_ms: u64,
    pub digest_hex: String,
}

/// Daemon-hosted cross-session transcript metadata index (optionally persisted via
/// [`DaemonStateStore`]).
pub struct TranscriptBroker {
    entries: Mutex<BTreeMap<SessionId, TranscriptIndexEntry>>,
    state_store: Option<Arc<DaemonStateStore>>,
}

impl Default for TranscriptBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl TranscriptBroker {
    /// Construct an ephemeral in-memory [`TranscriptBroker`].
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            state_store: None,
        }
    }

    /// Construct a durable [`TranscriptBroker`] backed by `state_store`, hydrating existing rows.
    pub fn with_state_store(state_store: Arc<DaemonStateStore>) -> Result<Self, DaemonError> {
        let loaded = state_store.load_all_transcripts()?;
        let mut entries = BTreeMap::new();
        for entry in loaded {
            entries.insert(entry.session_id, entry);
        }
        Ok(Self {
            entries: Mutex::new(entries),
            state_store: Some(state_store),
        })
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<SessionId, TranscriptIndexEntry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Insert or update a session's metadata entry in the transcript index.
    pub fn upsert(&self, entry: TranscriptIndexEntry) -> Result<(), DaemonError> {
        if entry.session_id.as_u64() == 0 {
            return Err(DaemonError::InvalidArgument(
                "transcript session_id must be >= 1".to_owned(),
            ));
        }
        if entry.workspace_root.trim().is_empty() {
            return Err(DaemonError::InvalidArgument(
                "transcript workspace_root must not be empty".to_owned(),
            ));
        }
        if entry.digest_hex.len() != 64
            || !entry
                .digest_hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(DaemonError::InvalidArgument(
                "transcript digest_hex must be 64 lowercase hex characters".to_owned(),
            ));
        }
        if let Some(store) = &self.state_store {
            store.upsert_transcript_entry(&entry)?;
        }
        self.lock().insert(entry.session_id, entry);
        Ok(())
    }

    /// Look up one session's indexed transcript metadata.
    pub fn get(&self, session_id: SessionId) -> Option<TranscriptIndexEntry> {
        self.lock().get(&session_id).cloned()
    }

    /// Remove a session from the metadata index.
    pub fn remove(&self, session_id: SessionId) -> Result<bool, DaemonError> {
        if let Some(store) = &self.state_store {
            let _removed = store.remove_transcript_entry(session_id)?;
        }
        Ok(self.lock().remove(&session_id).is_some())
    }

    /// List indexed sessions (optionally filtered to `workspace_root`), ordered newest-first,
    /// bounded by [`MAX_TRANSCRIPT_LIST_LIMIT`].
    pub fn list(&self, workspace_root: Option<&str>, limit: usize) -> Vec<TranscriptIndexEntry> {
        let cap = limit.min(MAX_TRANSCRIPT_LIST_LIMIT);
        let mut items: Vec<TranscriptIndexEntry> = self
            .lock()
            .values()
            .filter(|entry| workspace_root.is_none_or(|root| entry.workspace_root == root))
            .cloned()
            .collect();
        items.sort_by(|left, right| {
            right
                .updated_at_unix_ms
                .cmp(&left.updated_at_unix_ms)
                .then_with(|| left.session_id.cmp(&right.session_id))
        });
        items.truncate(cap);
        items
    }

    /// Relocate indexed `workspace_root` prefixes from `old_root` to `new_root`.
    pub fn relocate_workspace(&self, old_root: &str, new_root: &str) -> Result<usize, DaemonError> {
        if old_root.trim().is_empty() || new_root.trim().is_empty() {
            return Err(DaemonError::InvalidArgument(
                "workspace roots must not be empty".to_owned(),
            ));
        }
        let mut updated_entries = Vec::new();
        {
            let mut guard = self.lock();
            for entry in guard.values_mut() {
                if entry.workspace_root == old_root {
                    new_root.clone_into(&mut entry.workspace_root);
                    updated_entries.push(entry.clone());
                } else if let Some(suffix) = entry
                    .workspace_root
                    .strip_prefix(old_root)
                    .filter(|rest| rest.starts_with('/') || rest.starts_with('\\'))
                {
                    entry.workspace_root = format!("{new_root}{suffix}");
                    updated_entries.push(entry.clone());
                }
            }
        }
        if let Some(store) = &self.state_store {
            for entry in &updated_entries {
                store.upsert_transcript_entry(entry)?;
            }
        }
        Ok(updated_entries.len())
    }
}
