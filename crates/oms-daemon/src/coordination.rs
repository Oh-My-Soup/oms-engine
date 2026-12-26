//! In-daemon cross-session named mutex registry (`MutexRegistry`) and workspace transcript
//! metadata index (`TranscriptBroker`).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use oms_contracts::{ContentDigest, LeaseEpoch, SessionId};
use serde::{Deserialize, Serialize};

use crate::{error::DaemonError, state_store::DaemonStateStore};

/// Hard maximum byte length of a named mutex identifier (`CS-37`).
pub const MAX_MUTEX_NAME_LEN: usize = 128;

/// Hard maximum number of concurrent named mutex records tracked in-daemon (`CS-37`).
pub const MAX_ACTIVE_MUTEXES: usize = 4_096;

/// Hard maximum number of entries tracked in [`TranscriptBroker`] (`CS-37`).
pub const MAX_TRANSCRIPT_ENTRIES: usize = 10_000;

/// Hard maximum byte length of a transcript `workspace_root` (`CS-37`).
pub const MAX_TRANSCRIPT_WORKSPACE_ROOT_BYTES: usize = 4_096;

/// Hard maximum byte length of a transcript `title` (`CS-37`).
pub const MAX_TRANSCRIPT_TITLE_BYTES: usize = 512;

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

struct MutexRegistryInner {
    records: BTreeMap<String, MutexLeaseRecord>,
    high_water_epoch: u64,
}

/// Safe in-daemon named cross-session lock registry with TTL expiry, durable persistence, and
/// strictly monotonic lease epochs (never regressing across eviction or restart).
pub struct MutexRegistry {
    inner: Mutex<MutexRegistryInner>,
    state_store: Option<Arc<DaemonStateStore>>,
}

impl Default for MutexRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MutexRegistry {
    /// Construct an ephemeral in-memory [`MutexRegistry`].
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MutexRegistryInner {
                records: BTreeMap::new(),
                high_water_epoch: 0,
            }),
            state_store: None,
        }
    }

    /// Construct a durable [`MutexRegistry`] backed by `state_store`, hydrating all persisted
    /// mutex records and the monotonic high-water epoch.
    pub fn with_state_store(state_store: Arc<DaemonStateStore>) -> Result<Self, DaemonError> {
        let loaded = state_store.load_all_mutexes()?;
        let persisted_hw = state_store.load_high_water_mutex_epoch()?;
        let mut records = BTreeMap::new();
        let mut high_water_epoch = persisted_hw.map_or(0, LeaseEpoch::as_u64);
        for record in loaded {
            high_water_epoch = high_water_epoch.max(record.lease_epoch.as_u64());
            records.insert(record.name.clone(), record);
        }
        Ok(Self {
            inner: Mutex::new(MutexRegistryInner {
                records,
                high_water_epoch,
            }),
            state_store: Some(state_store),
        })
    }

    fn lock(&self) -> MutexGuard<'_, MutexRegistryInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Acquire a named cross-session mutex for `holder_id` with duration `ttl_ms`.
    ///
    /// Re-acquiring by the same live `holder_id` renews the lease in place; attempting to acquire
    /// a mutex currently held by another unexpired holder fails with [`DaemonError::MutexConflict`].
    /// Epochs strictly advance via `high_water_epoch` and never regress even after eviction.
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
        if let Some(existing) = guard.records.get(name) {
            let updated = if existing.is_held_and_valid(now_unix_ms) {
                if existing.holder_id.as_deref() == Some(holder_id) {
                    let mut next = existing.clone();
                    next.expires_at_unix_ms = expires_at;
                    next
                } else {
                    return Err(DaemonError::MutexConflict(format!(
                        "mutex `{name}` is held by {:?} (epoch {}) until {}",
                        existing.holder_id,
                        existing.lease_epoch.as_u64(),
                        existing.expires_at_unix_ms
                    )));
                }
            } else {
                let base_epoch = guard.high_water_epoch.max(existing.lease_epoch.as_u64());
                let next_epoch = LeaseEpoch::new(base_epoch)
                    .checked_next()
                    .map_err(|error| DaemonError::InvalidArgument(error.to_string()))?;
                let mut next = existing.clone();
                next.holder_id = Some(holder_id.to_owned());
                next.lease_epoch = next_epoch;
                next.acquired_at_unix_ms = now_unix_ms;
                next.expires_at_unix_ms = expires_at;
                next
            };

            let prior_epoch = existing.lease_epoch;
            let next_hw = guard.high_water_epoch.max(updated.lease_epoch.as_u64());
            if let Some(store) = &self.state_store {
                store.save_mutex_cas(&updated, Some(prior_epoch), next_hw)?;
            }
            guard.high_water_epoch = next_hw;
            guard.records.insert(name.to_owned(), updated.clone());
            return Ok(updated);
        }

        // Reclaim expired unreferenced entries while strictly preserving `high_water_epoch`.
        if guard.records.len() >= MAX_ACTIVE_MUTEXES {
            let mut expired_names = Vec::new();
            let mut max_evicted = guard.high_water_epoch;
            for (entry_name, record) in &guard.records {
                if !record.is_held_and_valid(now_unix_ms) {
                    expired_names.push(entry_name.clone());
                    max_evicted = max_evicted.max(record.lease_epoch.as_u64());
                }
            }
            if !expired_names.is_empty() {
                if let Some(store) = &self.state_store {
                    store.evict_expired_mutexes(&expired_names, max_evicted)?;
                }
                guard.high_water_epoch = max_evicted;
                for expired in &expired_names {
                    guard.records.remove(expired);
                }
            }
            if guard.records.len() >= MAX_ACTIVE_MUTEXES {
                return Err(DaemonError::InvalidArgument(format!(
                    "active mutex limit ({MAX_ACTIVE_MUTEXES}) reached"
                )));
            }
        }

        let next_epoch = if guard.high_water_epoch == 0 {
            LeaseEpoch::initial()
        } else {
            LeaseEpoch::new(guard.high_water_epoch)
                .checked_next()
                .map_err(|error| DaemonError::InvalidArgument(error.to_string()))?
        };
        let record = MutexLeaseRecord {
            name: name.to_owned(),
            holder_id: Some(holder_id.to_owned()),
            lease_epoch: next_epoch,
            acquired_at_unix_ms: now_unix_ms,
            expires_at_unix_ms: expires_at,
        };
        let next_hw = guard.high_water_epoch.max(next_epoch.as_u64());
        if let Some(store) = &self.state_store {
            store.save_mutex_cas(&record, None, next_hw)?;
        }
        guard.high_water_epoch = next_hw;
        guard.records.insert(name.to_owned(), record.clone());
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
        let existing = guard
            .records
            .get(name)
            .ok_or_else(|| DaemonError::MutexNotFound(name.to_owned()))?;
        if !existing.is_held_and_valid(now_unix_ms)
            || existing.holder_id.as_deref() != Some(holder_id)
            || existing.lease_epoch != lease_epoch
        {
            return Err(DaemonError::StaleLeaseEpoch(format!(
                "mutex `{name}` holder/epoch mismatch or expired"
            )));
        }
        let prior_epoch = existing.lease_epoch;
        let mut updated = existing.clone();
        updated.expires_at_unix_ms = expires_at;
        let hw = guard.high_water_epoch.max(updated.lease_epoch.as_u64());
        if let Some(store) = &self.state_store {
            store.save_mutex_cas(&updated, Some(prior_epoch), hw)?;
        }
        guard.high_water_epoch = hw;
        guard.records.insert(name.to_owned(), updated.clone());
        Ok(updated)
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
        let existing = guard
            .records
            .get(name)
            .ok_or_else(|| DaemonError::MutexNotFound(name.to_owned()))?;
        if !existing.is_held_and_valid(now_unix_ms)
            || existing.holder_id.as_deref() != Some(holder_id)
            || existing.lease_epoch != lease_epoch
        {
            return Err(DaemonError::StaleLeaseEpoch(format!(
                "mutex `{name}` release rejected: holder/epoch mismatch or already expired"
            )));
        }
        let prior_epoch = existing.lease_epoch;
        let mut updated = existing.clone();
        updated.holder_id = None;
        updated.expires_at_unix_ms = now_unix_ms;
        let hw = guard.high_water_epoch.max(updated.lease_epoch.as_u64());
        if let Some(store) = &self.state_store {
            store.save_mutex_cas(&updated, Some(prior_epoch), hw)?;
        }
        guard.high_water_epoch = hw;
        guard.records.insert(name.to_owned(), updated);
        Ok(())
    }

    /// Inspect a named mutex record if known.
    pub fn inspect(&self, name: &str) -> Option<MutexLeaseRecord> {
        self.lock().records.get(name).cloned()
    }

    /// Count currently held unexpired mutex leases at `now_unix_ms`.
    pub fn active_count(&self, now_unix_ms: u64) -> usize {
        self.lock()
            .records
            .values()
            .filter(|record| record.is_held_and_valid(now_unix_ms))
            .count()
    }

    /// List all currently held unexpired mutex records at `now_unix_ms`.
    pub fn list_active(&self, now_unix_ms: u64) -> Vec<MutexLeaseRecord> {
        self.lock()
            .records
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

fn validate_workspace_root(root: &str, field: &str) -> Result<(), DaemonError> {
    if root.trim().is_empty() || root.len() > MAX_TRANSCRIPT_WORKSPACE_ROOT_BYTES {
        return Err(DaemonError::InvalidArgument(format!(
            "{field} must be 1..={MAX_TRANSCRIPT_WORKSPACE_ROOT_BYTES} non-blank bytes"
        )));
    }
    if root.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(DaemonError::InvalidArgument(format!(
            "{field} must not contain ASCII control characters"
        )));
    }
    Ok(())
}

fn validate_transcript_entry(entry: &TranscriptIndexEntry) -> Result<(), DaemonError> {
    if entry.session_id.as_u64() == 0 {
        return Err(DaemonError::InvalidArgument(
            "transcript session_id must be >= 1".to_owned(),
        ));
    }
    validate_workspace_root(&entry.workspace_root, "transcript workspace_root")?;
    if let Some(title) = &entry.title {
        if title.len() > MAX_TRANSCRIPT_TITLE_BYTES {
            return Err(DaemonError::InvalidArgument(format!(
                "transcript title exceeds {MAX_TRANSCRIPT_TITLE_BYTES} bytes"
            )));
        }
        if title.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
            return Err(DaemonError::InvalidArgument(
                "transcript title must not contain ASCII control characters".to_owned(),
            ));
        }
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
    pub digest: ContentDigest,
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
        if loaded.len() > MAX_TRANSCRIPT_ENTRIES {
            return Err(DaemonError::StorageError(format!(
                "persisted transcript_index row count ({}) exceeds MAX_TRANSCRIPT_ENTRIES ({MAX_TRANSCRIPT_ENTRIES})",
                loaded.len()
            )));
        }
        let mut entries = BTreeMap::new();
        for entry in loaded {
            validate_transcript_entry(&entry).map_err(|error| {
                DaemonError::StorageError(format!("corrupt persisted transcript entry: {error}"))
            })?;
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
    ///
    /// Serializes memory and SQLite writes under `self.lock()` so concurrent updates cannot
    /// diverge between disk and memory.
    pub fn upsert(&self, entry: TranscriptIndexEntry) -> Result<(), DaemonError> {
        validate_transcript_entry(&entry)?;
        let mut guard = self.lock();
        if !guard.contains_key(&entry.session_id) && guard.len() >= MAX_TRANSCRIPT_ENTRIES {
            return Err(DaemonError::InvalidArgument(format!(
                "transcript index limit ({MAX_TRANSCRIPT_ENTRIES}) reached"
            )));
        }
        if let Some(store) = &self.state_store {
            store.upsert_transcript_entry(&entry)?;
        }
        guard.insert(entry.session_id, entry);
        Ok(())
    }

    /// Look up one session's indexed transcript metadata.
    pub fn get(&self, session_id: SessionId) -> Option<TranscriptIndexEntry> {
        self.lock().get(&session_id).cloned()
    }

    /// Remove a session from the metadata index atomically with SQLite.
    pub fn remove(&self, session_id: SessionId) -> Result<bool, DaemonError> {
        let mut guard = self.lock();
        if let Some(store) = &self.state_store {
            let _removed = store.remove_transcript_entry(session_id)?;
        }
        Ok(guard.remove(&session_id).is_some())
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

    /// Atomically relocate indexed `workspace_root` prefixes from `old_root` to `new_root`
    /// across both SQLite (in a single transaction) and in-memory state.
    pub fn relocate_workspace(&self, old_root: &str, new_root: &str) -> Result<usize, DaemonError> {
        validate_workspace_root(old_root, "old_root")?;
        validate_workspace_root(new_root, "new_root")?;

        let mut guard = self.lock();
        let mut updated_entries = Vec::new();
        for entry in guard.values() {
            let relocated = if entry.workspace_root == old_root {
                Some(new_root.to_owned())
            } else {
                entry
                    .workspace_root
                    .strip_prefix(old_root)
                    .filter(|rest| rest.starts_with('/') || rest.starts_with('\\'))
                    .map(|suffix| format!("{new_root}{suffix}"))
            };
            if let Some(new_workspace) = relocated {
                validate_workspace_root(&new_workspace, "relocated workspace_root")?;
                let mut next = entry.clone();
                next.workspace_root = new_workspace;
                updated_entries.push(next);
            }
        }

        if let Some(store) = &self.state_store {
            if !updated_entries.is_empty() {
                store.relocate_transcript_workspaces(&updated_entries)?;
            }
        }
        for updated in &updated_entries {
            guard.insert(updated.session_id, updated.clone());
        }
        Ok(updated_entries.len())
    }
}
