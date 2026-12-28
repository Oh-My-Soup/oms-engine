//! Machine-wide exclusive session lease coordinator (`SessionLeaseService`, RFC-0001 R14).
//!
//! Enforces:
//! - Optional `data_dir` scoping via [`SessionLeaseKey`] so independent profiles starting at
//!   `SessionId(1)` never collide while legacy unscoped callers (`session:<id>`) stay compatible
//! - Strictly monotonic `LeaseEpoch` via checked non-wrapping `checked_next()`
//! - Exclusive holder identity `(engine_id, pid, started_at_unix_ms)`
//! - TTL heartbeat & expiry
//! - Explicit lease takeover bumping `LeaseEpoch` (fencing out prior writers!)
//! - Two-phase session move `MoveState::{Active, Frozen}` blocking mutations AND daemon self-upgrade
//! - Verification against `oms_kernel::LeaseState` and `oms_kernel::check_fenced_cas`!

mod probe;

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use oms_contracts::{ContentDigest, EngineId, LeaseEpoch, SessionId};
use oms_kernel::{
    FencedWriteGuard, LeaseEpoch as KernelLeaseEpoch, LeaseState as KernelLeaseState,
    MoveState as KernelMoveState, Revision as KernelRevision, WriterId as KernelWriterId,
    check_fenced_cas,
};
use oms_security_runtime::project_scope::canonicalize_project_root;
use serde::{Deserialize, Deserializer, Serialize};

pub use self::probe::SessionLeaseProbeReport;
use crate::{error::DaemonError, state_store::DaemonStateStore};

/// Maximum permitted UTF-8 byte length of a normalized lease `data_dir` scope key.
pub const MAX_LEASE_DATA_DIR_BYTES: usize = 4096;

/// Canonicalize a profile `data_dir` string used to scope daemon session leases.
///
/// Rejects empty/whitespace strings, embedded NUL bytes, and values exceeding
/// [`MAX_LEASE_DATA_DIR_BYTES`], and normalizes trailing separators, `.`/`..` segments, and
/// existing symlinks consistently across Linux, macOS, and Windows.
pub fn normalize_lease_data_dir(raw: &str) -> Result<String, DaemonError> {
    if raw.len() > MAX_LEASE_DATA_DIR_BYTES {
        return Err(DaemonError::InvalidArgument(format!(
            "lease data_dir exceeds {MAX_LEASE_DATA_DIR_BYTES} bytes"
        )));
    }
    let normalized = canonicalize_project_root(raw).map_err(|error| {
        DaemonError::InvalidArgument(format!("invalid lease data_dir: {error}"))
    })?;
    if normalized.len() > MAX_LEASE_DATA_DIR_BYTES {
        return Err(DaemonError::InvalidArgument(format!(
            "normalized lease data_dir exceeds {MAX_LEASE_DATA_DIR_BYTES} bytes"
        )));
    }
    Ok(normalized)
}

/// Validate a `data_dir` value loaded from or written directly to durable storage without
/// requiring filesystem resolution.
pub(crate) fn validate_stored_lease_data_dir(raw: &str) -> Result<(), DaemonError> {
    if raw.trim().is_empty() {
        return Err(DaemonError::StorageError(
            "corrupt empty data_dir in session_leases".to_owned(),
        ));
    }
    if raw.bytes().any(|byte| byte == 0) {
        return Err(DaemonError::StorageError(
            "corrupt NUL byte in session_leases data_dir".to_owned(),
        ));
    }
    if raw.len() > MAX_LEASE_DATA_DIR_BYTES {
        return Err(DaemonError::StorageError(format!(
            "corrupt session_leases data_dir exceeding {MAX_LEASE_DATA_DIR_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Canonical identity of a session lease: `(optional normalized data_dir, session_id)`.
///
/// Legacy callers omitting `data_dir` use the unscoped namespace (`session:<id>`). Callers
/// supplying a `data_dir` scope leases by `(normalized_data_dir, session_id)` so separate
/// profiles starting at `SessionId(1)` hold independent non-colliding leases while concurrent
/// writers targeting the same `(data_dir, session_id)` fence each other strictly.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SessionLeaseKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data_dir: Option<String>,
    session_id: SessionId,
}

#[derive(Deserialize)]
struct RawSessionLeaseKey {
    #[serde(default)]
    data_dir: Option<String>,
    session_id: SessionId,
}

impl<'de> Deserialize<'de> for SessionLeaseKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawSessionLeaseKey::deserialize(deserializer)?;
        Self::from_parts(raw.data_dir.as_deref(), raw.session_id).map_err(serde::de::Error::custom)
    }
}

impl SessionLeaseKey {
    /// Construct a legacy unscoped lease key (`session:<id>`).
    pub const fn unscoped(session_id: SessionId) -> Self {
        Self {
            data_dir: None,
            session_id,
        }
    }

    /// Construct a `data_dir`-scoped lease key from a filesystem path and `session_id`.
    pub fn for_dir(data_dir: impl AsRef<Path>, session_id: SessionId) -> Result<Self, DaemonError> {
        let raw = data_dir.as_ref().to_str().ok_or_else(|| {
            DaemonError::InvalidArgument("lease data_dir path is not valid UTF-8".to_owned())
        })?;
        Self::from_parts(Some(raw), session_id)
    }

    /// Construct a lease key from an optional raw `data_dir` string and `session_id`.
    pub fn from_parts(data_dir: Option<&str>, session_id: SessionId) -> Result<Self, DaemonError> {
        let normalized = data_dir.map(normalize_lease_data_dir).transpose()?;
        Ok(Self {
            data_dir: normalized,
            session_id,
        })
    }

    /// Reconstruct a lease key from a persisted SQLite record without re-hitting the filesystem.
    pub(crate) fn from_persisted(
        data_dir: Option<String>,
        session_id: SessionId,
    ) -> Result<Self, DaemonError> {
        if let Some(dir) = &data_dir {
            validate_stored_lease_data_dir(dir)?;
        }
        Ok(Self {
            data_dir,
            session_id,
        })
    }

    /// Session identifier targeted by this lease key.
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Normalized `data_dir` scope, or `None` for a legacy unscoped key.
    pub fn data_dir(&self) -> Option<&str> {
        self.data_dir.as_deref()
    }

    /// Canonical wire/storage lease key string (`session:<id>` or
    /// `data_dir:<sha256_hex>:session:<id>`).
    pub fn lease_key(&self) -> String {
        match &self.data_dir {
            None => format!("session:{}", self.session_id.as_u64()),
            Some(dir) => format!(
                "data_dir:{}:session:{}",
                ContentDigest::sha256_of(dir.as_bytes()).as_hex(),
                self.session_id.as_u64()
            ),
        }
    }
}

/// Identity of the engine process currently holding a session lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseHolder {
    pub engine_id: EngineId,
    pub pid: u32,
    pub started_at_unix_ms: u64,
}

/// Two-phase move protocol state for a session lease (RFC-0001 §4.4 Slot 4, R14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveState {
    /// Normal active session; mutations permitted under valid lease and fencing epoch.
    Active,
    /// Two-phase move frozen; blocks ALL mutations, lease transitions, and daemon self-upgrade!
    Frozen,
}

impl MoveState {
    /// Project daemon [`MoveState`] into the Verus-verified [`oms_kernel::MoveState`].
    const fn to_kernel_move_state(self) -> KernelMoveState {
        match self {
            Self::Active => KernelMoveState::Active,
            Self::Frozen => KernelMoveState::PreparingMove,
        }
    }
}

/// Authoritative lease record tracked per [`SessionLeaseKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLeaseRecord {
    pub lease_key: String,
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<LeaseHolder>,
    pub lease_epoch: LeaseEpoch,
    pub expires_at_unix_ms: u64,
    pub move_state: MoveState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_tx_id: Option<String>,
}

impl SessionLeaseRecord {
    /// Returns `true` if a holder currently holds an unexpired lease at `now_unix_ms`.
    pub fn is_held_and_valid(&self, now_unix_ms: u64) -> bool {
        self.holder.is_some() && now_unix_ms < self.expires_at_unix_ms
    }

    /// Returns `true` if this lease is explicitly scoped to `normalized_data_dir`.
    pub fn matches_data_dir(&self, normalized_data_dir: &str) -> bool {
        self.data_dir.as_deref() == Some(normalized_data_dir)
    }

    /// Returns `true` if this lease applies to `normalized_data_dir`, including legacy unscoped
    /// records (`data_dir == None`) which are treated conservatively as matching any directory.
    pub fn applies_to_data_dir(&self, normalized_data_dir: &str) -> bool {
        self.data_dir
            .as_deref()
            .is_none_or(|dir| dir == normalized_data_dir)
    }

    /// Project this lease record into the Verus-verified [`oms_kernel::LeaseState`].
    fn to_kernel_lease_state(&self, now_unix_ms: u64) -> KernelLeaseState {
        let holder_id = self.holder.as_ref().map_or(KernelWriterId(0), |holder| {
            KernelWriterId(holder.engine_id.as_u64())
        });
        KernelLeaseState {
            holder: holder_id,
            epoch: KernelLeaseEpoch(self.lease_epoch.as_u64()),
            is_valid: self.is_held_and_valid(now_unix_ms),
        }
    }
}

/// Machine-wide exclusive session lease coordinator (optionally persisted via [`DaemonStateStore`]).
pub struct SessionLeaseService {
    leases: Mutex<BTreeMap<SessionLeaseKey, SessionLeaseRecord>>,
    first_epoch: LeaseEpoch,
    state_store: Option<Arc<DaemonStateStore>>,
}

impl Default for SessionLeaseService {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionLeaseService {
    /// Create an empty [`SessionLeaseService`].
    pub fn new() -> Self {
        Self::with_first_epoch(LeaseEpoch::initial())
    }

    /// Create an empty [`SessionLeaseService`] whose sessions start at `first_epoch`.
    ///
    /// The service forgets its epochs when the daemon ends. A daemon that replaces another one
    /// must start above them, or a writer from before could hold the epoch of a new lease.
    pub fn with_first_epoch(first_epoch: LeaseEpoch) -> Self {
        Self {
            leases: Mutex::new(BTreeMap::new()),
            first_epoch,
            state_store: None,
        }
    }

    /// Create a durable [`SessionLeaseService`] backed by `state_store`.
    ///
    /// Hydrates all previously persisted [`SessionLeaseRecord`]s (preserving live holders, epochs,
    /// and `MoveState::Frozen` barriers across daemon restarts) and advances `first_epoch` strictly
    /// above any previously persisted epoch.
    pub fn with_state_store(
        state_store: Arc<DaemonStateStore>,
        min_first_epoch: LeaseEpoch,
    ) -> Result<Self, DaemonError> {
        let persisted = state_store.load_all_leases()?;
        let high_water = state_store.load_high_water_epoch()?;
        let mut leases = BTreeMap::new();
        let mut max_seen = high_water.map_or(0, LeaseEpoch::as_u64);
        for record in persisted {
            max_seen = max_seen.max(record.lease_epoch.as_u64());
            let key = SessionLeaseKey::from_persisted(record.data_dir.clone(), record.session_id)?;
            leases.insert(key, record);
        }
        let first_epoch = if max_seen == 0 {
            min_first_epoch
        } else {
            let next_after_max = LeaseEpoch::new(max_seen)
                .checked_next()
                .map_err(|error| DaemonError::StorageError(error.to_string()))?;
            if min_first_epoch.as_u64() > next_after_max.as_u64() {
                min_first_epoch
            } else {
                next_after_max
            }
        };
        Ok(Self {
            leases: Mutex::new(leases),
            first_epoch,
            state_store: Some(state_store),
        })
    }

    fn persist_if_backed(
        &self,
        record: &SessionLeaseRecord,
        expected_prior_epoch: Option<LeaseEpoch>,
    ) -> Result<(), DaemonError> {
        if let Some(store) = &self.state_store {
            store.save_lease_cas(record, expected_prior_epoch)?;
        }
        Ok(())
    }

    /// Every change below completes all of its checks before it writes, so a panic in another
    /// thread leaves valid records behind.
    fn lock(&self) -> MutexGuard<'_, BTreeMap<SessionLeaseKey, SessionLeaseRecord>> {
        self.leases.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Claim an exclusive lease on legacy unscoped `session:<id>` for `holder` with duration
    /// `ttl_ms`.
    pub fn claim(
        &self,
        session_id: SessionId,
        holder: LeaseHolder,
        ttl_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        self.claim_for_key(
            &SessionLeaseKey::unscoped(session_id),
            holder,
            ttl_ms,
            now_unix_ms,
        )
    }

    /// Claim an exclusive lease on `key` (`(data_dir, session_id)`) for `holder` with duration
    /// `ttl_ms`.
    ///
    /// - Blocks if `MoveState::Frozen`.
    /// - Blocks with [`DaemonError::LeaseConflict`] if another live holder owns an unexpired lease.
    /// - Advances `LeaseEpoch` strictly monotonically via `checked_next()` whenever ownership
    ///   begins after release or expiry.
    pub fn claim_for_key(
        &self,
        key: &SessionLeaseKey,
        holder: LeaseHolder,
        ttl_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        if ttl_ms == 0 {
            return Err(DaemonError::InvalidArgument(
                "lease ttl_ms must be > 0".to_owned(),
            ));
        }

        let mut guard = self.lock();
        let expires_at = expiry(now_unix_ms, ttl_ms)?;

        if let Some(rec) = guard.get(key) {
            if rec.move_state == MoveState::Frozen {
                return Err(DaemonError::SessionFrozen(format!(
                    "{} is frozen under tx {:?}",
                    rec.lease_key, rec.freeze_tx_id
                )));
            }
            let prior_epoch = rec.lease_epoch;
            let updated = if rec.is_held_and_valid(now_unix_ms) {
                if rec.holder.as_ref() == Some(&holder) {
                    let mut next = rec.clone();
                    next.expires_at_unix_ms = expires_at;
                    next
                } else {
                    return Err(DaemonError::LeaseConflict(format!(
                        "{} already held by {:?} (epoch {}) until {}",
                        rec.lease_key,
                        rec.holder,
                        rec.lease_epoch.as_u64(),
                        rec.expires_at_unix_ms
                    )));
                }
            } else {
                // Unheld or expired -> strictly increment LeaseEpoch via checked_next()!
                let next_epoch = rec
                    .lease_epoch
                    .checked_next()
                    .map_err(|error| DaemonError::InvalidArgument(error.to_string()))?;
                let mut next = rec.clone();
                next.lease_epoch = next_epoch;
                next.holder = Some(holder);
                next.expires_at_unix_ms = expires_at;
                next
            };
            self.persist_if_backed(&updated, Some(prior_epoch))?;
            guard.insert(key.clone(), updated.clone());
            Ok(updated)
        } else {
            let rec = SessionLeaseRecord {
                lease_key: key.lease_key(),
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
                holder: Some(holder),
                lease_epoch: self.first_epoch,
                expires_at_unix_ms: expires_at,
                move_state: MoveState::Active,
                freeze_tx_id: None,
            };
            self.persist_if_backed(&rec, None)?;
            guard.insert(key.clone(), rec.clone());
            Ok(rec)
        }
    }

    /// Renew the legacy unscoped lease of `engine_id` at the exact current `LeaseEpoch`.
    pub fn heartbeat(
        &self,
        session_id: SessionId,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        self.heartbeat_for_key(
            &SessionLeaseKey::unscoped(session_id),
            engine_id,
            lease_epoch,
            ttl_ms,
            now_unix_ms,
        )
    }

    /// Renew the scoped lease `key` of `engine_id` at the exact current `LeaseEpoch`.
    ///
    /// A lease that ran out, for example while the computer slept, can still be renewed as long as
    /// nobody has claimed the session since, because a new claim always raises the epoch.
    pub fn heartbeat_for_key(
        &self,
        key: &SessionLeaseKey,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        ttl_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        if ttl_ms == 0 {
            return Err(DaemonError::InvalidArgument(
                "heartbeat ttl_ms must be > 0".to_owned(),
            ));
        }

        let mut guard = self.lock();
        let rec = guard
            .get_mut(key)
            .ok_or_else(|| DaemonError::LeaseNotFound(key.lease_key()))?;

        if rec.move_state == MoveState::Frozen {
            return Err(DaemonError::SessionFrozen(format!(
                "{} is frozen under tx {:?}",
                rec.lease_key, rec.freeze_tx_id
            )));
        }
        let holder_matches = rec
            .holder
            .as_ref()
            .is_some_and(|holder| holder.engine_id == engine_id);
        if !holder_matches || rec.lease_epoch != lease_epoch {
            return Err(DaemonError::StaleLeaseEpoch(format!(
                "{} was released or has another holder/epoch (expected epoch {}, got {})",
                rec.lease_key,
                rec.lease_epoch.as_u64(),
                lease_epoch.as_u64()
            )));
        }

        let prior_epoch = rec.lease_epoch;
        let mut updated = rec.clone();
        updated.expires_at_unix_ms = expiry(now_unix_ms, ttl_ms)?;
        self.persist_if_backed(&updated, Some(prior_epoch))?;
        guard.insert(key.clone(), updated.clone());
        Ok(updated)
    }

    /// Release an active legacy unscoped lease (preserving high-water `LeaseEpoch`).
    pub fn release(
        &self,
        session_id: SessionId,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        now_unix_ms: u64,
    ) -> Result<(), DaemonError> {
        self.release_for_key(
            &SessionLeaseKey::unscoped(session_id),
            engine_id,
            lease_epoch,
            now_unix_ms,
        )
    }

    /// Release an active scoped lease `key` (preserving high-water `LeaseEpoch` so the next claim
    /// strictly increments).
    pub fn release_for_key(
        &self,
        key: &SessionLeaseKey,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        now_unix_ms: u64,
    ) -> Result<(), DaemonError> {
        let mut guard = self.lock();
        let rec = guard
            .get_mut(key)
            .ok_or_else(|| DaemonError::LeaseNotFound(key.lease_key()))?;

        if rec.move_state == MoveState::Frozen {
            return Err(DaemonError::SessionFrozen(format!(
                "{} cannot be released while frozen",
                rec.lease_key
            )));
        }
        let holder_matches = rec
            .holder
            .as_ref()
            .is_some_and(|holder| holder.engine_id == engine_id);
        if !holder_matches || rec.lease_epoch != lease_epoch || !rec.is_held_and_valid(now_unix_ms)
        {
            return Err(DaemonError::StaleLeaseEpoch(format!(
                "{} release rejected: holder/epoch mismatch or already expired",
                rec.lease_key
            )));
        }

        let prior_epoch = rec.lease_epoch;
        let mut updated = rec.clone();
        updated.holder = None;
        updated.expires_at_unix_ms = now_unix_ms;
        self.persist_if_backed(&updated, Some(prior_epoch))?;
        guard.insert(key.clone(), updated);
        Ok(())
    }

    /// Explicit lease takeover on legacy unscoped `session:<id>`.
    pub fn takeover(
        &self,
        session_id: SessionId,
        new_holder: LeaseHolder,
        ttl_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        self.takeover_for_key(
            &SessionLeaseKey::unscoped(session_id),
            new_holder,
            ttl_ms,
            now_unix_ms,
        )
    }

    /// Explicit lease takeover on `key`: preempts any active holder and strictly increments
    /// `LeaseEpoch` via `checked_next()`, fencing out the displaced writer immediately!
    ///
    /// Blocked while `MoveState::Frozen`.
    pub fn takeover_for_key(
        &self,
        key: &SessionLeaseKey,
        new_holder: LeaseHolder,
        ttl_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SessionLeaseRecord, DaemonError> {
        if ttl_ms == 0 {
            return Err(DaemonError::InvalidArgument(
                "takeover ttl_ms must be > 0".to_owned(),
            ));
        }

        let mut guard = self.lock();
        let expires_at = expiry(now_unix_ms, ttl_ms)?;

        if let Some(rec) = guard.get(key) {
            if rec.move_state == MoveState::Frozen {
                return Err(DaemonError::SessionFrozen(format!(
                    "{} takeover blocked while frozen under tx {:?}",
                    rec.lease_key, rec.freeze_tx_id
                )));
            }
            let prior_epoch = rec.lease_epoch;
            let next_epoch = rec
                .lease_epoch
                .checked_next()
                .map_err(|error| DaemonError::InvalidArgument(error.to_string()))?;
            let mut updated = rec.clone();
            updated.lease_epoch = next_epoch;
            updated.holder = Some(new_holder);
            updated.expires_at_unix_ms = expires_at;
            self.persist_if_backed(&updated, Some(prior_epoch))?;
            guard.insert(key.clone(), updated.clone());
            Ok(updated)
        } else {
            let rec = SessionLeaseRecord {
                lease_key: key.lease_key(),
                session_id: key.session_id(),
                data_dir: key.data_dir().map(str::to_owned),
                holder: Some(new_holder),
                lease_epoch: self.first_epoch,
                expires_at_unix_ms: expires_at,
                move_state: MoveState::Active,
                freeze_tx_id: None,
            };
            self.persist_if_backed(&rec, None)?;
            guard.insert(key.clone(), rec.clone());
            Ok(rec)
        }
    }

    /// 2PC move phase 1 (`freeze`) for legacy unscoped `session:<id>`.
    pub fn freeze(
        &self,
        session_id: SessionId,
        tx_id: impl Into<String>,
    ) -> Result<MoveState, DaemonError> {
        self.freeze_for_key(&SessionLeaseKey::unscoped(session_id), tx_id)
    }

    /// 2PC move phase 1 (`freeze`) for `key`: transitions `MoveState::Active -> MoveState::Frozen`,
    /// blocking mutations, lease transitions, and daemon self-upgrade until [`Self::thaw_for_key`].
    pub fn freeze_for_key(
        &self,
        key: &SessionLeaseKey,
        tx_id: impl Into<String>,
    ) -> Result<MoveState, DaemonError> {
        let tx_id = tx_id.into();
        if tx_id.is_empty() {
            return Err(DaemonError::InvalidArgument(
                "2PC freeze tx_id must not be empty".to_owned(),
            ));
        }

        let mut guard = self.lock();
        let rec = guard
            .get_mut(key)
            .ok_or_else(|| DaemonError::LeaseNotFound(key.lease_key()))?;

        match rec.move_state {
            MoveState::Active => {
                let prior_epoch = rec.lease_epoch;
                let mut updated = rec.clone();
                updated.move_state = MoveState::Frozen;
                updated.freeze_tx_id = Some(tx_id);
                self.persist_if_backed(&updated, Some(prior_epoch))?;
                guard.insert(key.clone(), updated);
                Ok(MoveState::Frozen)
            }
            MoveState::Frozen => {
                if rec.freeze_tx_id.as_deref() == Some(tx_id.as_str()) {
                    Ok(MoveState::Frozen)
                } else {
                    Err(DaemonError::SessionFrozen(format!(
                        "{} already frozen by conflicting tx {:?}",
                        rec.lease_key, rec.freeze_tx_id
                    )))
                }
            }
        }
    }

    /// 2PC move phase 2 (`thaw`) for legacy unscoped `session:<id>`.
    pub fn thaw(&self, session_id: SessionId, tx_id: &str) -> Result<MoveState, DaemonError> {
        self.thaw_for_key(&SessionLeaseKey::unscoped(session_id), tx_id)
    }

    /// 2PC move phase 2 (`thaw`) for `key`: unfreezes a frozen session for matching `tx_id`,
    /// re-enabling mutations and daemon self-upgrade.
    pub fn thaw_for_key(
        &self,
        key: &SessionLeaseKey,
        tx_id: &str,
    ) -> Result<MoveState, DaemonError> {
        let mut guard = self.lock();
        let rec = guard
            .get_mut(key)
            .ok_or_else(|| DaemonError::LeaseNotFound(key.lease_key()))?;

        if rec.move_state != MoveState::Frozen {
            return Ok(MoveState::Active);
        }
        if rec.freeze_tx_id.as_deref() != Some(tx_id) {
            return Err(DaemonError::SessionFrozen(format!(
                "{} thaw tx_id mismatch (expected {:?}, got `{tx_id}`)",
                rec.lease_key, rec.freeze_tx_id
            )));
        }

        let prior_epoch = rec.lease_epoch;
        let mut updated = rec.clone();
        updated.move_state = MoveState::Active;
        updated.freeze_tx_id = None;
        self.persist_if_backed(&updated, Some(prior_epoch))?;
        guard.insert(key.clone(), updated);
        Ok(MoveState::Active)
    }

    /// Validate whether `(engine_id, lease_epoch)` is admitted to mutate legacy unscoped
    /// `session_id` at `now_unix_ms`.
    pub fn validate_mutation(
        &self,
        session_id: SessionId,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        now_unix_ms: u64,
    ) -> Result<LeaseEpoch, DaemonError> {
        self.validate_mutation_for_key(
            &SessionLeaseKey::unscoped(session_id),
            engine_id,
            lease_epoch,
            now_unix_ms,
        )
    }

    /// Validate whether `(engine_id, lease_epoch)` is admitted to mutate `key` at `now_unix_ms`
    /// using the Verus-verified [`oms_kernel::check_fenced_cas`] predicate!
    pub fn validate_mutation_for_key(
        &self,
        key: &SessionLeaseKey,
        engine_id: EngineId,
        lease_epoch: LeaseEpoch,
        now_unix_ms: u64,
    ) -> Result<LeaseEpoch, DaemonError> {
        let guard = self.lock();
        let rec = guard
            .get(key)
            .ok_or_else(|| DaemonError::LeaseNotFound(key.lease_key()))?;

        let kernel_lease = rec.to_kernel_lease_state(now_unix_ms);
        let kernel_move = rec.move_state.to_kernel_move_state();
        let write_guard = FencedWriteGuard {
            expected_rev: KernelRevision(1),
            writer_id: KernelWriterId(engine_id.as_u64()),
            expected_epoch: KernelLeaseEpoch(lease_epoch.as_u64()),
        };

        match check_fenced_cas(KernelRevision(1), &kernel_lease, kernel_move, &write_guard) {
            Ok(_) => Ok(rec.lease_epoch),
            Err(oms_kernel::KernelError::SessionMoveBlocksMutation) => {
                Err(DaemonError::SessionFrozen(format!(
                    "{} mutation blocked while MoveState::Frozen (tx {:?})",
                    rec.lease_key, rec.freeze_tx_id
                )))
            }
            Err(_) => Err(DaemonError::StaleLeaseEpoch(format!(
                "{} fenced out (writer={}, expected_epoch={}, active_epoch={})",
                rec.lease_key,
                engine_id,
                lease_epoch.as_u64(),
                rec.lease_epoch.as_u64()
            ))),
        }
    }

    /// Inspect the current lease record for legacy unscoped `session_id`, if any.
    pub fn inspect(&self, session_id: SessionId) -> Option<SessionLeaseRecord> {
        self.inspect_for_key(&SessionLeaseKey::unscoped(session_id))
    }

    /// Inspect the current lease record for `key`, if any.
    pub fn inspect_for_key(&self, key: &SessionLeaseKey) -> Option<SessionLeaseRecord> {
        self.lock().get(key).cloned()
    }

    /// List all tracked session lease records in deterministic `(data_dir, session_id)` order.
    pub fn list_leases(&self) -> Vec<SessionLeaseRecord> {
        self.lock().values().cloned().collect()
    }

    /// List all tracked session lease records matching `data_dir` (`None` lists legacy unscoped
    /// records; `Some(dir)` normalizes `dir` and lists records scoped to that directory).
    pub fn list_leases_for_dir(
        &self,
        data_dir: Option<&str>,
    ) -> Result<Vec<SessionLeaseRecord>, DaemonError> {
        let normalized = data_dir.map(normalize_lease_data_dir).transpose()?;
        Ok(self
            .lock()
            .values()
            .filter(|record| record.data_dir == normalized)
            .cloned()
            .collect())
    }

    /// Returns `true` if any tracked session is currently in [`MoveState::Frozen`].
    pub fn has_frozen_sessions(&self) -> bool {
        self.lock()
            .values()
            .any(|record| record.move_state == MoveState::Frozen)
    }

    /// Returns `true` if any tracked session currently has an unexpired active lease at `now_unix_ms`.
    pub fn has_active_leases(&self, now_unix_ms: u64) -> bool {
        self.lock()
            .values()
            .any(|record| record.is_held_and_valid(now_unix_ms))
    }

    /// Gate daemon self-upgrade: blocks while ANY session is in [`MoveState::Frozen`]!
    pub fn check_self_upgrade_allowed(&self) -> Result<(), DaemonError> {
        let guard = self.lock();
        for rec in guard.values() {
            if rec.move_state == MoveState::Frozen {
                return Err(DaemonError::UpgradeBlocked(format!(
                    "cannot self-upgrade daemon while {} is frozen under 2PC tx {:?}",
                    rec.lease_key, rec.freeze_tx_id
                )));
            }
        }
        Ok(())
    }
}

/// End of a lease that starts now. A lease that would never end is refused.
fn expiry(now_unix_ms: u64, ttl_ms: u64) -> Result<u64, DaemonError> {
    now_unix_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| DaemonError::InvalidArgument(format!("lease ttl_ms {ttl_ms} is too large")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(engine_id: u64, pid: u32) -> LeaseHolder {
        LeaseHolder {
            engine_id: EngineId::new(engine_id),
            pid,
            started_at_unix_ms: 1,
        }
    }

    #[test]
    fn a_lease_that_never_ends_is_refused() {
        let service = SessionLeaseService::new();
        let session = SessionId::new(1);
        for result in [
            service.claim(session, holder(1, 1), u64::MAX, 5),
            service.takeover(session, holder(1, 1), u64::MAX, 5),
        ] {
            assert!(matches!(result, Err(DaemonError::InvalidArgument(_))));
        }
        assert_eq!(service.inspect(session), None);

        let lease = service.claim(session, holder(1, 1), 10, 5).unwrap();
        let renewal = service.heartbeat(session, EngineId::new(1), lease.lease_epoch, u64::MAX, 6);
        assert!(matches!(renewal, Err(DaemonError::InvalidArgument(_))));
        assert_eq!(service.inspect(session), Some(lease));
    }

    #[test]
    fn a_writer_from_before_a_restart_is_fenced_out() {
        let session = SessionId::new(1);
        let before = SessionLeaseService::with_first_epoch(LeaseEpoch::new(1_000));
        let old = before.claim(session, holder(1, 1), 100, 1_000).unwrap();
        drop(before);

        // The new process of the same engine ID claims the session after the restart.
        let after = SessionLeaseService::with_first_epoch(LeaseEpoch::new(1_010));
        after.claim(session, holder(1, 2), 100, 1_010).unwrap();
        let stale = after.validate_mutation(session, EngineId::new(1), old.lease_epoch, 1_011);
        assert!(matches!(stale, Err(DaemonError::StaleLeaseEpoch(_))));
    }

    #[test]
    fn a_holder_renews_its_expired_lease_until_somebody_else_claims_the_session() {
        let service = SessionLeaseService::new();
        let session = SessionId::new(1);
        let engine = EngineId::new(1);
        let lease = service.claim(session, holder(1, 1), 10, 100).unwrap();

        // The computer slept for much longer than the lease lasts.
        let renewed = service
            .heartbeat(session, engine, lease.lease_epoch, 10, 5_000)
            .unwrap();
        assert_eq!(renewed.lease_epoch, lease.lease_epoch);
        assert!(renewed.is_held_and_valid(5_009));

        let other = service.claim(session, holder(2, 2), 10, 6_000).unwrap();
        for now in [6_001, 9_000] {
            let stale = service.heartbeat(session, engine, lease.lease_epoch, 10, now);
            assert!(matches!(stale, Err(DaemonError::StaleLeaseEpoch(_))));
        }
        service
            .release(session, EngineId::new(2), other.lease_epoch, 6_002)
            .unwrap();
        let released = service.heartbeat(session, EngineId::new(2), other.lease_epoch, 10, 6_003);
        assert!(matches!(released, Err(DaemonError::StaleLeaseEpoch(_))));
    }

    #[test]
    fn leases_scoped_by_data_dir_isolate_same_session_id_and_fence_within_same_dir() {
        let service = SessionLeaseService::new();
        let session = SessionId::new(1);
        let key_alpha = SessionLeaseKey::from_parts(Some("/profiles/alpha"), session).unwrap();
        let key_alpha_slash =
            SessionLeaseKey::from_parts(Some("/profiles/alpha/"), session).unwrap();
        let key_beta = SessionLeaseKey::from_parts(Some("/profiles/beta"), session).unwrap();
        assert_eq!(key_alpha, key_alpha_slash);
        assert_ne!(key_alpha, key_beta);

        let lease_alpha = service
            .claim_for_key(&key_alpha, holder(1, 101), 1_000, 100)
            .unwrap();
        let lease_beta = service
            .claim_for_key(&key_beta, holder(2, 202), 1_000, 100)
            .unwrap();
        assert_eq!(lease_alpha.data_dir.as_deref(), Some("/profiles/alpha"));
        assert_eq!(lease_beta.data_dir.as_deref(), Some("/profiles/beta"));
        assert_ne!(lease_alpha.lease_key, lease_beta.lease_key);

        // A competing writer targeting the same data_dir (even with a trailing slash) conflicts.
        let conflict = service.claim_for_key(&key_alpha_slash, holder(3, 303), 1_000, 200);
        assert!(matches!(conflict, Err(DaemonError::LeaseConflict(_))));

        // Takeover in alpha fences alpha's old holder without touching beta's active lease.
        let taken = service
            .takeover_for_key(&key_alpha, holder(3, 303), 1_000, 250)
            .unwrap();
        assert!(taken.lease_epoch > lease_alpha.lease_epoch);
        assert!(matches!(
            service.validate_mutation_for_key(
                &key_alpha,
                EngineId::new(1),
                lease_alpha.lease_epoch,
                260
            ),
            Err(DaemonError::StaleLeaseEpoch(_))
        ));
        assert_eq!(
            service
                .validate_mutation_for_key(&key_beta, EngineId::new(2), lease_beta.lease_epoch, 260)
                .unwrap(),
            lease_beta.lease_epoch
        );

        // Invalid data_dir inputs fail closed.
        for bad in ["", "   ", "/profiles/\0bad"] {
            assert!(matches!(
                SessionLeaseKey::from_parts(Some(bad), session),
                Err(DaemonError::InvalidArgument(_))
            ));
        }
    }
}
